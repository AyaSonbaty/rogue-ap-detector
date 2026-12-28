using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using RogueApDetector.Api.Contracts;
using RogueApDetector.Api.Data;
using RogueApDetector.Api.Models;
using RogueApDetector.Api.Notifications;
using RogueApDetector.Api.Security;
using RogueApDetector.Api.Settings;
using RogueApDetector.Api.Validation;

namespace RogueApDetector.Api.Endpoints;

public static class ApiEndpoints
{
    private const string ReasonSeparator = "; ";

    public static void MapApiEndpoints(this WebApplication app)
    {
        // Called by the ESP32: every request must carry the X-Api-Key header.
        var device = app.MapGroup("/api").AddEndpointFilter<ApiKeyEndpointFilter>();
        device.MapPost("/alerts", PostAlertAsync);
        device.MapPost("/heartbeat", PostHeartbeatAsync);

        // Called by the dashboard page (read-only).
        app.MapGet("/api/alerts/latest", GetLatestAlertsAsync);
        app.MapGet("/api/devices/status", GetDeviceStatusAsync);
    }

    private static async Task<IResult> PostAlertAsync(
        AlertRequest request,
        AppDbContext db,
        TelegramQueue telegram,
        ILoggerFactory loggerFactory,
        CancellationToken cancellationToken)
    {
        var errors = PayloadValidator.ValidateAlert(request, out var eventId);
        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var logger = loggerFactory.CreateLogger("RogueApDetector.Alerts");
        var now = DateTimeOffset.UtcNow;  // the server sets the timestamp, never the device
        var deviceId = request.DeviceId!;

        await TouchDeviceAsync(db, deviceId, request.Ssid!, now, cancellationToken);

        // A retry of an event that is already stored: answer OK so the device stops retrying.
        if (await db.Alerts.AnyAsync(a => a.DeviceId == deviceId && a.EventId == eventId, cancellationToken))
        {
            await db.SaveChangesAsync(cancellationToken);
            logger.LogInformation("Duplicate event {EventId} from {DeviceId} ignored.", eventId, deviceId);
            return Results.Ok(new { stored = false, duplicate = true });
        }

        var alert = new AlertEvent
        {
            EventId = eventId,
            DeviceId = deviceId,
            State = request.State!,
            Ssid = request.Ssid!,
            SuspectBssid = request.SuspectBssid!.ToUpperInvariant(),
            Encryption = request.Encryption!,
            Channel = request.Channel!.Value,
            Rssi = request.Rssi!.Value,
            Reasons = string.Join(ReasonSeparator, request.Reasons!.Select(r => r!.Trim())),
            ReceivedAtUtc = now,
        };
        db.Alerts.Add(alert);

        try
        {
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            // Two copies of the same event arrived at the same moment: the unique index kept one.
            db.ChangeTracker.Clear();
            if (!await db.Alerts.AsNoTracking().AnyAsync(a => a.DeviceId == deviceId && a.EventId == eventId, cancellationToken))
            {
                throw;
            }
            logger.LogInformation("Duplicate event {EventId} from {DeviceId} ignored.", eventId, deviceId);
            return Results.Ok(new { stored = false, duplicate = true });
        }

        if (alert.State == "ALERT")
        {
            logger.LogWarning(
                "Suspicious AP (possible Evil Twin) reported by {DeviceId}: SSID \"{Ssid}\", BSSID {Bssid}, {Encryption}, channel {Channel}, RSSI {Rssi} dBm. Reasons: {Reasons}",
                alert.DeviceId,
                alert.Ssid,
                alert.SuspectBssid,
                alert.Encryption,
                alert.Channel,
                alert.Rssi,
                alert.Reasons);
            telegram.Enqueue(BuildTelegramMessage(alert));
        }
        else
        {
            logger.LogInformation("CLEARED reported by {DeviceId} for BSSID {Bssid}.", alert.DeviceId, alert.SuspectBssid);
        }

        return Results.Json(new { stored = true, duplicate = false, id = alert.Id }, statusCode: StatusCodes.Status201Created);
    }

    private static async Task<IResult> PostHeartbeatAsync(HeartbeatRequest request, AppDbContext db, CancellationToken cancellationToken)
    {
        var errors = PayloadValidator.ValidateHeartbeat(request);
        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var device = await TouchDeviceAsync(db, request.DeviceId!, request.TrustedSsid!, DateTimeOffset.UtcNow, cancellationToken);
        device.LastState = request.State!;
        device.TrustedSsid = request.TrustedSsid!;
        device.UptimeSeconds = request.UptimeSeconds!.Value;
        await db.SaveChangesAsync(cancellationToken);

        return Results.Ok(new { ok = true });
    }

    private static async Task<IResult> GetLatestAlertsAsync(int? count, AppDbContext db, CancellationToken cancellationToken)
    {
        var take = Math.Clamp(count ?? 50, 1, 200);
        var rows = await db.Alerts
            .AsNoTracking()
            .OrderByDescending(a => a.Id)
            .Take(take)
            .ToListAsync(cancellationToken);

        var result = rows
            .Select(a => new AlertDto(
                a.Id,
                a.EventId,
                a.DeviceId,
                a.State,
                a.Ssid,
                a.SuspectBssid,
                a.Encryption,
                a.Channel,
                a.Rssi,
                a.Reasons.Split(ReasonSeparator, StringSplitOptions.RemoveEmptyEntries),
                a.ReceivedAtUtc))
            .ToList();

        return Results.Ok(result);
    }

    private static async Task<IResult> GetDeviceStatusAsync(AppDbContext db, IOptions<DeviceApiOptions> options, CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        var onlineWindow = TimeSpan.FromSeconds(options.Value.OnlineWindowSeconds);
        var devices = await db.Devices.AsNoTracking().ToListAsync(cancellationToken);

        var result = devices
            .OrderByDescending(d => d.LastSeenUtc)
            .Select(d =>
            {
                var age = now - d.LastSeenUtc;
                if (age < TimeSpan.Zero)
                {
                    age = TimeSpan.Zero;
                }
                return new DeviceStatusDto(
                    d.DeviceId,
                    d.LastState,
                    d.TrustedSsid,
                    d.UptimeSeconds,
                    d.LastSeenUtc,
                    (long)age.TotalSeconds,
                    age <= onlineWindow);
            })
            .ToList();

        return Results.Ok(result);
    }

    /// <summary>Finds or creates the device row and updates its last-seen time.</summary>
    private static async Task<Device> TouchDeviceAsync(AppDbContext db, string deviceId, string trustedSsid, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var device = await db.Devices.FirstOrDefaultAsync(d => d.DeviceId == deviceId, cancellationToken);
        if (device is null)
        {
            device = new Device { DeviceId = deviceId, LastState = "UNKNOWN", TrustedSsid = trustedSsid };
            db.Devices.Add(device);
        }
        device.LastSeenUtc = now;
        return device;
    }

    private static string BuildTelegramMessage(AlertEvent alert) =>
        "Suspicious AP (possible Evil Twin)\n" +
        $"Device: {alert.DeviceId}\n" +
        $"SSID: {alert.Ssid}\n" +
        $"Suspect BSSID: {alert.SuspectBssid}\n" +
        $"Encryption: {alert.Encryption}, channel {alert.Channel}, RSSI {alert.Rssi} dBm\n" +
        $"Reasons: {alert.Reasons}\n" +
        $"Time: {alert.ReceivedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}";
}
