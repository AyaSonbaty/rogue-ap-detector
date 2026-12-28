using System.Text;
using System.Text.RegularExpressions;
using RogueApDetector.Api.Contracts;

namespace RogueApDetector.Api.Validation;

/// <summary>
/// Checks every field the device sends. The returned dictionary is empty when the
/// payload is valid; otherwise it maps the JSON field name to its error messages.
/// </summary>
public static partial class PayloadValidator
{
    public static readonly string[] EventStates = ["ALERT", "CLEARED"];

    public static readonly string[] DeviceStates = ["NOT_LEARNED", "LEARNING", "SAFE", "TRUSTED_NOT_SEEN", "ALERT"];

    private const int MaxReasons = 5;
    private const int MaxReasonLength = 100;
    private const long MaxUptimeSeconds = 10L * 365 * 24 * 60 * 60;

    [GeneratedRegex(@"\A[A-Za-z0-9_-]{1,64}\z")]
    private static partial Regex DeviceIdRegex();

    [GeneratedRegex(@"\A[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}\z")]
    private static partial Regex BssidRegex();

    [GeneratedRegex(@"\A[A-Z0-9_]{1,32}\z")]
    private static partial Regex EncryptionRegex();

    public static Dictionary<string, string[]> ValidateAlert(AlertRequest request, out Guid eventId)
    {
        var errors = new Dictionary<string, string[]>();

        eventId = Guid.Empty;
        if (string.IsNullOrWhiteSpace(request.EventId) || !Guid.TryParse(request.EventId, out eventId) || eventId == Guid.Empty)
        {
            errors["eventId"] = ["Required, must be a GUID such as 3f2b8c1e-5d4a-4b6f-9e21-7c0d8a9b1e23."];
        }

        ValidateDeviceId(request.DeviceId, errors);

        if (request.State is null || !EventStates.Contains(request.State))
        {
            errors["state"] = [$"Required, one of: {string.Join(", ", EventStates)}."];
        }

        ValidateSsid(request.Ssid, "ssid", errors);

        if (request.SuspectBssid is null || !BssidRegex().IsMatch(request.SuspectBssid))
        {
            errors["suspectBssid"] = ["Required, format AA:BB:CC:DD:EE:FF (hexadecimal)."];
        }

        if (request.Encryption is null || !EncryptionRegex().IsMatch(request.Encryption))
        {
            errors["encryption"] = ["Required, 1-32 characters from A-Z, 0-9 and _ (for example WPA2_PSK or OPEN)."];
        }

        if (request.Channel is null or < 1 or > 14)
        {
            errors["channel"] = ["Required, a 2.4 GHz channel from 1 to 14."];
        }

        if (request.Rssi is null or < -127 or > 20)
        {
            errors["rssi"] = ["Required, between -127 and 20 dBm."];
        }

        ValidateReasons(request.Reasons, errors);
        return errors;
    }

    public static Dictionary<string, string[]> ValidateHeartbeat(HeartbeatRequest request)
    {
        var errors = new Dictionary<string, string[]>();

        ValidateDeviceId(request.DeviceId, errors);

        if (request.State is null || !DeviceStates.Contains(request.State))
        {
            errors["state"] = [$"Required, one of: {string.Join(", ", DeviceStates)}."];
        }

        ValidateSsid(request.TrustedSsid, "trustedSsid", errors);

        if (request.UptimeSeconds is null or < 0 or > MaxUptimeSeconds)
        {
            errors["uptimeSeconds"] = ["Required, a number of seconds (0 or more)."];
        }

        return errors;
    }

    private static void ValidateDeviceId(string? deviceId, Dictionary<string, string[]> errors)
    {
        if (deviceId is null || !DeviceIdRegex().IsMatch(deviceId))
        {
            errors["deviceId"] = ["Required, 1-64 characters from A-Z, a-z, 0-9, '-' and '_'."];
        }
    }

    private static void ValidateSsid(string? ssid, string field, Dictionary<string, string[]> errors)
    {
        // Wi-Fi limits an SSID to 32 bytes.
        if (string.IsNullOrEmpty(ssid) || Encoding.UTF8.GetByteCount(ssid) > 32 || ssid.Any(char.IsControl))
        {
            errors[field] = ["Required, 1-32 bytes, no control characters."];
        }
    }

    private static void ValidateReasons(List<string?>? reasons, Dictionary<string, string[]> errors)
    {
        if (reasons is null || reasons.Count is < 1 or > MaxReasons)
        {
            errors["reasons"] = [$"Required, 1 to {MaxReasons} reasons."];
            return;
        }

        foreach (var reason in reasons)
        {
            if (string.IsNullOrWhiteSpace(reason) || reason.Length > MaxReasonLength || reason.Contains(';') || reason.Any(char.IsControl))
            {
                errors["reasons"] = [$"Each reason must be 1-{MaxReasonLength} characters, without ';' or control characters."];
                return;
            }
        }
    }
}
