namespace RogueApDetector.Api.Models;

/// <summary>One ALERT or CLEARED event reported by a device.</summary>
public sealed class AlertEvent
{
    public long Id { get; set; }

    /// <summary>Unique per event on the device, reused on retries (duplicates are ignored).</summary>
    public Guid EventId { get; set; }

    public string DeviceId { get; set; } = string.Empty;

    /// <summary>"ALERT" or "CLEARED".</summary>
    public string State { get; set; } = string.Empty;

    public string Ssid { get; set; } = string.Empty;

    /// <summary>BSSID of the suspicious access point, format AA:BB:CC:DD:EE:FF.</summary>
    public string SuspectBssid { get; set; } = string.Empty;

    public string Encryption { get; set; } = string.Empty;

    public int Channel { get; set; }

    public int Rssi { get; set; }

    /// <summary>Reasons joined with "; " (a reason itself never contains ';').</summary>
    public string Reasons { get; set; } = string.Empty;

    /// <summary>Set by the server when the event is received.</summary>
    public DateTimeOffset ReceivedAtUtc { get; set; }
}
