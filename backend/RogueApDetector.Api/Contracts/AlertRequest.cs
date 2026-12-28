namespace RogueApDetector.Api.Contracts;

/// <summary>
/// Body of POST /api/alerts, sent by the ESP32 on ALERT and on CLEARED.
/// Every property is nullable so a missing field is reported as a validation error.
/// </summary>
public sealed class AlertRequest
{
    public string? EventId { get; set; }

    public string? DeviceId { get; set; }

    public string? State { get; set; }

    public string? Ssid { get; set; }

    public string? SuspectBssid { get; set; }

    public string? Encryption { get; set; }

    public int? Channel { get; set; }

    public int? Rssi { get; set; }

    public List<string?>? Reasons { get; set; }
}
