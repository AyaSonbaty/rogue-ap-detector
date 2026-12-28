namespace RogueApDetector.Api.Contracts;

/// <summary>Body of POST /api/heartbeat, sent by the ESP32 about every 10 seconds.</summary>
public sealed class HeartbeatRequest
{
    public string? DeviceId { get; set; }

    public string? State { get; set; }

    public string? TrustedSsid { get; set; }

    public long? UptimeSeconds { get; set; }
}
