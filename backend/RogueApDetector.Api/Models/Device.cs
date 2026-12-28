namespace RogueApDetector.Api.Models;

/// <summary>Last known status of one ESP32 detector.</summary>
public sealed class Device
{
    public string DeviceId { get; set; } = string.Empty;

    /// <summary>Last state from a heartbeat: NOT_LEARNED, LEARNING, SAFE, TRUSTED_NOT_SEEN or ALERT.</summary>
    public string LastState { get; set; } = string.Empty;

    public string TrustedSsid { get; set; } = string.Empty;

    public long UptimeSeconds { get; set; }

    /// <summary>Time of the last request from this device (heartbeat or event).</summary>
    public DateTimeOffset LastSeenUtc { get; set; }
}
