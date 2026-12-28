namespace RogueApDetector.Api.Contracts;

/// <summary>One row of GET /api/alerts/latest.</summary>
public sealed record AlertDto(
    long Id,
    Guid EventId,
    string DeviceId,
    string State,
    string Ssid,
    string SuspectBssid,
    string Encryption,
    int Channel,
    int Rssi,
    IReadOnlyList<string> Reasons,
    DateTimeOffset ReceivedAtUtc);

/// <summary>One row of GET /api/devices/status.</summary>
public sealed record DeviceStatusDto(
    string DeviceId,
    string LastState,
    string TrustedSsid,
    long UptimeSeconds,
    DateTimeOffset LastSeenUtc,
    long SecondsSinceLastSeen,
    bool Online);
