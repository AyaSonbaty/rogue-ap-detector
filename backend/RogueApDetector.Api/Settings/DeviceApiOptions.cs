namespace RogueApDetector.Api.Settings;

/// <summary>
/// Settings for the device-facing API. The API key is not stored in appsettings.json:
/// set it with  dotnet user-secrets set "DeviceApi:ApiKey" "your-key".
/// </summary>
public sealed class DeviceApiOptions
{
    public const string SectionName = "DeviceApi";

    /// <summary>Shared secret that the ESP32 sends in the X-Api-Key header.</summary>
    public string ApiKey { get; set; } = string.Empty;

    /// <summary>A device counts as online if it was seen within this many seconds.</summary>
    public int OnlineWindowSeconds { get; set; } = 30;
}
