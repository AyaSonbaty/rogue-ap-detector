namespace RogueApDetector.Api.Settings;

/// <summary>
/// Optional Telegram notification on ALERT. Both values come from user-secrets;
/// when either is empty, Telegram is simply not used.
/// </summary>
public sealed class TelegramOptions
{
    public const string SectionName = "Telegram";

    public string BotToken { get; set; } = string.Empty;

    public string ChatId { get; set; } = string.Empty;

    public bool IsConfigured => !string.IsNullOrWhiteSpace(BotToken) && !string.IsNullOrWhiteSpace(ChatId);
}
