using Microsoft.Extensions.Options;
using RogueApDetector.Api.Settings;

namespace RogueApDetector.Api.Notifications;

/// <summary>
/// Background service that sends queued ALERT messages to Telegram (optional).
/// It runs off the request path and every send is inside try/catch, so a missing
/// internet connection only produces a warning in the console.
/// </summary>
public sealed class TelegramNotifier(
    TelegramQueue queue,
    IHttpClientFactory httpClientFactory,
    IOptions<TelegramOptions> options,
    ILogger<TelegramNotifier> logger) : BackgroundService
{
    public const string HttpClientName = "telegram";

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.IsConfigured)
        {
            logger.LogInformation("Telegram is not configured (Telegram:BotToken and Telegram:ChatId). Alerts are shown on the dashboard only.");
        }

        try
        {
            await foreach (var message in queue.ReadAllAsync(stoppingToken))
            {
                var settings = options.Value;
                if (!settings.IsConfigured)
                {
                    continue;
                }

                try
                {
                    var client = httpClientFactory.CreateClient(HttpClientName);
                    var url = $"https://api.telegram.org/bot{settings.BotToken}/sendMessage";
                    using var response = await client.PostAsJsonAsync(url, new { chat_id = settings.ChatId, text = message }, stoppingToken);

                    if (response.IsSuccessStatusCode)
                    {
                        logger.LogInformation("Telegram alert sent.");
                    }
                    else
                    {
                        logger.LogWarning("Telegram send failed: HTTP {StatusCode}.", (int)response.StatusCode);
                    }
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    logger.LogWarning("Telegram send failed (is the laptop offline?): {Error}", ex.Message);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal shutdown.
        }
    }
}
