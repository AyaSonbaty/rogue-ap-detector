using System.Threading.Channels;

namespace RogueApDetector.Api.Notifications;

/// <summary>
/// In-memory queue between the alert endpoint and <see cref="TelegramNotifier"/>.
/// Writing never blocks, so an HTTP request from the ESP32 never waits for Telegram.
/// </summary>
public sealed class TelegramQueue
{
    private readonly Channel<string> _channel = Channel.CreateBounded<string>(new BoundedChannelOptions(20)
    {
        FullMode = BoundedChannelFullMode.DropOldest,
        SingleReader = true,
    });

    public void Enqueue(string message) => _channel.Writer.TryWrite(message);

    public IAsyncEnumerable<string> ReadAllAsync(CancellationToken cancellationToken) => _channel.Reader.ReadAllAsync(cancellationToken);
}
