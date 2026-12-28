using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using RogueApDetector.Api.Settings;

namespace RogueApDetector.Api.Security;

/// <summary>
/// Accepts a request only if its X-Api-Key header equals the configured key.
/// Both values are hashed with SHA-256 and compared with FixedTimeEquals, so the
/// comparison takes the same time for every input and does not reveal the key length.
/// </summary>
public sealed class ApiKeyEndpointFilter(IOptions<DeviceApiOptions> options, ILogger<ApiKeyEndpointFilter> logger) : IEndpointFilter
{
    public const string HeaderName = "X-Api-Key";

    private readonly byte[] _expectedHash = SHA256.HashData(Encoding.UTF8.GetBytes(options.Value.ApiKey));

    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var httpContext = context.HttpContext;
        var provided = httpContext.Request.Headers[HeaderName];

        if (provided.Count != 1 || !KeyMatches(provided[0]))
        {
            logger.LogWarning(
                "Rejected {Method} {Path} from {RemoteIp}: missing or wrong {Header} header.",
                httpContext.Request.Method,
                httpContext.Request.Path,
                httpContext.Connection.RemoteIpAddress,
                HeaderName);
            return Results.Unauthorized();
        }

        return await next(context);
    }

    private bool KeyMatches(string? providedKey)
    {
        var providedHash = SHA256.HashData(Encoding.UTF8.GetBytes(providedKey ?? string.Empty));
        return CryptographicOperations.FixedTimeEquals(providedHash, _expectedHash);
    }
}
