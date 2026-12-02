using System.Globalization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Proxy;

/// <summary>
/// Limits the upgraded connections (WebSockets) of the public listeners together to
/// <see cref="FASoft.Waf.Core.Configuration.ConnectionSettings.MaxUpgradedConnections"/> (step 72): one more gets 503
/// with Retry-After. A proxied WebSocket stays in this middleware for as long as it is open. Kestrel's own limit would
/// also count the admin listener, which is never limited.
/// </summary>
public sealed class UpgradeLimitMiddleware(RequestDelegate next, WafEngineHolder engines)
{
    /// <summary>Body of the 503 answer.</summary>
    public const string TooManyMessage = "Service unavailable. Too many open connections; try again in a moment.";

    private int _open;

    /// <summary>Upgraded connections open now.</summary>
    public int Open => Volatile.Read(ref _open);

    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Features.Get<IHttpUpgradeFeature>() is not { IsUpgradableRequest: true }
            && context.Features.Get<IHttpExtendedConnectFeature>() is not { IsExtendedConnect: true })
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        var limit = engines.Current?.Connections.MaxUpgradedConnections ?? int.MaxValue;
        if (Interlocked.Increment(ref _open) > limit)
        {
            Interlocked.Decrement(ref _open);
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            context.Response.Headers.RetryAfter = 5.ToString(CultureInfo.InvariantCulture);
            await VisitorTexts.WritePlainAsync(context, TooManyMessage).ConfigureAwait(false);
            return;
        }

        try
        {
            await next(context).ConfigureAwait(false);
        }
        finally
        {
            Interlocked.Decrement(ref _open);
        }
    }
}

/// <summary>Pipeline registration of the upgraded-connection limit.</summary>
public static class UpgradeLimitApplicationBuilderExtensions
{
    /// <summary>503 when too many WebSockets are open. Place in the public pipeline before the proxy.</summary>
    public static IApplicationBuilder UseUpgradeLimit(this IApplicationBuilder app) => app.UseMiddleware<UpgradeLimitMiddleware>();
}
