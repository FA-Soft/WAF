namespace FASoft.Waf.Core.Configuration;

/// <summary>
/// Limits on the connections the public listeners accept (step 72). The connection limits apply at once (the gateway
/// checks them itself); HTTP/2 streams and the timeouts are Kestrel settings that take effect at the next start. The
/// admin listener on the loopback address is never limited by them.
/// </summary>
public sealed class ConnectionSettings
{
    /// <summary>The defaults, used when <see cref="GatewaySettings.Connections"/> is not set. Do not change.</summary>
    internal static ConnectionSettings Defaults { get; } = new();

    /// <summary>Most open connections on the public listeners together. Applies at once.</summary>
    public int MaxConnections { get; set; } = DefaultMaxConnections;

    /// <summary>Most upgraded connections (WebSockets) on the public listeners together. Applies at once.</summary>
    public int MaxUpgradedConnections { get; set; } = DefaultMaxUpgradedConnections;

    /// <summary>Most open connections from one client address (IPv6: one /64 network). Applies at once.</summary>
    public int PerClientConnections { get; set; } = DefaultPerClientConnections;

    /// <summary>Most new connections per second from one client address (IPv6: one /64 network). Applies at once.</summary>
    public int PerClientNewPerSecond { get; set; } = DefaultPerClientNewPerSecond;

    /// <summary>
    /// Most open connections from one trusted proxy (<see cref="GatewaySettings.TrustedProxies"/>): all its clients share
    /// its connections, so it gets a higher limit. Its new connections per second are not limited. Applies at once.
    /// </summary>
    public int TrustedProxyConnections { get; set; } = DefaultTrustedProxyConnections;

    /// <summary>Most HTTP/2 requests at the same time on one connection (at the next start).</summary>
    public int Http2MaxStreams { get; set; } = DefaultHttp2MaxStreams;

    /// <summary>Seconds a client has to send the request headers; a slow client is disconnected (at the next start).</summary>
    public int RequestHeadersTimeoutSeconds { get; set; } = DefaultRequestHeadersTimeoutSeconds;

    /// <summary>Seconds an idle connection stays open between requests (at the next start).</summary>
    public int KeepAliveTimeoutSeconds { get; set; } = DefaultKeepAliveTimeoutSeconds;

    /// <summary>
    /// Fewest bytes per second a client must send in a request body (after a 5-second grace period); a slower client is
    /// disconnected. 0: no minimum (at the next start).
    /// </summary>
    public int MinRequestBodyBytesPerSecond { get; set; } = DefaultMinRequestBodyBytesPerSecond;

    public const int DefaultMaxConnections = 10_000;
    public const int DefaultMaxUpgradedConnections = 1_000;
    public const int DefaultPerClientConnections = 100;
    public const int DefaultPerClientNewPerSecond = 50;
    public const int DefaultTrustedProxyConnections = 2_000;
    public const int DefaultHttp2MaxStreams = 100;
    public const int DefaultRequestHeadersTimeoutSeconds = 30;
    public const int DefaultKeepAliveTimeoutSeconds = 130;
    public const int DefaultMinRequestBodyBytesPerSecond = 240;

    /// <summary>True when the settings that take effect at the next start differ from <paramref name="other"/>.</summary>
    public bool StartupSettingsDiffer(ConnectionSettings other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return Http2MaxStreams != other.Http2MaxStreams || RequestHeadersTimeoutSeconds != other.RequestHeadersTimeoutSeconds
            || KeepAliveTimeoutSeconds != other.KeepAliveTimeoutSeconds || MinRequestBodyBytesPerSecond != other.MinRequestBodyBytesPerSecond;
    }

    /// <summary>True when every value is the default (then the section is not written).</summary>
    public bool IsDefault => !StartupSettingsDiffer(Defaults) && MaxConnections == Defaults.MaxConnections
        && MaxUpgradedConnections == Defaults.MaxUpgradedConnections && PerClientConnections == Defaults.PerClientConnections
        && PerClientNewPerSecond == Defaults.PerClientNewPerSecond && TrustedProxyConnections == Defaults.TrustedProxyConnections;

    /// <summary>The problems of these values; empty when they are valid.</summary>
    internal IEnumerable<string> Problems()
    {
        static string? Check(string name, int value, int min, int max) =>
            value < min || value > max ? $"Settings.Connections.{name} must be between {min} and {max} (was {value})." : null;

        return new[]
        {
            Check(nameof(MaxConnections), MaxConnections, 100, 1_000_000),
            Check(nameof(MaxUpgradedConnections), MaxUpgradedConnections, 1, 1_000_000),
            Check(nameof(PerClientConnections), PerClientConnections, 2, 100_000),
            Check(nameof(PerClientNewPerSecond), PerClientNewPerSecond, 1, 100_000),
            Check(nameof(TrustedProxyConnections), TrustedProxyConnections, 2, 1_000_000),
            Check(nameof(Http2MaxStreams), Http2MaxStreams, 1, 1_000),
            Check(nameof(RequestHeadersTimeoutSeconds), RequestHeadersTimeoutSeconds, 1, 300),
            Check(nameof(KeepAliveTimeoutSeconds), KeepAliveTimeoutSeconds, 1, 3_600),
            Check(nameof(MinRequestBodyBytesPerSecond), MinRequestBodyBytesPerSecond, 0, 1_000_000),
        }.OfType<string>();
    }
}

/// <summary>
/// Automatic temporary bans (step 72): an address that keeps getting blocked is refused for a while, without inspecting
/// its requests. Off for configurations from before step 72, on for a new installation.
/// </summary>
public sealed class AutoBanSettings
{
    /// <summary>Ban addresses that keep attacking.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Blocked requests (by a rule, attack detection, a rate limit or the browser check) that start a ban.</summary>
    public int BlockedRequests { get; set; } = DefaultBlockedRequests;

    /// <summary>Within this many minutes.</summary>
    public int WindowMinutes { get; set; } = DefaultWindowMinutes;

    /// <summary>The first ban lasts this many minutes; every next ban of the same address twice as long.</summary>
    public int BanMinutes { get; set; } = DefaultBanMinutes;

    /// <summary>The longest ban, in hours.</summary>
    public int MaxBanHours { get; set; } = DefaultMaxBanHours;

    public const int DefaultBlockedRequests = 20;
    public const int DefaultWindowMinutes = 5;
    public const int DefaultBanMinutes = 30;
    public const int DefaultMaxBanHours = 24;

    /// <summary>The problems of these values; empty when they are valid.</summary>
    internal IEnumerable<string> Problems()
    {
        static string? Check(string name, int value, int min, int max) =>
            value < min || value > max ? $"Settings.AutoBan.{name} must be between {min} and {max} (was {value})." : null;

        return new[]
        {
            Check(nameof(BlockedRequests), BlockedRequests, 2, 100_000),
            Check(nameof(WindowMinutes), WindowMinutes, 1, 1_440),
            Check(nameof(BanMinutes), BanMinutes, 1, 10_080),
            Check(nameof(MaxBanHours), MaxBanHours, 1, 720),
        }.OfType<string>();
    }
}
