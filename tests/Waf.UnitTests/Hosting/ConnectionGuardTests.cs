using System.Net;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging.Abstractions;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.UnitTests.Engine;

namespace FASoft.Waf.UnitTests.Hosting;

/// <summary>The connection limits of the public listeners (step 72).</summary>
public sealed class ConnectionGuardTests : IDisposable
{
    private static readonly IPAddress Client = IPAddress.Parse("81.82.83.84");
    private static readonly IPAddress Proxy = IPAddress.Parse("10.0.0.5");

    private readonly ManualTimeProvider _time = new();
    private readonly BanList _bans;
    private readonly ConnectionGuard _guard;
    private WafEngine _engine;

    public ConnectionGuardTests()
    {
        _bans = new BanList(_time);
        _engine = Engine(new ConnectionSettings { PerClientConnections = 3, PerClientNewPerSecond = 5, TrustedProxyConnections = 6, MaxConnections = 100 });
        _guard = new ConnectionGuard(() => _engine, _bans, _time, NullLogger<ConnectionGuard>.Instance);
    }

    public void Dispose() => _guard.Dispose();

    private static WafEngine Engine(ConnectionSettings connections)
    {
        var configuration = RuleBuilder.Config();
        configuration.Settings.TrustedProxies.Add("10.0.0.0/24");
        configuration.Settings.Connections = connections;
        return WafEngine.Build(configuration);
    }

    private List<UInt128> Open(IPAddress address, int count)
    {
        var keys = new List<UInt128>();
        for (var i = 0; i < count; i++)
        {
            Assert.Null(_guard.TryAccept(address, out var key));
            keys.Add(key);
        }

        return keys;
    }

    [Fact]
    public void One_address_cannot_open_more_than_its_limit_and_others_are_still_served()
    {
        var keys = Open(Client, 3);

        Assert.Equal(ConnectionRefusal.TooManyFromClient, _guard.TryAccept(Client, out _));
        Assert.Null(_guard.TryAccept(IPAddress.Parse("92.93.94.95"), out _));

        _guard.Release(keys[0]);
        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.Null(_guard.TryAccept(Client, out _));
    }

    [Fact]
    public void Too_many_new_connections_per_second_are_refused()
    {
        for (var i = 0; i < 5; i++)
        {
            Assert.Null(_guard.TryAccept(Client, out var key));
            _guard.Release(key);
        }

        Assert.Equal(ConnectionRefusal.TooFast, _guard.TryAccept(Client, out _));
        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.Null(_guard.TryAccept(Client, out _));
    }

    [Fact]
    public void IPv6_clients_are_counted_per_64()
    {
        Open(IPAddress.Parse("2001:db8:1:2::1"), 2);
        Open(IPAddress.Parse("2001:db8:1:2::2"), 1);

        Assert.Equal(ConnectionRefusal.TooManyFromClient, _guard.TryAccept(IPAddress.Parse("2001:db8:1:2::3"), out _));
        Assert.Null(_guard.TryAccept(IPAddress.Parse("2001:db8:1:3::1"), out _));
    }

    [Fact]
    public void A_trusted_proxy_has_its_own_higher_limit_and_no_limit_per_second()
    {
        Open(Proxy, 6);

        Assert.Equal(ConnectionRefusal.TooManyFromClient, _guard.TryAccept(Proxy, out _));
    }

    [Fact]
    public void All_connections_together_are_limited()
    {
        _engine = Engine(new ConnectionSettings { MaxConnections = 100, PerClientConnections = 1000, PerClientNewPerSecond = 1000 });
        Open(Client, 100);

        Assert.Equal(ConnectionRefusal.TooManyInTotal, _guard.TryAccept(IPAddress.Parse("92.93.94.95"), out _));
        Assert.Equal(100, _guard.Statistics.Open);
    }

    [Fact]
    public void A_banned_address_is_refused_but_a_trusted_proxy_is_not()
    {
        _bans.BanNow(Client, TimeSpan.FromHours(1), "test", "admin");
        _bans.BanNow(Proxy, TimeSpan.FromHours(1), "test", "admin");

        Assert.Equal(ConnectionRefusal.Banned, _guard.TryAccept(Client, out _));
        Assert.Null(_guard.TryAccept(Proxy, out _));
    }

    [Fact]
    public void Refused_connections_are_counted_and_summarized_per_minute()
    {
        Open(Client, 3);
        for (var i = 0; i < 4; i++)
        {
            if (_guard.TryAccept(Client, out _) is { } refusal)
            {
                _guard.Count(refusal);
            }
        }

        _guard.Summarize();

        var statistics = _guard.Statistics;
        Assert.Equal((4L, 4L), (statistics.RefusedPerClient, statistics.RefusedLastMinute));
        _guard.Summarize();
        Assert.Equal(0, _guard.Statistics.RefusedLastMinute);
    }

    [Fact]
    public void Kestrel_limits_come_from_the_settings()
    {
        var limits = new KestrelServerLimits();

        KestrelListeners.ApplyLimits(limits, new ConnectionSettings { Http2MaxStreams = 50, RequestHeadersTimeoutSeconds = 7, KeepAliveTimeoutSeconds = 60, MinRequestBodyBytesPerSecond = 0 });

        Assert.Equal(50, limits.Http2.MaxStreamsPerConnection);
        Assert.Equal(TimeSpan.FromSeconds(7), limits.RequestHeadersTimeout);
        Assert.Equal(TimeSpan.FromSeconds(60), limits.KeepAliveTimeout);
        Assert.Null(limits.MinRequestBodyDataRate);
        Assert.Null(limits.MaxConcurrentConnections); // the guard counts the public listeners only; the admin listener is never limited
    }
}
