using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.UnitTests.Engine;

namespace FASoft.Waf.UnitTests.Hosting;

/// <summary>Verifying search engine crawlers by reverse and forward DNS (step 71).</summary>
public class SearchEngineVerifierTests
{
    private const string Googlebot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
    private static readonly string[] Google = ["googlebot.com", "google.com"];

    private readonly FakeDns _dns = new();
    private readonly ManualTimeProvider _time = new();

    private SearchEngineVerifier Verifier() => new(_dns, _time, NullLogger<SearchEngineVerifier>.Instance);

    [Fact]
    public async Task A_crawler_whose_names_agree_is_verified()
    {
        var ip = IPAddress.Parse("66.249.66.1");
        _dns.Names[ip] = "crawl-66-249-66-1.googlebot.com";
        _dns.Addresses["crawl-66-249-66-1.googlebot.com"] = [ip];

        Assert.True(await SearchEngineVerifier.VerifyAsync(_dns, ip, Google, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_spoofed_reverse_name_is_not_verified()
    {
        // The attacker controls the PTR record of its own address, but not the forward record of googlebot.com.
        var ip = IPAddress.Parse("203.0.113.9");
        _dns.Names[ip] = "crawl-66-249-66-1.googlebot.com";
        _dns.Addresses["crawl-66-249-66-1.googlebot.com"] = [IPAddress.Parse("66.249.66.1")];

        Assert.False(await SearchEngineVerifier.VerifyAsync(_dns, ip, Google, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_name_outside_the_crawlers_domain_is_not_verified()
    {
        var ip = IPAddress.Parse("203.0.113.9");
        _dns.Names[ip] = "googlebot.com.attacker.example";
        _dns.Addresses["googlebot.com.attacker.example"] = [ip];

        Assert.False(await SearchEngineVerifier.VerifyAsync(_dns, ip, Google, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task An_address_without_a_reverse_name_is_not_verified() =>
        Assert.False(await SearchEngineVerifier.VerifyAsync(_dns, IPAddress.Parse("203.0.113.9"), Google, TestContext.Current.CancellationToken));

    [Fact]
    public async Task Results_are_remembered_and_unknown_addresses_are_null()
    {
        var verifier = Verifier();
        var ip = IPAddress.Parse("66.249.66.1");
        _dns.Names[ip] = "crawl-66-249-66-1.googlebot.com";
        _dns.Addresses["crawl-66-249-66-1.googlebot.com"] = [ip];

        Assert.Null(verifier.IsVerified(ip));
        await verifier.CheckAsync(ip, Google, TestContext.Current.CancellationToken);
        await verifier.CheckAsync(IPAddress.Parse("203.0.113.9"), Google, TestContext.Current.CancellationToken);

        Assert.True(verifier.IsVerified(ip));
        Assert.False(verifier.IsVerified(IPAddress.Parse("203.0.113.9")));
        Assert.Null(verifier.IsVerified(IPAddress.Parse("198.51.100.1")));
    }

    [Fact]
    public async Task A_failing_lookup_is_not_a_verification()
    {
        var verifier = Verifier();
        var ip = IPAddress.Parse("66.249.66.1");
        _dns.Fail = true;

        await verifier.CheckAsync(ip, Google, TestContext.Current.CancellationToken);

        Assert.Null(verifier.IsVerified(ip));
    }

    [Fact]
    public void Only_claimed_crawlers_and_public_addresses_are_queued()
    {
        var verifier = Verifier();

        verifier.Observe(IPAddress.Parse("203.0.113.9"), "Mozilla/5.0 Firefox/133.0");
        verifier.Observe(IPAddress.Parse("192.168.1.10"), Googlebot);
        verifier.Observe(IPAddress.Parse("66.249.66.1"), Googlebot);

        Assert.Equal(0, _dns.Lookups); // queued only; the background loop does the lookup
    }

    private sealed class FakeDns : ICrawlerDns
    {
        public Dictionary<IPAddress, string> Names { get; } = [];

        public Dictionary<string, IPAddress[]> Addresses { get; } = new(StringComparer.OrdinalIgnoreCase);

        public bool Fail { get; set; }

        public int Lookups { get; private set; }

        public Task<string?> HostNameOfAsync(IPAddress address, CancellationToken cancellationToken)
        {
            Lookups++;
            return Fail ? throw new InvalidOperationException("DNS down") : Task.FromResult(Names.GetValueOrDefault(address));
        }

        public Task<IPAddress[]> AddressesOfAsync(string hostName, CancellationToken cancellationToken)
        {
            Lookups++;
            return Task.FromResult(Addresses.GetValueOrDefault(hostName) ?? []);
        }
    }
}
