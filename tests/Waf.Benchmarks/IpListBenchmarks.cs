using System.Net;
using BenchmarkDotNet.Attributes;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Benchmarks;

/// <summary>
/// Cost of an IP list lookup (step 70) in a list of 500,000 entries: one per request for every rule with an IP list
/// condition. Run: <c>dotnet run -c Release --project tests/Waf.Benchmarks -- --filter *IpList* --inProcess</c>
/// </summary>
[MemoryDiagnoser]
public class IpListBenchmarks
{
    private IpRangeSet _list = IpRangeSet.Empty;
    private readonly IPAddress _listed = IPAddress.Parse("45.100.17.9");
    private readonly IPAddress _notListed = IPAddress.Parse("8.8.8.8");
    private readonly IPAddress _ipv6 = IPAddress.Parse("2001:db8:85a3::8a2e:370:7334");

    [GlobalSetup]
    public void Setup()
    {
        // 500,000 scattered single addresses and /24 networks, as a big list would have.
        var random = new Random(42);
        var lines = new System.Text.StringBuilder();
        for (var i = 0; i < 500_000; i++)
        {
            var a = random.Next(11, 223);
            lines.Append(a == 8 ? 9 : a).Append('.').Append(random.Next(256)).Append('.').Append(random.Next(256))
                .Append(i % 2 == 0 ? ".0/24\n" : $".{random.Next(256)}\n");
        }

        lines.Append("45.100.17.0/24\n");
        _list = IpRangeSet.Create([.. IpListParser.Parse(lines.ToString()).Networks], includeLocalAddresses: false);
    }

    [Benchmark(Baseline = true)]
    public bool Listed() => _list.Contains(_listed);

    [Benchmark]
    public bool NotListed() => _list.Contains(_notListed);

    [Benchmark]
    public bool Ipv6() => _list.Contains(_ipv6);
}
