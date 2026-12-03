using System.Net;
using System.Text;
using BenchmarkDotNet.Attributes;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.Detection;

namespace FASoft.Waf.Benchmarks;

/// <summary>
/// Cost of attack detection per request.
/// Run: <c>dotnet run -c Release --project tests/Waf.Benchmarks -- --filter *AttackDetection* --inProcess</c>
/// </summary>
[MemoryDiagnoser]
public class AttackDetectionBenchmarks
{
    private readonly AttackDetector _detector = new(new AttackDetectionSettings { InspectBody = true });

    /// <summary>The same, without decoding Base64 values (step 84), to see what that costs.</summary>
    private readonly AttackDetector _withoutBase64 = new(new AttackDetectionSettings { InspectBody = true, InspectBase64 = false });

    private readonly DetectionRequest _typical = new()
    {
        Path = "/shop/products/42/reviews",
        QueryString = "page=2&sort=rating&color=dark%20blue&utm_source=newsletter&utm_campaign=autumn-sale",
        Headers =
        [
            new("Host", "www.example.com"),
            new("Connection", "keep-alive"),
            new("Cache-Control", "max-age=0"),
            new("Sec-CH-UA", "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\""),
            new("Sec-CH-UA-Mobile", "?0"),
            new("Sec-CH-UA-Platform", "\"Windows\""),
            new("Upgrade-Insecure-Requests", "1"),
            new("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
            new("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"),
            new("Sec-Fetch-Site", "same-origin"),
            new("Sec-Fetch-Mode", "navigate"),
            new("Sec-Fetch-User", "?1"),
            new("Sec-Fetch-Dest", "document"),
            new("Referer", "https://www.example.com/shop/products/42"),
            new("Accept-Encoding", "gzip, deflate, br, zstd"),
            new("Accept-Language", "nl-BE,nl;q=0.9,en-US;q=0.8,en;q=0.7"),
            new("Cookie", "session=6f1c2b8e9a4d4e0f8c1b2a3d4e5f6a7b; theme=dark; consent=1; _ga=GA1.1.1234567890.1700000000"),
            new("If-None-Match", "W/\"5e15153d-120f\""),
            new("If-Modified-Since", "Fri, 22 Nov 2024 10:00:00 GMT"),
            new("Priority", "u=0, i"),
        ],
    };

    private readonly DetectionRequest _attack = new()
    {
        Path = "/search",
        QueryString = "q=1%27%20UNION%20SELECT%20username%2Cpassword%20FROM%20users--",
        Headers = [new("User-Agent", "Mozilla/5.0")],
    };

    private readonly RequestBody _jsonBody = new("application/json", Encoding.UTF8.GetBytes(
        "{\"items\":[" + string.Join(',', Enumerable.Range(0, 400).Select(i => $"{{\"id\":{i},\"name\":\"Product {i}\",\"description\":\"A plain description of product number {i}.\"}}")) + "]}"));

    /// <summary>Typical clean GET from Chrome: path, 5 query parameters and its 20 headers (cookies, referer, user agent).</summary>
    [Benchmark(Baseline = true)]
    public AttackFinding? CleanRequest() => _detector.Inspect(_typical);

    /// <summary>Request with a URL-encoded UNION SELECT in the query.</summary>
    [Benchmark]
    public AttackFinding? AttackRequest() => _detector.Inspect(_attack);

    /// <summary>Clean request plus a ~40 KB JSON body (1200 string values).</summary>
    [Benchmark]
    public AttackFinding? CleanRequestWithJsonBody() => _detector.Inspect(_typical, _jsonBody);

    /// <summary>The clean request with Base64 decoding off.</summary>
    [Benchmark]
    public AttackFinding? CleanRequestWithoutBase64() => _withoutBase64.Inspect(_typical);

    /// <summary>The JSON body with Base64 decoding off.</summary>
    [Benchmark]
    public AttackFinding? JsonBodyWithoutBase64() => _withoutBase64.Inspect(_typical, _jsonBody);

    private sealed class DetectionRequest : IWafRequest
    {
        public IPAddress ClientIp { get; init; } = IPAddress.Loopback;
        public string Host { get; init; } = "www.example.com";
        public string Path { get; init; } = "/";
        public string QueryString { get; init; } = string.Empty;
        public string Method { get; init; } = "GET";
        public string? RouteName { get; init; } = "website";
        public IReadOnlyList<KeyValuePair<string, string>> Headers { get; init; } = [];

        IEnumerable<KeyValuePair<string, string>> IWafRequest.Headers => Headers;

        public string? GetHeader(string name) =>
            Headers.FirstOrDefault(h => string.Equals(h.Key, name, StringComparison.OrdinalIgnoreCase)).Value;
    }
}
