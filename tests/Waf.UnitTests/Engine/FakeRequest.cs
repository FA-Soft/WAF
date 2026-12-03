using System.Net;
using FASoft.Waf.Engine;

namespace FASoft.Waf.UnitTests.Engine;

/// <summary>Simple in-memory request for engine tests.</summary>
internal sealed record FakeRequest : IWafRequest
{
    public IPAddress ClientIp { get; init; } = IPAddress.Parse("198.51.100.20");
    public string Host { get; init; } = "www.example.com";
    public string Path { get; init; } = "/";
    public string QueryString { get; init; } = string.Empty;
    public string Method { get; init; } = "GET";
    public string? RouteName { get; init; } = "website";
    public Dictionary<string, string> Headers { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public ClientLocation? Location { get; init; }
    public bool HasChallengePass { get; init; }
    public bool? IsVerifiedSearchEngine { get; init; }
    public string? TokenSubject { get; init; }
    public IReadOnlyList<FASoft.Waf.Engine.GraphQl.GraphQlOperation>? GraphQlOperations { get; init; }

    public string? GetHeader(string name) => Headers.TryGetValue(name, out var value) ? value : null;

    IEnumerable<KeyValuePair<string, string>> IWafRequest.Headers => Headers;

    public static FakeRequest From(string ip) => new() { ClientIp = IPAddress.Parse(ip) };
}
