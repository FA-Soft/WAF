using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using FASoft.Waf.Engine;
using Yarp.ReverseProxy.Model;

namespace FASoft.Waf.Proxy;

/// <summary>
/// <see cref="IWafRequest"/> over an <see cref="HttpContext"/>, without copying. Use after client-IP
/// resolution (for the real client IP) and after routing (for the route name).
/// </summary>
public sealed class HttpContextWafRequest(HttpContext context) : IWafRequest
{
    private readonly HttpContext _context = context ?? throw new ArgumentNullException(nameof(context));
    private ClientLocation? _location;
    private bool _locationRead;
    private bool? _hasPass;

    /// <summary>The underlying request context.</summary>
    public HttpContext Context => _context;

    public IPAddress ClientIp => _context.Connection.RemoteIpAddress ?? IPAddress.None;

    public string Host => _context.Request.Host.Host;

    public string Path => _context.Request.Path.HasValue ? _context.Request.Path.Value! : "/";

    public string QueryString => _context.Request.QueryString.HasValue ? _context.Request.QueryString.Value![1..] : string.Empty;

    public string Method => _context.Request.Method;

    public string? RouteName => GetRouteName(_context);

    /// <summary>The client's location from the location service (memory only), read once per request.</summary>
    public ClientLocation? Location
    {
        get
        {
            if (!_locationRead)
            {
                _location = _context.RequestServices?.GetService<IClientLocations>()?.Find(ClientIp);
                _locationRead = true;
            }

            return _location;
        }
    }

    /// <summary>The browser check's pass (step 71), checked once per request, in memory.</summary>
    public bool HasChallengePass =>
        _hasPass ??= _context.RequestServices?.GetService<ChallengePasses>()?.HasValidPass(_context) == true;

    /// <summary>Whether the client is a verified search engine crawler (step 71), from memory.</summary>
    /// <summary>The operations of a GraphQL request (step 81), set by the WAF once it read the request.</summary>
    public IReadOnlyList<FASoft.Waf.Engine.GraphQl.GraphQlOperation>? GraphQlOperations { get; set; }

    /// <summary>The subject of the route's validated token (step 80), set by the WAF once it checked the token.</summary>
    public string? TokenSubject { get; set; }

    /// <summary>The body as the WAF read it (for the contract or attack detection); null when it was not read.</summary>
    public FASoft.Waf.Engine.Detection.RequestBody? ReadBody { get; set; }

    /// <summary>The route's token check (step 80), set by the WAF: the claim headers to pass on.</summary>
    internal FASoft.Waf.Engine.Tokens.TokenCheck? Token { get; set; }

    public bool? IsVerifiedSearchEngine => _context.RequestServices?.GetService<ISearchEngineVerifier>()?.IsVerified(ClientIp);

    public string? GetHeader(string name)
    {
        var values = _context.Request.Headers[name];
        return values.Count == 0 ? null : values.ToString();
    }

    public IEnumerable<KeyValuePair<string, string>> Headers
    {
        get
        {
            foreach (var (name, values) in _context.Request.Headers)
            {
                yield return new KeyValuePair<string, string>(name, values.ToString());
            }
        }
    }

    /// <summary>The name of the proxy route selected by routing, or null.</summary>
    public static string? GetRouteName(HttpContext context) =>
        context?.GetEndpoint()?.Metadata.GetMetadata<RouteModel>()?.Config.RouteId;

    /// <summary>Tag of the configuration whose routes routed this request, or null when no route matched.</summary>
    public static string? GetConfigTag(HttpContext context) =>
        context?.GetEndpoint()?.Metadata.GetMetadata<RouteModel>()?.Config.Metadata is { } metadata
        && metadata.TryGetValue(YarpConfigMapper.ConfigTagMetadataKey, out var tag)
            ? tag
            : null;
}
