using System.Net;
using Microsoft.Extensions.Options;
using FASoft.Waf.Core.Hosting;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// Decides whether a request arrived on the loopback admin listener or on a public listener.
/// </summary>
/// <remarks>
/// Uses the connection's local endpoint, never the Host header, so it cannot be spoofed by clients. In container mode
/// (step 77) the admin listener is on every interface of the container: the admin port alone decides (the public
/// listeners never use it).
/// </remarks>
internal sealed class ListenerClassifier(IOptions<GatewayEndpointOptions> options, ContainerMode? containerMode = null)
{
    private readonly int _adminPort = options.Value.AdminPort;
    private readonly bool _anyInterface = containerMode?.Enabled == true;

    public bool IsAdminListener(HttpContext context)
    {
        var connection = context.Connection;
        return connection.LocalPort == _adminPort
            && connection.LocalIpAddress is { } local
            && (_anyInterface || IPAddress.IsLoopback(local));
    }
}
