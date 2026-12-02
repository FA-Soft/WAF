using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Hosting;
using FASoft.Waf.Core.Tls;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// Configures the Kestrel listeners: public HTTP/HTTPS and the loopback-only admin listener.
/// </summary>
internal static class KestrelListeners
{
    /// <param name="dedicatedAdminPort">Port of a remote admin URL with its own port: an extra HTTPS listener on all interfaces.</param>
    /// <param name="inherited">
    /// Listening sockets passed by systemd (socket activation), by port: a public port found here is taken over
    /// instead of opened, so it stays open across restarts. The admin port is always opened here (loopback only).
    /// </param>
    /// <param name="connections">
    /// The connection settings of the configuration that runs at start (step 72): HTTP/2 streams and the timeouts are
    /// Kestrel's and take effect now; the limits per client and in total are checked by <see cref="ConnectionGuard"/>
    /// on the public listeners only, so the admin listener is never limited by them.
    /// </param>
    /// <param name="containerMode">
    /// Container mode (step 77, <see cref="ContainerMode"/>): the admin listener binds to every interface of the container
    /// instead of loopback, to be published to 127.0.0.1 of the host.
    /// </param>
    public static void Configure(
        KestrelServerOptions kestrel, GatewayEndpointOptions endpoints, int? dedicatedAdminPort = null, IReadOnlyDictionary<int, ulong>? inherited = null,
        ConnectionSettings? connections = null, bool containerMode = false)
    {
        // The real server header gives attackers free fingerprinting.
        kestrel.AddServerHeader = false;
        inherited ??= new Dictionary<int, ulong>();
        ApplyLimits(kestrel.Limits, connections ?? new ConnectionSettings());

        ListenPublic(kestrel, endpoints.PublicBindAddress, endpoints.HttpPort, inherited, Guarded(_ => { }));

        ListenPublic(kestrel, endpoints.PublicBindAddress, endpoints.HttpsPort, inherited, Guarded(UseCertificates));
        if (dedicatedAdminPort is { } port)
        {
            // Only serves remote admin requests (everything else gets 404); HTTPS with the same certificates. Not guarded:
            // only administrators use it, and its sign-in is throttled.
            ListenPublic(kestrel, endpoints.PublicBindAddress, port, inherited, UseCertificates);
        }

        // Admin UI: loopback only, never all interfaces; only in a container (an environment variable the image sets) on the
        // container's interfaces, because the host cannot reach the container's loopback.
        if (containerMode)
        {
            kestrel.ListenAnyIP(endpoints.AdminPort);
            return;
        }

        kestrel.Listen(IPAddress.Loopback, endpoints.AdminPort);
        if (System.Net.Sockets.Socket.OSSupportsIPv6)
        {
            kestrel.Listen(IPAddress.IPv6Loopback, endpoints.AdminPort);
        }
    }

    /// <summary>
    /// The per-connection limits of Kestrel (they apply to every listener, and only limit what one connection may do).
    /// Rapid reset of HTTP/2 streams (CVE-2023-44487) is handled by Kestrel itself: a connection whose client keeps
    /// resetting streams faster than they finish is told to calm down and then closed.
    /// </summary>
    internal static void ApplyLimits(KestrelServerLimits limits, ConnectionSettings connections)
    {
        limits.Http2.MaxStreamsPerConnection = connections.Http2MaxStreams;
        limits.RequestHeadersTimeout = TimeSpan.FromSeconds(connections.RequestHeadersTimeoutSeconds);
        limits.KeepAliveTimeout = TimeSpan.FromSeconds(connections.KeepAliveTimeoutSeconds);
        limits.MinRequestBodyDataRate = connections.MinRequestBodyBytesPerSecond == 0
            ? null
            : new MinDataRate(connections.MinRequestBodyBytesPerSecond, TimeSpan.FromSeconds(5));
    }

    /// <summary>The connection guard first, before TLS, then <paramref name="configure"/>.</summary>
    private static Action<ListenOptions> Guarded(Action<ListenOptions> configure) => listen =>
    {
        listen.Use(next => listen.ApplicationServices.GetRequiredService<ConnectionGuard>().Middleware(next));
        configure(listen);
    };

    private static void UseCertificates(ListenOptions listen) =>
            listen.UseHttps(new TlsHandshakeCallbackOptions
            {
                // Certificates are resolved per SNI host name at handshake time, with their intermediate certificates.
                // Without a matching certificate the handshake is rejected instead of serving a wrong or default one.
                OnConnection = context =>
                {
                    var certificate = listen.ApplicationServices.GetRequiredService<IServerCertificateSelector>()
                        .SelectCertificate(context.ClientHelloInfo.ServerName)
                        ?? throw new AuthenticationException("No certificate is configured for this host name.");
                    return ValueTask.FromResult(new SslServerAuthenticationOptions
                    {
                        ServerCertificateContext = certificate,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11],
                    });
                },
            });

    private static void ListenPublic(
        KestrelServerOptions kestrel, string bindAddress, int port, IReadOnlyDictionary<int, ulong> inherited, Action<ListenOptions> configure)
    {
        if (inherited.TryGetValue(port, out var handle))
        {
            // Opened by systemd with the address of wafgateway.socket (the installer writes PublicBindAddress there).
            kestrel.ListenHandle(handle, configure);
        }
        else if (bindAddress == "*")
        {
            // Binds IPv6Any (dual-mode) and falls back to IPv4 Any when IPv6 is unavailable.
            kestrel.ListenAnyIP(port, configure);
        }
        else
        {
            kestrel.Listen(IPAddress.Parse(bindAddress), port, configure);
        }
    }
}
