using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace FASoft.Waf.LoadTests;

/// <summary>The outcome of one flood scenario, as a row of the report.</summary>
/// <param name="Scenario">What was sent.</param>
/// <param name="Outcome">What the gateway did with it.</param>
/// <param name="OthersServed">Requests of another client during the flood that were answered, of those sent.</param>
/// <param name="AdminServed">Requests to the admin listener during the flood that were answered, of those sent.</param>
internal sealed record FloodResult(string Scenario, string Outcome, (int Ok, int Sent) OthersServed, (int Ok, int Sent) AdminServed);

/// <summary>
/// Floods against the gateway itself (step 72): many connections from one address, slow headers (slowloris) and an
/// HTTP/2 rapid-reset flood. During each, another client (127.0.0.2) and the admin listener are asked once a second,
/// to show they keep being served.
/// </summary>
internal static class FloodScenarios
{
    /// <summary>The header timeout the flood suite starts the gateway with, to keep the slowloris scenario short.</summary>
    public const int HeaderTimeoutSeconds = 5;

    public static string Header => """
        | Flood | What the gateway did | Other client served | Admin UI served |
        |---|---|---|---|
        """;

    public static string Row(FloodResult result) => string.Create(CultureInfo.InvariantCulture,
        $"| {result.Scenario} | {result.Outcome} | {result.OthersServed.Ok}/{result.OthersServed.Sent} | {result.AdminServed.Ok}/{result.AdminServed.Sent} |");

    /// <summary>A self-signed certificate for <c>localhost</c>, written as PEM files for the gateway's file certificate.</summary>
    public static (string CertificatePath, string KeyPath) WriteCertificate(string folder)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));
        Directory.CreateDirectory(folder);
        var certificatePath = Path.Combine(folder, "localhost.crt");
        var keyPath = Path.Combine(folder, "localhost.key");
        File.WriteAllText(certificatePath, certificate.ExportCertificatePem());
        File.WriteAllText(keyPath, key.ExportPkcs8PrivateKeyPem());
        return (certificatePath, keyPath);
    }

    /// <summary>Asks another client and the admin listener once a second until <paramref name="stop"/>.</summary>
    private static async Task<((int, int) Others, (int, int) Admin)> WatchAsync(GatewayProcess gateway, CancellationToken stop)
    {
        int othersOk = 0, othersSent = 0, adminOk = 0, adminSent = 0;
        using var admin = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
        while (!stop.IsCancellationRequested)
        {
            othersSent++;
            if (await RawGetAsync(IPAddress.Parse("127.0.0.2"), gateway.HttpPort).ConfigureAwait(false) is { } answer && answer.StartsWith("HTTP/1.1 200", StringComparison.Ordinal))
            {
                othersOk++;
            }

            adminSent++;
            try
            {
                using var response = await admin.GetAsync(new Uri($"http://127.0.0.1:{gateway.AdminPort}/healthz"), CancellationToken.None).ConfigureAwait(false);
                adminOk += (int)response.StatusCode < 500 ? 1 : 0;
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
            {
                // not answered
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(1), stop).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        return ((othersOk, othersSent), (adminOk, adminSent));
    }

    /// <summary>A GET from <paramref name="from"/> on a new connection; the start of the answer, or null.</summary>
    private static async Task<string?> RawGetAsync(IPAddress from, int port)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            socket.Bind(new IPEndPoint(from, 0));
            await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, port), timeout.Token).ConfigureAwait(false);
            await socket.SendAsync("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"u8.ToArray(), SocketFlags.None, timeout.Token).ConfigureAwait(false);
            var buffer = new byte[64];
            var read = await socket.ReceiveAsync(buffer, SocketFlags.None, timeout.Token).ConfigureAwait(false);
            return read == 0 ? null : Encoding.ASCII.GetString(buffer, 0, read);
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException)
        {
            return null;
        }
    }

    /// <summary>Opens <paramref name="count"/> connections from 127.0.0.1 at once and keeps them open with a request in progress.</summary>
    public static async Task<FloodResult> ConnectionsAsync(GatewayProcess gateway, int count, CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var watch = WatchAsync(gateway, stop.Token);
        var sockets = new List<Socket>();
        var open = 0;
        var refused = 0;
        try
        {
            await Parallel.ForAsync(0, count, new ParallelOptions { MaxDegreeOfParallelism = 64, CancellationToken = cancellationToken }, async (_, ct) =>
            {
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, gateway.HttpPort), ct).ConfigureAwait(false);
                    await socket.SendAsync("GET / HTTP/1.1\r\nHost: localhost\r\n"u8.ToArray(), SocketFlags.None, ct).ConfigureAwait(false);
                    lock (sockets)
                    {
                        sockets.Add(socket);
                    }
                }
                catch (SocketException)
                {
                    Interlocked.Increment(ref refused);
                    socket.Dispose();
                }
            }).ConfigureAwait(false);

            // A refused connection is closed by the gateway at once: it reads end-of-stream or a reset.
            await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
            foreach (var socket in sockets)
            {
                var closed = socket.Poll(0, SelectMode.SelectRead) && socket.Available == 0;
                if (closed)
                {
                    refused++;
                }
                else
                {
                    open++;
                }
            }

            await Task.Delay(TimeSpan.FromSeconds(3), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await stop.CancelAsync().ConfigureAwait(false);
            sockets.ForEach(s => s.Dispose());
        }

        var (others, admin) = await watch.ConfigureAwait(false);
        return new FloodResult(
            string.Create(CultureInfo.InvariantCulture, $"{count} connections from one address at once"),
            string.Create(CultureInfo.InvariantCulture, $"{open} kept open, {refused} refused (limit 100 per address, 50 new per second)"),
            others, admin);
    }

    /// <summary><paramref name="count"/> connections that send their headers one byte every second.</summary>
    public static async Task<FloodResult> SlowlorisAsync(GatewayProcess gateway, int count, CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var watch = WatchAsync(gateway, stop.Token);
        var header = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n"u8.ToArray();
        var lifetimes = new List<double>();
        var stillOpen = 0;
        await Parallel.ForAsync(0, count, new ParallelOptions { MaxDegreeOfParallelism = count, CancellationToken = cancellationToken }, async (i, ct) =>
        {
            // 25 addresses, 4 connections each: under the per-address limits, so only the header timeout ends them.
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(IPAddress.Parse(string.Create(CultureInfo.InvariantCulture, $"127.0.1.{(i % 25) + 1}")), 0));
            await Task.Delay(TimeSpan.FromMilliseconds(i * 20), ct).ConfigureAwait(false);
            await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, gateway.HttpPort), ct).ConfigureAwait(false);
            var started = Stopwatch.GetTimestamp();
            try
            {
                for (var b = 0; b < header.Length; b++)
                {
                    await socket.SendAsync(header.AsMemory(b, 1), SocketFlags.None, ct).ConfigureAwait(false);
                    if (socket.Poll(0, SelectMode.SelectRead))
                    {
                        break; // the gateway answered (408) or closed the connection
                    }

                    await Task.Delay(TimeSpan.FromSeconds(1), ct).ConfigureAwait(false);
                }

                lock (lifetimes)
                {
                    if (socket.Poll(0, SelectMode.SelectRead))
                    {
                        lifetimes.Add(Stopwatch.GetElapsedTime(started).TotalSeconds);
                    }
                    else
                    {
                        stillOpen++;
                    }
                }
            }
            catch (SocketException)
            {
                lock (lifetimes)
                {
                    lifetimes.Add(Stopwatch.GetElapsedTime(started).TotalSeconds);
                }
            }
        }).ConfigureAwait(false);

        await stop.CancelAsync().ConfigureAwait(false);
        var (others, admin) = await watch.ConfigureAwait(false);
        var outcome = lifetimes.Count == 0
            ? "none disconnected"
            : string.Create(CultureInfo.InvariantCulture,
                $"{lifetimes.Count} disconnected after {lifetimes.Min():0.0}–{lifetimes.Max():0.0} s (header timeout {HeaderTimeoutSeconds} s), {stillOpen} still open");
        return new FloodResult(string.Create(CultureInfo.InvariantCulture, $"Slowloris: {count} connections sending a header byte per second"), outcome, others, admin);
    }

    /// <summary>
    /// HTTP/2 rapid reset (CVE-2023-44487) on one TLS connection: opens streams and cancels each at once, as fast as
    /// possible, for <paramref name="seconds"/> seconds or until the gateway closes the connection.
    /// </summary>
    /// <param name="certificatePath">The gateway's self-signed certificate: the only one this client accepts.</param>
    public static async Task<FloodResult> RapidResetAsync(GatewayProcess gateway, int httpsPort, string certificatePath, int seconds, CancellationToken cancellationToken)
    {
        using var expected = X509Certificate2.CreateFromPem(File.ReadAllText(certificatePath));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var watch = WatchAsync(gateway, stop.Token);
        string outcome;
        var streams = 0;
        var clock = Stopwatch.StartNew();
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, httpsPort, cancellationToken).ConfigureAwait(false);
            await using var tls = new SslStream(tcp.GetStream(), false,
                (_, certificate, _, _) => certificate is not null && string.Equals(certificate.GetCertHashString(), expected.Thumbprint, StringComparison.OrdinalIgnoreCase));
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                ApplicationProtocols = [SslApplicationProtocol.Http2],
            }, cancellationToken).ConfigureAwait(false);
            if (tls.NegotiatedApplicationProtocol != SslApplicationProtocol.Http2)
            {
                throw new InvalidOperationException("The gateway did not offer HTTP/2.");
            }

            await tls.WriteAsync("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8.ToArray(), cancellationToken).ConfigureAwait(false);
            await tls.WriteAsync(Frame(0x4, 0, 0, []), cancellationToken).ConfigureAwait(false); // SETTINGS

            // HPACK: :method GET, :scheme https, :path /, :authority localhost (literal, not indexed).
            byte[] headers = [0x82, 0x87, 0x84, 0x01, 9, .. "localhost"u8];
            var closedBy = ReadUntilClosedAsync(tls, cancellationToken);
            var batch = new MemoryStream();
            for (var id = 1; clock.Elapsed < TimeSpan.FromSeconds(seconds) && !closedBy.IsCompleted; id += 2)
            {
                batch.Write(Frame(0x1, 0x5, id, headers)); // HEADERS, END_STREAM | END_HEADERS
                batch.Write(Frame(0x3, 0, id, [0, 0, 0, 0x8])); // RST_STREAM, CANCEL
                streams++;
                if (streams % 100 == 0)
                {
                    await tls.WriteAsync(batch.ToArray(), cancellationToken).ConfigureAwait(false);
                    batch.SetLength(0);
                }
            }

            var how = closedBy.IsCompleted ? await closedBy.ConfigureAwait(false) : null;
            outcome = how is not null
                ? string.Create(CultureInfo.InvariantCulture, $"connection closed by the gateway after {streams:N0} streams in {clock.Elapsed.TotalSeconds:0.0} s ({how})")
                : string.Create(CultureInfo.InvariantCulture, $"connection still open after {streams:N0} streams in {seconds} s");
        }
        catch (Exception ex) when (ex is IOException or SocketException or InvalidOperationException or System.Security.Authentication.AuthenticationException)
        {
            outcome = string.Create(CultureInfo.InvariantCulture, $"connection closed by the gateway after {streams:N0} streams in {clock.Elapsed.TotalSeconds:0.0} s ({ex.GetType().Name})");
        }

        await stop.CancelAsync().ConfigureAwait(false);
        var (others, admin) = await watch.ConfigureAwait(false);
        return new FloodResult("HTTP/2 rapid reset: streams opened and cancelled on one connection", outcome, others, admin);
    }

    /// <summary>Reads frames until the connection ends; says how (GOAWAY with its error code, or closed).</summary>
    private static async Task<string> ReadUntilClosedAsync(Stream stream, CancellationToken cancellationToken)
    {
        var header = new byte[9];
        string? goAway = null;
        try
        {
            while (true)
            {
                await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
                var length = (header[0] << 16) | (header[1] << 8) | header[2];
                var payload = new byte[length];
                await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
                if (header[3] == 0x7 && length >= 8) // GOAWAY
                {
                    var code = (payload[4] << 24) | (payload[5] << 16) | (payload[6] << 8) | payload[7];
                    goAway = code == 0xb ? "GOAWAY ENHANCE_YOUR_CALM" : string.Create(CultureInfo.InvariantCulture, $"GOAWAY 0x{code:x}");
                }
            }
        }
        catch (Exception ex) when (ex is EndOfStreamException or IOException or ObjectDisposedException)
        {
            return goAway ?? "closed";
        }
    }

    private static byte[] Frame(byte type, byte flags, int stream, ReadOnlySpan<byte> payload)
    {
        var frame = new byte[9 + payload.Length];
        frame[0] = (byte)(payload.Length >> 16);
        frame[1] = (byte)(payload.Length >> 8);
        frame[2] = (byte)payload.Length;
        frame[3] = type;
        frame[4] = flags;
        frame[5] = (byte)((stream >> 24) & 0x7F);
        frame[6] = (byte)(stream >> 16);
        frame[7] = (byte)(stream >> 8);
        frame[8] = (byte)stream;
        payload.CopyTo(frame.AsSpan(9));
        return frame;
    }
}
