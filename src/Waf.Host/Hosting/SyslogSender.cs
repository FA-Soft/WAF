using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Web;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// Sends the events of one destination of the event export (step 76) to its syslog server, over UDP, TCP or TLS. Off the
/// request path: events wait in a bounded queue; when it is full (the server slow or unreachable) new events are dropped
/// and counted. A failed batch is sent again after a reconnect, with back-off from 1 second up to a minute.
/// </summary>
internal sealed partial class SyslogSender : IAsyncDisposable
{
    /// <summary>Most messages written at once.</summary>
    public const int MaxBatch = 200;

    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan WriteTimeout = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan MaxBackOff = TimeSpan.FromMinutes(1);

    private readonly Channel<ExportItem> _queue;
    private readonly byte[]? _clientPfx;
    private readonly X509Certificate2? _trustedCa;
    private readonly string _gateway;
    private readonly Func<long> _version;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;

    private Connection? _connection;
    private long _sent;
    private long _dropped;
    private volatile bool _connected;
    private volatile string? _lastError;
    private long _lastErrorTicks;
    private long _lastSentTicks;

    public SyslogSender(
        EventExportDestination settings, byte[]? clientPfx, int capacity, string gateway, Func<long> version, TimeProvider time, ILogger logger)
    {
        Settings = settings;
        Filter = ParseFilter(settings.Filter);
        Format = settings.Format == "cef" ? ExportFormat.Cef : ExportFormat.Json;
        _clientPfx = clientPfx;
        _trustedCa = TrustedCa(settings.TrustedCaPem);
        _gateway = gateway;
        _version = version;
        _time = time;
        _logger = logger;
        _queue = Channel.CreateBounded<ExportItem>(new BoundedChannelOptions(capacity)
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait, // TryWrite fails when full: the event is dropped and counted
        });
        _loop = Task.Run(() => RunAsync(_stop.Token));
    }

    public EventExportDestination Settings { get; }

    public ExportFilter Filter { get; }

    public ExportFormat Format { get; }

    public long Dropped => Interlocked.Read(ref _dropped);

    public long Sent => Interlocked.Read(ref _sent);

    public EventExportStatus Status => new(
        _connected, Sent, Dropped, _queue.Reader.Count, _lastError, Ticks(Interlocked.Read(ref _lastErrorTicks)), Ticks(Interlocked.Read(ref _lastSentTicks)));

    /// <summary>Queues an event; false (and counted) when the queue is full. Never blocks.</summary>
    public bool TryEnqueue(ExportItem item)
    {
        if (_queue.Writer.TryWrite(item))
        {
            return true;
        }

        Interlocked.Increment(ref _dropped);
        return false;
    }

    public static ExportFilter ParseFilter(string filter) => filter switch
    {
        "all" => ExportFilter.All,
        "security" => ExportFilter.Security,
        _ => ExportFilter.Blocked,
    };

    /// <summary>The CA certificate of a PEM text; null when empty or not readable.</summary>
    public static X509Certificate2? TrustedCa(string? pem)
    {
        if (string.IsNullOrWhiteSpace(pem))
        {
            return null;
        }

        try
        {
            return X509Certificate2.CreateFromPem(pem);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    /// <summary>Sends one test event over a new connection (not through the queue) and says how it went, in plain words.</summary>
    public async Task<EventExportTestResult> TestAsync(SecurityEvent test, CancellationToken cancellationToken)
    {
        var message = SyslogMessages.Build(new ExportItem(null, test), Format, _gateway, _version());
        Connection? connection = null;
        try
        {
            connection = await ConnectAsync(cancellationToken).ConfigureAwait(false);
            await connection.SendAsync([message], cancellationToken).ConfigureAwait(false);
            return Settings.Transport switch
            {
                "udp" => new(true, Text.F("Sent to {0} port {1} over UDP. UDP does not confirm delivery: check that the test event arrived.", Settings.Host, Settings.Port)),
                "tls" => new(true, Text.F("Sent to {0} port {1} over TLS; the server's certificate was accepted. Check that the test event arrived.", Settings.Host, Settings.Port)),
                _ => new(true, Text.F("Sent to {0} port {1} over TCP. Check that the test event arrived.", Settings.Host, Settings.Port)),
            };
        }
#pragma warning disable CA1031 // The page shows every problem in plain words.
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
#pragma warning restore CA1031
        {
            return new(false, Describe(ex, connection?.CertificateProblem ?? _lastCertificateProblem));
        }
        finally
        {
            if (connection is not null)
            {
                await connection.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _queue.Writer.TryComplete();
        await _stop.CancelAsync().ConfigureAwait(false);
        try
        {
            await _loop.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // stopped
        }

        if (_connection is not null)
        {
            await _connection.DisposeAsync().ConfigureAwait(false);
            _connection = null;
        }

        _trustedCa?.Dispose();
        _stop.Dispose();
    }

    private string? _lastCertificateProblem;

    private static DateTimeOffset? Ticks(long ticks) => ticks == 0 ? null : new DateTimeOffset(ticks, TimeSpan.Zero);

    private async Task RunAsync(CancellationToken stop)
    {
        var batch = new List<ExportItem>(MaxBatch);
        var backOff = TimeSpan.FromSeconds(1);
        while (!stop.IsCancellationRequested)
        {
            if (batch.Count == 0)
            {
                if (!await _queue.Reader.WaitToReadAsync(stop).ConfigureAwait(false))
                {
                    return;
                }

                while (batch.Count < MaxBatch && _queue.Reader.TryRead(out var item))
                {
                    batch.Add(item);
                }
            }

            try
            {
                if (_connection is { } open && open.ClosedByPeer())
                {
                    await open.DisposeAsync().ConfigureAwait(false);
                    _connection = null;
                }

                _connection ??= await ConnectAsync(stop).ConfigureAwait(false);
                var version = _version();
                var messages = batch.ConvertAll(item => SyslogMessages.Build(item, Format, _gateway, version));
                await _connection.SendAsync(messages, stop).ConfigureAwait(false);
                _connected = true;
                Interlocked.Add(ref _sent, batch.Count);
                Interlocked.Exchange(ref _lastSentTicks, _time.GetUtcNow().UtcTicks);
                batch.Clear();
                if (_lastError is not null)
                {
                    LogRecovered(_logger, Settings.Name);
                    _lastError = null;
                }

                backOff = TimeSpan.FromSeconds(1);
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
                return;
            }
#pragma warning disable CA1031 // A syslog server's problem never stops the gateway; the page shows it.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                var problem = Describe(ex, _connection?.CertificateProblem ?? _lastCertificateProblem);
                if (problem != _lastError)
                {
                    LogSendFailed(_logger, Settings.Name, problem, ex);
                }

                _lastError = problem;
                _connected = false;
                Interlocked.Exchange(ref _lastErrorTicks, _time.GetUtcNow().UtcTicks);
                if (_connection is not null)
                {
                    await _connection.DisposeAsync().ConfigureAwait(false);
                    _connection = null;
                }

                await Task.Delay(backOff, _time, stop).ConfigureAwait(false);
                backOff = TimeSpan.FromTicks(Math.Min(backOff.Ticks * 2, MaxBackOff.Ticks));
            }
        }
    }

    /// <summary>A problem in plain words (English; translated where it is shown).</summary>
    private string Describe(Exception ex, string? certificateProblem) => ex switch
    {
        AuthenticationException when certificateProblem is not null =>
            Text.F("The server's certificate was refused: {0}.", certificateProblem),
        AuthenticationException => Text.F("The TLS connection failed: {0}", ex.Message),
        SocketException { SocketErrorCode: SocketError.HostNotFound or SocketError.NoData or SocketError.TryAgain } =>
            Text.F("The name {0} was not found (DNS).", Settings.Host),
        SocketException { SocketErrorCode: SocketError.ConnectionRefused } =>
            Text.F("{0} refused the connection on port {1}: no syslog server listens there.", Settings.Host, Settings.Port),
        SocketException { SocketErrorCode: SocketError.TimedOut } or OperationCanceledException or TimeoutException =>
            Text.F("{0} port {1} did not answer in time.", Settings.Host, Settings.Port),
        IOException { InnerException: SocketException inner } => Describe(inner, certificateProblem),
        IOException => Text.F("The connection to {0} was closed: {1}", Settings.Host, ex.Message),
        SocketException socket => Text.F("{0} port {1} could not be reached: {2}", Settings.Host, Settings.Port, socket.Message),
        _ => Text.F("Sending failed: {0}", ex.Message),
    };

    private async Task<Connection> ConnectAsync(CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(ConnectTimeout);
        if (Settings.Transport == "udp")
        {
            var addresses = await System.Net.Dns.GetHostAddressesAsync(Settings.Host, timeout.Token).ConfigureAwait(false);
            var address = addresses.FirstOrDefault() ?? throw new SocketException((int)SocketError.HostNotFound);
            var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                await socket.ConnectAsync(address, Settings.Port, timeout.Token).ConfigureAwait(false);
            }
            catch
            {
                socket.Dispose();
                throw;
            }

            return new Connection(socket, null, null, Settings.Framing == "newline");
        }

        var client = new TcpClient { NoDelay = true };
        try
        {
            await client.ConnectAsync(Settings.Host, Settings.Port, timeout.Token).ConfigureAwait(false);
            Stream stream = client.GetStream();
            var connection = new Connection(null, client, stream, Settings.Framing == "newline");
            if (Settings.Transport == "tls")
            {
                var tls = new SslStream(stream, leaveInnerStreamOpen: false);
                connection.Stream = tls;
                X509Certificate2? certificate = null;
                if (_clientPfx is not null)
                {
                    // Windows (SChannel) cannot use an ephemeral key for a client certificate; disposing removes the key again.
                    certificate = X509CertificateLoader.LoadPkcs12(_clientPfx, null,
                        OperatingSystem.IsWindows() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet);
                    connection.ClientCertificate = certificate;
                }

                _lastCertificateProblem = null;
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = Settings.Host,
                    ClientCertificates = certificate is null ? null : [certificate],
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    RemoteCertificateValidationCallback = (_, server, chain, errors) =>
                    {
                        var problem = CertificateProblem(_trustedCa, server, chain, errors);
                        connection.CertificateProblem = problem;
                        _lastCertificateProblem = problem;
                        return problem is null;
                    },
                }, timeout.Token).ConfigureAwait(false);
            }

            return connection;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Why the server's certificate is not accepted; null when it is: it must be valid for the host name, and signed by
    /// a CA the system trusts, or by <paramref name="trustedCa"/> when one is set (it may also be the server's own
    /// self-signed certificate).
    /// </summary>
    internal static string? CertificateProblem(X509Certificate2? trustedCa, X509Certificate? server, X509Chain? chain, SslPolicyErrors errors)
    {
        if (errors == SslPolicyErrors.None)
        {
            return null;
        }

        if (server is null || errors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
        {
            return Text.N("the server sent no certificate");
        }

        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
        {
            return Text.N("it is not made out to this host name");
        }

        if (trustedCa is null)
        {
            var status = chain?.ChainStatus.Select(s => s.Status.ToString()).FirstOrDefault() ?? errors.ToString();
            return Text.F("it is not signed by a CA this machine trusts ({0}); add the CA of your syslog server", status);
        }

        using var leaf = X509CertificateLoader.LoadCertificate(server.GetRawCertData());
        using var custom = new X509Chain();
        custom.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        custom.ChainPolicy.CustomTrustStore.Add(trustedCa);
        custom.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        if (chain is not null)
        {
            foreach (var element in chain.ChainElements)
            {
                custom.ChainPolicy.ExtraStore.Add(element.Certificate);
            }
        }

        return custom.Build(leaf)
            ? null
            : Text.F("it is not signed by the CA entered for this destination ({0})", custom.ChainStatus.Select(s => s.Status.ToString()).FirstOrDefault() ?? "unknown");
    }

    [LoggerMessage(EventId = 480, Level = LogLevel.Warning, Message = "Event export to {Destination}: {Problem}")]
    private static partial void LogSendFailed(ILogger logger, string destination, string problem, Exception exception);

    [LoggerMessage(EventId = 481, Level = LogLevel.Information, Message = "Event export to {Destination}: sending again.")]
    private static partial void LogRecovered(ILogger logger, string destination);

    /// <summary>An open connection: a UDP socket, or a TCP stream (TLS on top of it for <c>tls</c>).</summary>
    private sealed class Connection(Socket? udp, TcpClient? tcp, Stream? stream, bool newline) : IAsyncDisposable
    {
        public Stream? Stream { get; set; } = stream;

        public X509Certificate2? ClientCertificate { get; set; }

        public string? CertificateProblem { get; set; }

        /// <summary>TCP: the server closed the connection (it is readable with nothing to read).</summary>
        public bool ClosedByPeer()
        {
            var socket = tcp?.Client;
            try
            {
                return socket is not null && socket.Poll(0, SelectMode.SelectRead) && socket.Available == 0;
            }
            catch (SocketException)
            {
                return true;
            }
            catch (ObjectDisposedException)
            {
                return true;
            }
        }

        public async Task SendAsync(IReadOnlyList<byte[]> messages, CancellationToken cancellationToken)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(WriteTimeout);
            if (udp is not null)
            {
                foreach (var message in messages)
                {
                    await udp.SendAsync(message, SocketFlags.None, timeout.Token).ConfigureAwait(false);
                }

                return;
            }

            // TCP and TLS: octet counting ("LENGTH SP MESSAGE", RFC 6587 / 5425) or one message per line.
            using var buffer = new MemoryStream();
            foreach (var message in messages)
            {
                if (!newline)
                {
                    buffer.Write(Encoding.ASCII.GetBytes(message.Length.ToString(CultureInfo.InvariantCulture) + " "));
                }

                buffer.Write(message);
                if (newline)
                {
                    buffer.WriteByte((byte)'\n');
                }
            }

            await Stream!.WriteAsync(buffer.GetBuffer().AsMemory(0, (int)buffer.Length), timeout.Token).ConfigureAwait(false);
            await Stream.FlushAsync(timeout.Token).ConfigureAwait(false);
        }

        public async ValueTask DisposeAsync()
        {
            if (Stream is not null)
            {
                await CloseGracefullyAsync().ConfigureAwait(false);
                await Stream.DisposeAsync().ConfigureAwait(false);
            }

            tcp?.Dispose();
            udp?.Dispose();
            ClientCertificate?.Dispose();
        }

        /// <summary>
        /// Closes TCP and TLS in order, so the server keeps what was sent: a TLS close-notify, the end of sending, then
        /// reading until the server closes too (at most 2 seconds). Closing a socket with unread data (TLS 1.3 sends
        /// session tickets after the handshake, which nothing here reads) resets the connection, and the server then
        /// throws away the messages it had not read yet.
        /// </summary>
        private async Task CloseGracefullyAsync()
        {
            if (tcp?.Client is not { Connected: true } socket)
            {
                return;
            }

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            try
            {
                if (Stream is SslStream tls)
                {
                    await tls.ShutdownAsync().WaitAsync(timeout.Token).ConfigureAwait(false);
                }

                socket.Shutdown(SocketShutdown.Send);
                var drain = new byte[4096];
                while (await socket.ReceiveAsync(drain, SocketFlags.None, timeout.Token).ConfigureAwait(false) > 0)
                {
                    // the server's last records (session tickets, its close-notify): discarded
                }
            }
#pragma warning disable CA1031 // Closing is best effort: a server that is gone or slow must not hold up the sender.
            catch (Exception)
#pragma warning restore CA1031
            {
                // reset or timed out: nothing more to do
            }
        }
    }
}
