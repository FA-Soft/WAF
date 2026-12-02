using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>
/// A syslog server for the event export tests (step 76): UDP, TCP or TLS on 127.0.0.1, with octet counting or one
/// message per line; over TLS it can require a client certificate. Collects the messages it receives.
/// </summary>
internal sealed class FakeSyslogServer : IAsyncDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private readonly List<string> _messages = [];
    private readonly Channel<string> _arrivals = Channel.CreateUnbounded<string>();
    private readonly UdpClient? _udp;
    private readonly TcpListener? _tcp;
    private readonly X509Certificate2? _certificate;
    private readonly bool _requireClientCertificate;
    private readonly bool _newline;
    private readonly Task _loop;

    private FakeSyslogServer(string transport, X509Certificate2? certificate, bool requireClientCertificate, bool newline)
    {
        _certificate = certificate;
        _requireClientCertificate = requireClientCertificate;
        _newline = newline;
        if (transport == "udp")
        {
            _udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            Port = ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;
            _loop = Task.Run(ReceiveUdpAsync);
        }
        else
        {
            _tcp = new TcpListener(IPAddress.Loopback, 0);
            _tcp.Start();
            Port = ((IPEndPoint)_tcp.LocalEndpoint).Port;
            _loop = Task.Run(AcceptAsync);
        }
    }

    public int Port { get; }

    /// <summary>The thumbprint of the client certificate the gateway presented (TLS); null when none.</summary>
    public string? ClientThumbprint { get; private set; }

    public static FakeSyslogServer Udp() => new("udp", null, false, false);

    public static FakeSyslogServer Tcp(bool newline = false) => new("tcp", null, false, newline);

    public static FakeSyslogServer Tls(X509Certificate2 certificate, bool requireClientCertificate = false) => new("tls", certificate, requireClientCertificate, false);

    /// <summary>Every message so far.</summary>
    public IReadOnlyList<string> Messages
    {
        get
        {
            lock (_messages)
            {
                return [.. _messages];
            }
        }
    }

    /// <summary>The first message (so far or arriving within <paramref name="timeout"/>) that matches.</summary>
    public async Task<string> WaitForAsync(Func<string, bool> match, TimeSpan timeout, CancellationToken cancellationToken)
    {
        if (Messages.FirstOrDefault(match) is { } seen)
        {
            return seen;
        }

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout);
        try
        {
            while (true)
            {
                var message = await _arrivals.Reader.ReadAsync(limit.Token);
                if (match(message))
                {
                    return message;
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"No matching message within {timeout}. Received:\n{string.Join('\n', Messages)}");
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _udp?.Dispose();
        _tcp?.Stop();
        try
        {
            await _loop;
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
        {
            // stopped
        }

        _stop.Dispose();
    }

    private void Add(string message)
    {
        lock (_messages)
        {
            _messages.Add(message);
        }

        _arrivals.Writer.TryWrite(message);
    }

    private async Task ReceiveUdpAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            var datagram = await _udp!.ReceiveAsync(_stop.Token);
            Add(Encoding.UTF8.GetString(datagram.Buffer));
        }
    }

    private async Task AcceptAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            var client = await _tcp!.AcceptTcpClientAsync(_stop.Token);
            _ = Task.Run(() => ServeAsync(client));
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                Stream stream = client.GetStream();
                if (_certificate is not null)
                {
                    var tls = new SslStream(stream, false);
                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = _certificate,
                        ClientCertificateRequired = _requireClientCertificate,
                        RemoteCertificateValidationCallback = (_, certificate, _, _) => !_requireClientCertificate || certificate is not null,
                        EnabledSslProtocols = SslProtocols.None,
                    }, _stop.Token);
                    if (tls.RemoteCertificate is { } presented)
                    {
                        ClientThumbprint = presented.GetCertHashString();
                    }

                    stream = tls;
                }

                await ReadFramesAsync(stream);
            }
            catch (Exception ex) when (ex is IOException or AuthenticationException or OperationCanceledException or ObjectDisposedException)
            {
                // the gateway closed the connection, or the handshake failed
            }
        }
    }

    /// <summary>Octet counting ("LENGTH SP MESSAGE") or one message per line.</summary>
    private async Task ReadFramesAsync(Stream stream)
    {
        var buffer = new List<byte>();
        var chunk = new byte[8192];
        while (true)
        {
            var read = await stream.ReadAsync(chunk, _stop.Token);
            if (read == 0)
            {
                return;
            }

            buffer.AddRange(chunk.AsSpan(0, read).ToArray());
            while (true)
            {
                if (_newline)
                {
                    var end = buffer.IndexOf((byte)'\n');
                    if (end < 0)
                    {
                        break;
                    }

                    Add(Encoding.UTF8.GetString([.. buffer.Take(end)]));
                    buffer.RemoveRange(0, end + 1);
                }
                else
                {
                    var space = buffer.IndexOf((byte)' ');
                    if (space < 0)
                    {
                        break;
                    }

                    var length = int.Parse(Encoding.ASCII.GetString([.. buffer.Take(space)]), CultureInfo.InvariantCulture);
                    if (buffer.Count < space + 1 + length)
                    {
                        break;
                    }

                    Add(Encoding.UTF8.GetString([.. buffer.Skip(space + 1).Take(length)]));
                    buffer.RemoveRange(0, space + 1 + length);
                }
            }
        }
    }
}
