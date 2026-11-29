using System.Net;
using System.Net.Sockets;
using System.Text;

namespace FASoft.Waf.IntegrationTests.Proxy;

/// <summary>A message the fake mail server received.</summary>
public sealed record ReceivedMail(string From, IReadOnlyList<string> To, string Data, string? User, string? Password);

/// <summary>
/// A tiny SMTP server on a free loopback port, without encryption: EHLO, AUTH PLAIN and LOGIN, MAIL, RCPT, DATA, QUIT.
/// Enough for the gateway's mail sender (security "None", for a local relay) to deliver messages a test can read.
/// </summary>
public sealed class FakeSmtpServer : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly List<ReceivedMail> _received = [];
    private readonly Task _accepting;

    private FakeSmtpServer()
    {
        _listener.Start();
        _accepting = AcceptAsync();
    }

    public static FakeSmtpServer Start() => new();

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <summary>The account it accepts; null: any sign-in is accepted.</summary>
    public (string User, string Password)? Account { get; set; }

    public IReadOnlyList<ReceivedMail> Received
    {
        get
        {
            lock (_received)
            {
                return [.. _received];
            }
        }
    }

    private async Task AcceptAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_stop.Token);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                return;
            }

            _ = Task.Run(() => ServeAsync(client));
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        using var _ = client;
        var stream = client.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII);
        using var writer = new StreamWriter(stream, Encoding.ASCII) { NewLine = "\r\n", AutoFlush = true };
        string? from = null, user = null, password = null;
        var to = new List<string>();
        var authenticated = Account is null;

        async Task SayAsync(string line) => await writer.WriteLineAsync(line);

        try
        {
            await SayAsync("220 fake.local ESMTP");
            while (await reader.ReadLineAsync(_stop.Token) is { } line)
            {
                var command = line.Split(' ', 2)[0].ToUpperInvariant();
                switch (command)
                {
                    case "EHLO":
                    case "HELO":
                        await SayAsync("250-fake.local");
                        await SayAsync("250-AUTH PLAIN LOGIN");
                        await SayAsync("250 8BITMIME");
                        break;
                    case "AUTH":
                        var parts = line.Split(' ');
                        if (parts[1].Equals("PLAIN", StringComparison.OrdinalIgnoreCase))
                        {
                            var encoded = parts.Length > 2 ? parts[2] : await AskAsync(writer, reader, "334 ");
                            var fields = Encoding.UTF8.GetString(Convert.FromBase64String(encoded)).Split('\0');
                            (user, password) = (fields[1], fields[2]);
                        }
                        else
                        {
                            user = Encoding.UTF8.GetString(Convert.FromBase64String(await AskAsync(writer, reader, "334 VXNlcm5hbWU6")));
                            password = Encoding.UTF8.GetString(Convert.FromBase64String(await AskAsync(writer, reader, "334 UGFzc3dvcmQ6")));
                        }

                        authenticated = Account is not { } account || (account.User == user && account.Password == password);
                        await SayAsync(authenticated ? "235 2.7.0 Authentication successful" : "535 5.7.8 Authentication credentials invalid");
                        break;
                    case "MAIL":
                        if (!authenticated)
                        {
                            await SayAsync("530 5.7.0 Authentication required");
                            break;
                        }

                        from = Address(line);
                        to.Clear();
                        await SayAsync("250 OK");
                        break;
                    case "RCPT":
                        to.Add(Address(line));
                        await SayAsync("250 OK");
                        break;
                    case "DATA":
                        await SayAsync("354 End data with <CR><LF>.<CR><LF>");
                        var data = new StringBuilder();
                        while (await reader.ReadLineAsync(_stop.Token) is { } dataLine && dataLine != ".")
                        {
                            data.AppendLine(dataLine.StartsWith("..", StringComparison.Ordinal) ? dataLine[1..] : dataLine);
                        }

                        lock (_received)
                        {
                            _received.Add(new ReceivedMail(from ?? string.Empty, [.. to], data.ToString(), user, password));
                        }

                        await SayAsync("250 OK queued");
                        break;
                    case "QUIT":
                        await SayAsync("221 Bye");
                        return;
                    case "RSET":
                    case "NOOP":
                        await SayAsync("250 OK");
                        break;
                    default:
                        await SayAsync("502 Command not implemented");
                        break;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
        {
            // the client went away
        }
    }

    private async Task<string> AskAsync(StreamWriter writer, StreamReader reader, string prompt)
    {
        await writer.WriteLineAsync(prompt);
        return await reader.ReadLineAsync(_stop.Token) ?? string.Empty;
    }

    private static string Address(string line)
    {
        var start = line.IndexOf('<', StringComparison.Ordinal);
        var end = line.IndexOf('>', StringComparison.Ordinal);
        return start >= 0 && end > start ? line[(start + 1)..end] : line;
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        try
        {
            await _accepting;
        }
        catch (OperationCanceledException)
        {
        }

        _stop.Dispose();
    }
}
