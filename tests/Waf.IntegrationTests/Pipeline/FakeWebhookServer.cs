using System.Collections.Concurrent;
using System.Net;
using System.Threading.Channels;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>
/// A webhook receiver for the alert tests (step 76.2) on http://127.0.0.1: records every request (headers and body) and
/// answers with the queued status codes first, then 200.
/// </summary>
internal sealed class FakeWebhookServer : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly ConcurrentQueue<int> _answers = new();
    private readonly List<Received> _requests = [];
    private readonly Channel<Received> _arrivals = Channel.CreateUnbounded<Received>();

    /// <summary>One request: its headers and body.</summary>
    public sealed record Received(IReadOnlyDictionary<string, string> Headers, byte[] Body, int AnsweredWith)
    {
        public string Header(string name) => Headers.TryGetValue(name.ToLowerInvariant(), out var value) ? value : string.Empty;

        public string Text => System.Text.Encoding.UTF8.GetString(Body);
    }

    private FakeWebhookServer(WebApplication app) => _app = app;

    public string Url { get; private set; } = string.Empty;

    public IReadOnlyList<Received> Requests
    {
        get
        {
            lock (_requests)
            {
                return [.. _requests];
            }
        }
    }

    public static async Task<FakeWebhookServer> StartAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0));
        var app = builder.Build();
        var server = new FakeWebhookServer(app);
        app.Run(server.HandleAsync);
        await app.StartAsync();
        server.Url = app.Urls.First() + "/hooks/secret-token-xyz"; // the path stands for the key a Teams or Slack URL holds
        return server;
    }

    /// <summary>Answers the next requests with these status codes.</summary>
    public void AnswerNext(params int[] statuses)
    {
        foreach (var status in statuses)
        {
            _answers.Enqueue(status);
        }
    }

    /// <summary>The first request (so far or arriving within <paramref name="timeout"/>) that matches.</summary>
    public async Task<Received> WaitForAsync(Func<Received, bool> match, TimeSpan timeout, CancellationToken cancellationToken)
    {
        if (Requests.FirstOrDefault(match) is { } seen)
        {
            return seen;
        }

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout);
        try
        {
            while (true)
            {
                var request = await _arrivals.Reader.ReadAsync(limit.Token);
                if (match(request))
                {
                    return request;
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"No matching request within {timeout}. Received:\n{string.Join('\n', Requests.Select(r => r.Header("X-WAF-Event") + " " + r.Text))}");
        }
    }

    public async ValueTask DisposeAsync() => await _app.DisposeAsync();

    private async Task HandleAsync(HttpContext context)
    {
        using var body = new MemoryStream();
        await context.Request.Body.CopyToAsync(body);
        var status = _answers.TryDequeue(out var queued) ? queued : StatusCodes.Status200OK;
        var received = new Received(
            context.Request.Headers.ToDictionary(h => h.Key.ToLowerInvariant(), h => h.Value.ToString()), body.ToArray(), status);
        lock (_requests)
        {
            _requests.Add(received);
        }

        _arrivals.Writer.TryWrite(received);
        context.Response.StatusCode = status;
    }
}
