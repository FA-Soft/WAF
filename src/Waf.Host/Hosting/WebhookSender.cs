using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Web;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// Delivers the alerts of one webhook (step 76.2): an HTTPS POST of the body in its format, signed with HMAC-SHA256.
/// Alerts wait in a small bounded queue; a delivery that fails on the network, a timeout, 408, 429 or a 5xx answer is
/// tried again after 2, 4, 8 and 16 seconds (or the Retry-After the webhook asks for, up to a minute), then dropped and
/// counted. Every attempt of one alert has the same delivery id.
/// </summary>
internal sealed partial class WebhookSender : IAsyncDisposable
{
    /// <summary>Alerts that wait before new ones are dropped.</summary>
    public const int Capacity = 100;

    public static readonly TimeSpan[] RetryDelays = [TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(4), TimeSpan.FromSeconds(8), TimeSpan.FromSeconds(16)];

    private static readonly TimeSpan MaxRetryAfter = TimeSpan.FromMinutes(1);

    private readonly Channel<Alert> _queue = Channel.CreateBounded<Alert>(new BoundedChannelOptions(Capacity)
    {
        SingleReader = true,
        FullMode = BoundedChannelFullMode.Wait, // TryWrite fails when full: the alert is dropped and counted
    });

    private readonly Uri _url;
    private readonly string _secret;
    private readonly HttpClient _http;
    private readonly string _gateway;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;
    private readonly HashSet<string> _kinds;

    private long _sent;
    private long _dropped;
    private volatile string? _lastError;
    private long _lastErrorTicks;
    private long _lastSentTicks;

    public WebhookSender(WebhookDestination settings, string url, string secret, HttpClient http, string gateway, TimeProvider time, ILogger logger)
    {
        Settings = settings;
        _url = new Uri(url);
        _secret = secret;
        _http = http;
        _gateway = gateway;
        _time = time;
        _logger = logger;
        _kinds = [.. settings.AlertList];
        _loop = Task.Run(() => RunAsync(_stop.Token));
    }

    public WebhookDestination Settings { get; }

    public long Sent => Interlocked.Read(ref _sent);

    public long Dropped => Interlocked.Read(ref _dropped);

    public WebhookStatus Status => new(Sent, Dropped, _lastError, Ticks(Interlocked.Read(ref _lastErrorTicks)), Ticks(Interlocked.Read(ref _lastSentTicks)));

    /// <summary>Whether this webhook receives alerts of <paramref name="kind"/>.</summary>
    public bool Wants(string kind) => _kinds.Contains(kind);

    /// <summary>Queues an alert; false (and counted) when the queue is full. Never blocks.</summary>
    public bool TryEnqueue(Alert alert)
    {
        if (_queue.Writer.TryWrite(alert))
        {
            return true;
        }

        Interlocked.Increment(ref _dropped);
        return false;
    }

    /// <summary>Posts one alert now, once (no retries), and says how it went in plain words.</summary>
    public async Task<EventExportTestResult> TestAsync(Alert alert, CancellationToken cancellationToken)
    {
        var (ok, _, _, problem) = await PostAsync(alert, Guid.NewGuid().ToString("N"), cancellationToken).ConfigureAwait(false);
        return ok
            ? new(true, Text.F("The webhook at {0} accepted the test alert. Check that it arrived.", _url.Host))
            : new(false, problem!);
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

        _stop.Dispose();
    }

    private static DateTimeOffset? Ticks(long ticks) => ticks == 0 ? null : new DateTimeOffset(ticks, TimeSpan.Zero);

    private async Task RunAsync(CancellationToken stop)
    {
        try
        {
            await foreach (var alert in _queue.Reader.ReadAllAsync(stop).ConfigureAwait(false))
            {
                var delivery = Guid.NewGuid().ToString("N");
                for (var attempt = 0; ; attempt++)
                {
                    var (ok, retry, retryAfter, problem) = await PostAsync(alert, delivery, stop).ConfigureAwait(false);
                    if (ok)
                    {
                        Interlocked.Increment(ref _sent);
                        Interlocked.Exchange(ref _lastSentTicks, _time.GetUtcNow().UtcTicks);
                        _lastError = null;
                        break;
                    }

                    if (problem != _lastError)
                    {
                        LogFailed(_logger, Settings.Name, problem!);
                    }

                    _lastError = problem;
                    Interlocked.Exchange(ref _lastErrorTicks, _time.GetUtcNow().UtcTicks);
                    if (!retry || attempt >= RetryDelays.Length)
                    {
                        Interlocked.Increment(ref _dropped);
                        break;
                    }

                    var wait = retryAfter is { } asked && asked > RetryDelays[attempt] ? (asked < MaxRetryAfter ? asked : MaxRetryAfter) : RetryDelays[attempt];
                    await Task.Delay(wait, _time, stop).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            // stopped
        }
    }

    /// <summary>One attempt: whether it worked, whether to try again (and after how long the webhook asks), and the problem.</summary>
    private async Task<(bool Ok, bool Retry, TimeSpan? RetryAfter, string? Problem)> PostAsync(Alert alert, string delivery, CancellationToken cancellationToken)
    {
        var body = WebhookPayloads.Build(alert, Settings.Format, _gateway);
        var timestamp = _time.GetUtcNow().ToUnixTimeSeconds();
        using var request = new HttpRequestMessage(HttpMethod.Post, _url) { Content = new ByteArrayContent(body) };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        request.Headers.TryAddWithoutValidation(WebhookPayloads.TimestampHeader, timestamp.ToString(CultureInfo.InvariantCulture));
        request.Headers.TryAddWithoutValidation(WebhookPayloads.SignatureHeader, WebhookPayloads.Signature(_secret, timestamp, body));
        request.Headers.TryAddWithoutValidation(WebhookPayloads.EventHeader, alert.Name);
        request.Headers.TryAddWithoutValidation(WebhookPayloads.DeliveryHeader, delivery);
        try
        {
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (response.IsSuccessStatusCode)
            {
                return (true, false, null, null);
            }

            var status = (int)response.StatusCode;
            var retry = status is 408 or 429 || status >= 500;
            var after = response.Headers.RetryAfter?.Delta;
            var problem = status switch
            {
                >= 300 and < 400 => Text.F("The webhook at {0} answered {1} (a redirect, which is not followed): enter the final URL.", _url.Host, status),
                401 or 403 => Text.F("The webhook at {0} refused the alert ({1}): check the URL, it may have been removed or its key changed.", _url.Host, status),
                404 or 410 => Text.F("The webhook at {0} was not found ({1}): check the URL, it may have been removed.", _url.Host, status),
                _ when retry => Text.F("The webhook at {0} answered {1}; trying again.", _url.Host, status),
                _ => Text.F("The webhook at {0} refused the alert ({1}).", _url.Host, status),
            };
            return (false, retry, after, problem);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (false, true, null, Text.F("The webhook at {0} did not answer in time.", _url.Host));
        }
        catch (HttpRequestException ex)
        {
            return (false, true, null, Describe(ex));
        }
    }

    private string Describe(HttpRequestException ex) => ex.InnerException switch
    {
        AuthenticationException => Text.F("The certificate of {0} is not trusted: {1}", _url.Host, ex.InnerException.Message),
        SocketException { SocketErrorCode: SocketError.HostNotFound or SocketError.NoData or SocketError.TryAgain } =>
            Text.F("The name {0} was not found (DNS).", _url.Host),
        SocketException { SocketErrorCode: SocketError.ConnectionRefused } =>
            Text.F("{0} refused the connection: nothing answers on that address and port.", _url.Host),
        _ => Text.F("The webhook at {0} could not be reached: {1}", _url.Host, ex.Message),
    };

    [LoggerMessage(EventId = 486, Level = LogLevel.Warning, Message = "Alert webhook {Webhook}: {Problem}")]
    private static partial void LogFailed(ILogger logger, string webhook, string problem);
}
