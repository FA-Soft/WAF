using System.IO.Compression;
using System.Net;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.Proxy;
using FASoft.Waf.UnitTests.Engine;
using static FASoft.Waf.UnitTests.Engine.RuleBuilder;

namespace FASoft.Waf.UnitTests.Pipeline;

/// <summary>Body inspection on by default, per route, and what happens to bodies larger than the limit (step 63).</summary>
public class BodyPolicyTests
{
    private const int Limit = 1024;

    private readonly CapturingSink _events = new();
    private readonly WafEngineHolder _engines = new();
    private int _forwarded;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static GatewayConfiguration With(BodyTooLargeAction action, bool detectionOnly = false)
    {
        var configuration = Config();
        configuration.Settings.AttackDetection.MaxBodyBytes = Limit;
        configuration.Settings.AttackDetection.WhenBodyTooLarge = action;
        configuration.Settings.DetectionOnly = detectionOnly;
        return configuration;
    }

    private async Task<HttpContext> SendAsync(GatewayConfiguration configuration, byte[] body, string? contentEncoding = null, bool chunked = false)
    {
        _engines.Activate(WafEngine.Build(configuration, new ManualTimeProvider()));
        var middleware = new WafMiddleware(_ => { _forwarded++; return Task.CompletedTask; }, _engines, _events, TimeProvider.System, NullLogger<WafMiddleware>.Instance);

        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("198.51.100.7");
        context.Request.Method = "POST";
        context.Request.Host = new HostString("www.example.com");
        context.Request.Path = "/upload";
        context.Request.ContentType = "text/plain";
        context.Request.Body = new MemoryStream(body);
        if (chunked)
        {
            context.Request.Headers.TransferEncoding = "chunked";
        }
        else
        {
            context.Request.ContentLength = body.Length;
        }

        if (contentEncoding is not null)
        {
            context.Request.Headers.ContentEncoding = contentEncoding;
        }

        context.Response.Body = new MemoryStream();
        await middleware.InvokeAsync(context);
        return context;
    }

    private static byte[] Text(int length) => Encoding.ASCII.GetBytes(new string('a', length));

    // ---- defaults ----

    [Fact]
    public void Body_inspection_is_on_by_default_for_a_new_configuration()
    {
        Assert.True(new AttackDetectionSettings().InspectBody);
        Assert.Equal(BodyTooLargeAction.InspectFirstPart, new AttackDetectionSettings().WhenBodyTooLarge);
        Assert.True(GatewayConfigurationJson.Parse("""{ "Settings": { "AttackDetection": { "Enabled": true } } }""").Configuration!.Settings.AttackDetection.InspectBody);
    }

    [Fact]
    public void A_stored_configuration_keeps_body_inspection_off()
    {
        // Configurations are stored with every value written out, so one saved before step 63 says false explicitly.
        var stored = GatewayConfigurationJson.Serialize(new GatewayConfiguration { Settings = { AttackDetection = { InspectBody = false } } });

        Assert.Contains("\"InspectBody\": false", stored, StringComparison.Ordinal);
        Assert.False(GatewayConfigurationJson.Parse(stored).Configuration!.Settings.AttackDetection.InspectBody);
    }

    // ---- per route ----

    [Fact]
    public void A_route_overrides_only_what_it_sets()
    {
        var configuration = With(BodyTooLargeAction.LogOnly);
        configuration.Routes[0].Inspection = new RouteInspectionOptions { InspectBody = false };
        configuration.Routes[1].Inspection = new RouteInspectionOptions { MaxBodyBytes = 50, WhenBodyTooLarge = BodyTooLargeAction.Refuse };
        var engine = WafEngine.Build(configuration);

        Assert.Equal(new BodyInspectionPolicy(false, Limit, BodyTooLargeAction.LogOnly), engine.BodyPolicyFor("WEBSITE"));
        Assert.Equal(new BodyInspectionPolicy(true, 50, BodyTooLargeAction.Refuse), engine.BodyPolicyFor("api"));
        Assert.Equal(new BodyInspectionPolicy(true, Limit, BodyTooLargeAction.LogOnly), engine.BodyPolicyFor("other"));
        Assert.Equal(engine.GlobalBodyPolicy, engine.BodyPolicyFor(null));
    }

    [Fact]
    public void A_route_policy_decides_whether_the_body_is_inspected()
    {
        var global = new AttackDetector(new AttackDetectionSettings { InspectBody = false });
        var request = new FakeRequest { Method = "POST" };
        var body = new RequestBody("text/plain", "<script>alert(1)</script>"u8.ToArray());

        Assert.Null(global.Inspect(request, body));
        Assert.NotNull(global.Inspect(request, body, new BodyInspectionPolicy(true, Limit, BodyTooLargeAction.InspectFirstPart)));
        Assert.Null(new AttackDetector(new AttackDetectionSettings()).Inspect(request, body, new BodyInspectionPolicy(false, Limit, BodyTooLargeAction.InspectFirstPart)));
    }

    [Fact]
    public void Route_inspection_settings_are_validated()
    {
        var configuration = Config();
        configuration.Routes[0].Inspection = new RouteInspectionOptions { MaxBodyBytes = 0 };
        configuration.Routes[1].Inspection = new RouteInspectionOptions { WhenBodyTooLarge = (BodyTooLargeAction)7 };

        var errors = GatewayConfigurationValidator.Validate(configuration);

        Assert.Contains(errors, e => e.StartsWith("Route 'website': the largest body inspected", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.StartsWith("Route 'api': unknown choice", StringComparison.Ordinal));
    }

    [Fact]
    public void An_empty_route_section_is_not_written()
    {
        var configuration = Config();

        Assert.DoesNotContain("\"Inspection\"", GatewayConfigurationJson.Serialize(configuration), StringComparison.Ordinal);
        Assert.DoesNotContain("IsEmpty", GatewayConfigurationJson.Serialize(With(BodyTooLargeAction.Refuse)), StringComparison.Ordinal);
    }

    // ---- bodies larger than the limit ----

    [Theory]
    [InlineData(BodyTooLargeAction.InspectFirstPart)]
    [InlineData(BodyTooLargeAction.Refuse)]
    [InlineData(BodyTooLargeAction.LogOnly)]
    public async Task A_body_exactly_at_the_limit_is_inspected_and_forwarded(BodyTooLargeAction action)
    {
        var context = await SendAsync(With(action), Text(Limit));

        Assert.Equal((1, 200), (_forwarded, context.Response.StatusCode));
        Assert.Empty(_events.Events);
    }

    [Fact]
    public async Task One_byte_over_the_limit_is_inspected_in_part_by_default()
    {
        await SendAsync(With(BodyTooLargeAction.InspectFirstPart), Text(Limit + 1));

        Assert.Equal(1, _forwarded);
        Assert.Empty(_events.Events);
    }

    [Fact]
    public async Task One_byte_over_the_limit_is_refused_with_413()
    {
        var context = await SendAsync(With(BodyTooLargeAction.Refuse), Text(Limit + 1));

        Assert.Equal((0, StatusCodes.Status413PayloadTooLarge), (_forwarded, context.Response.StatusCode));
        context.Response.Body.Position = 0;
        Assert.Equal(WafMiddleware.BodyTooLargeMessage, await new StreamReader(context.Response.Body).ReadToEndAsync(Ct));
        var wafEvent = Assert.Single(_events.Events);
        Assert.Equal((WafEventKind.BodyTooLarge, BodyInspectionPolicy.RuleName, 413), (wafEvent.Kind, wafEvent.RuleName, wafEvent.StatusCode));
    }

    [Fact]
    public async Task One_byte_over_the_limit_is_forwarded_and_logged()
    {
        await SendAsync(With(BodyTooLargeAction.LogOnly), Text(Limit + 1));

        Assert.Equal(1, _forwarded);
        var wafEvent = Assert.Single(_events.Events);
        Assert.Equal((WafEventKind.BodyTooLargeLogged, 200), (wafEvent.Kind, wafEvent.StatusCode));
        Assert.Contains("1,024 bytes", wafEvent.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Refusing_is_only_reported_in_detection_only_mode()
    {
        await SendAsync(With(BodyTooLargeAction.Refuse, detectionOnly: true), Text(Limit + 1));

        Assert.Equal(1, _forwarded);
        Assert.Equal(WafEventKind.BodyTooLargeDetected, Assert.Single(_events.Events).Kind);
    }

    [Fact]
    public async Task A_chunked_body_without_content_length_is_measured_too()
    {
        var context = await SendAsync(With(BodyTooLargeAction.Refuse), Text(Limit + 1), chunked: true);

        Assert.Equal(StatusCodes.Status413PayloadTooLarge, context.Response.StatusCode);
    }

    [Fact]
    public async Task A_small_compressed_body_that_expands_beyond_the_limit_is_too_large()
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Optimal))
        {
            gzip.Write(Text(Limit * 10));
        }

        var compressed = output.ToArray();
        Assert.True(compressed.Length < Limit);
        var context = await SendAsync(With(BodyTooLargeAction.Refuse), compressed, contentEncoding: "gzip");

        Assert.Equal(StatusCodes.Status413PayloadTooLarge, context.Response.StatusCode);
    }

    [Fact]
    public async Task Nothing_is_read_or_refused_when_detection_is_excluded_for_the_request()
    {
        var configuration = With(BodyTooLargeAction.Refuse);
        configuration.Settings.AttackDetection.Exclusions.Add(new DetectionExclusion { PathPrefix = "/upload" });

        var context = await SendAsync(configuration, Text(Limit * 4));

        Assert.Equal((1, 200), (_forwarded, context.Response.StatusCode));
        Assert.Empty(_events.Events);
    }

    // ---- request log and traffic counts ----

    [Theory]
    [InlineData(WafEventKind.BodyTooLarge, 413, TrafficKind.BodyTooLarge, TrafficOutcome.Bad)]
    [InlineData(WafEventKind.BodyTooLargeLogged, 200, TrafficKind.BodyNotFullyInspected, TrafficOutcome.Good)]
    [InlineData(WafEventKind.BodyTooLargeDetected, 200, TrafficKind.WouldBeBlocked, TrafficOutcome.Good)]
    public void Body_events_are_counted_as_their_own_kind(WafEventKind kind, int status, TrafficKind expected, TrafficOutcome outcome)
    {
        var action = kind == WafEventKind.BodyTooLarge ? RequestAction.Blocked : RequestAction.Forwarded;
        var entry = new RequestLogEntry(DateTimeOffset.UnixEpoch, "198.51.100.7", "POST", "www.example.com", "/upload", "website",
            action, kind, BodyInspectionPolicy.RuleName, null, action == RequestAction.Forwarded ? "http://10.0.0.5:80" : null, status, 1, null);

        var (trafficKind, _) = TrafficClassifier.Classify(entry, failed: false);

        Assert.Equal(expected, trafficKind);
        Assert.Equal(outcome, TrafficClassifier.OutcomeOf(trafficKind));
    }
}
