using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using FASoft.Waf.Core.Hosting;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Web;
using OpenTelemetry;
using OpenTelemetry.Exporter;
using OpenTelemetry.Metrics;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// Monitoring (step 75): the Prometheus endpoint on its own port for other machines (a bearer token and an address
/// allowlist), and the OpenTelemetry (OTLP) export. Settings apply at once. The endpoint on the admin listener
/// (127.0.0.1) is mapped in <see cref="AdminPipeline"/> and always on.
/// </summary>
internal sealed partial class MonitoringService : IHostedService, IMonitoring, IAsyncDisposable
{
    /// <summary>The meters exported: the gateway's own, and those of ASP.NET Core, Kestrel and the .NET runtime.</summary>
    public static readonly string[] Meters =
        [WafMeters.MeterName, "Microsoft.AspNetCore.Hosting", "Microsoft.AspNetCore.Server.Kestrel", "System.Runtime"];

    public const string MetricsPath = "/metrics";

    private readonly MonitoringSettingsStore _store;
    private readonly WafMeters _meters;
    private readonly MeterProvider _provider;
    private readonly GatewayGauges _gauges;
    private readonly AuditLogStore _audit;
    private readonly IServiceProvider _services;
    private readonly GatewayEndpointOptions _endpoints;
    private readonly HighAvailabilityOptions _ha;
    private readonly ILogger<MonitoringService> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private WebApplication? _server;
    private int _serverPort;
    private MeterProvider? _otlp;
    private string _otlpKey = string.Empty;
    private volatile string _tokenHash = string.Empty;
    private volatile IPNetwork[] _allowed = [];
    private string? _lastError;

    public MonitoringService(
        MonitoringSettingsStore store, WafMeters meters, MeterProvider provider, GatewayGauges gauges, AuditLogStore audit, IServiceProvider services,
        IOptions<GatewayEndpointOptions> endpoints, IOptions<HighAvailabilityOptions> ha, ILogger<MonitoringService> logger)
    {
        _store = store;
        _meters = meters;
        _provider = provider;
        _gauges = gauges;
        _audit = audit;
        _services = services;
        _endpoints = endpoints.Value;
        _ha = ha.Value;
        _logger = logger;
    }

    public MonitoringStatus Status => new(
        string.Create(CultureInfo.InvariantCulture, $"http://127.0.0.1:{_endpoints.AdminPort}{MetricsPath}"), _server is not null, _otlp is not null, _lastError);

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (_services.GetService(typeof(GatewayConfigurationService)) is GatewayConfigurationService configurations)
        {
            configurations.Activated += version => _gauges.Activated(version.Version);
            configurations.Failed += _meters.ConfigurationFailed;
        }

        try
        {
            await ApplyAsync((await _store.GetAsync(cancellationToken).ConfigureAwait(false)), cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Monitoring never stops the gateway; the page shows the problem.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            _lastError = ex.Message;
            LogApplyFailed(_logger, ex);
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        await StopServerAsync().ConfigureAwait(false);
        _otlp?.Dispose();
        _otlp = null;
    }

    public async Task<MonitoringSettings> GetAsync(CancellationToken cancellationToken) =>
        (await _store.GetAsync(cancellationToken).ConfigureAwait(false)).Settings;

    public async Task<IReadOnlyList<string>> SaveAsync(MonitoringInput input, AuditActor actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(actor);
        var problems = Check(input, _endpoints, _ha.Port);
        if (problems.Count > 0)
        {
            return problems;
        }

        var networks = string.Join('\n', Lines(input.AllowedNetworks));
        var endpoint = input.OtlpEndpoint.Trim();
        await _store.SaveAsync(input.Port, networks, input.SignatureIds, endpoint, input.OtlpProtocol, input.OtlpHeaders?.Trim(), input.OtlpIntervalSeconds,
            input.GrafanaUrl.Trim().TrimEnd('/'), actor.UserName, cancellationToken).ConfigureAwait(false);
        await _audit.RecordAsync(AuditCategory.Security, "monitoring.changed", actor,
            string.Create(CultureInfo.InvariantCulture, $"Monitoring settings changed: metrics port {(input.Port == 0 ? "off" : input.Port.ToString(CultureInfo.InvariantCulture))}, OTLP export {(endpoint.Length == 0 ? "off" : "to " + endpoint)}."),
            cancellationToken: cancellationToken).ConfigureAwait(false);
        await ApplyAsync(await _store.GetAsync(cancellationToken).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);
        return _lastError is null ? [] : [_lastError];
    }

    public async Task<string> NewTokenAsync(AuditActor actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var token = await _store.NewTokenAsync(actor.UserName, cancellationToken).ConfigureAwait(false);
        _tokenHash = MonitoringSettingsStore.HashToken(token);
        await _audit.RecordAsync(AuditCategory.Security, "monitoring.token", actor, "A new token for the metrics port was made; the previous one no longer works.",
            cancellationToken: cancellationToken).ConfigureAwait(false);
        return token;
    }

    public async Task<bool> IsTokenAsync(string token, CancellationToken cancellationToken)
    {
        var stored = (await _store.GetAsync(cancellationToken).ConfigureAwait(false)).Settings.TokenHash;
        var given = MonitoringSettingsStore.HashToken(token);
        return stored.Length > 0
            && System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(System.Text.Encoding.ASCII.GetBytes(stored), System.Text.Encoding.ASCII.GetBytes(given));
    }

    /// <summary>Applies the stored settings again (the standby of a pair received new ones).</summary>
    internal async Task ReloadAsync(CancellationToken cancellationToken) =>
        await ApplyAsync(await _store.GetAsync(cancellationToken).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);

    /// <summary>The problems of <paramref name="input"/>; empty when it can be saved.</summary>
    internal static List<string> Check(MonitoringInput input, GatewayEndpointOptions endpoints, int haPort)
    {
        var problems = new List<string>();
        if (input.Port is < 0 or > 65535)
        {
            problems.Add(Text.N("Use a port from 1 to 65535, or 0 for no port of its own."));
        }
        else if (input.Port != 0 && (input.Port == endpoints.HttpPort || input.Port == endpoints.HttpsPort || input.Port == endpoints.AdminPort || input.Port == haPort))
        {
            problems.Add(Text.N("This port is used by the gateway already: choose another one."));
        }

        foreach (var entry in Lines(input.AllowedNetworks))
        {
            if (!StrictCidr.TryParse(entry, out _, out var reason))
            {
                problems.Add(Text.F("'{0}' is not an address or range: {1}", entry, reason));
            }
        }

        var endpoint = input.OtlpEndpoint.Trim();
        if (endpoint.Length > 0 && (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || uri.UserInfo.Length > 0
            || endpoint.Length > MonitoringSettings.MaxEndpointLength))
        {
            problems.Add(Text.N("Enter the OTLP endpoint as an http:// or https:// address, e.g. https://otlp.example.com:4318."));
        }

        var grafana = (input.GrafanaUrl ?? string.Empty).Trim();
        if (grafana.Length > 0 && (!Uri.TryCreate(grafana, UriKind.Absolute, out var grafanaUri) || grafanaUri.Scheme is not ("http" or "https")
            || grafanaUri.UserInfo.Length > 0 || grafana.Length > MonitoringSettings.MaxEndpointLength))
        {
            problems.Add(Text.N("Enter the Grafana address as an http:// or https:// address, e.g. https://grafana.example.com."));
        }

        if (input.OtlpProtocol is not ("grpc" or "http"))
        {
            problems.Add(Text.N("Choose gRPC or HTTP for the OTLP export."));
        }

        if (input.OtlpIntervalSeconds is < 5 or > 3600)
        {
            problems.Add(Text.N("Export every 5 to 3600 seconds."));
        }

        if (input.OtlpHeaders is { Length: > 0 } headers && headers.Split(',').Any(h => h.IndexOf('=', StringComparison.Ordinal) <= 0))
        {
            problems.Add(Text.N("Write the OTLP headers as name=value, separated by commas."));
        }

        return problems;
    }

    private static string[] Lines(string? text) =>
        (text ?? string.Empty).Split(['\n', '\r', ',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private async Task ApplyAsync(MonitoringConfiguration configuration, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var settings = configuration.Settings;
            _lastError = null;
            _meters.SignatureIds = settings.SignatureIds;
            _tokenHash = settings.TokenHash;
            _allowed = [.. settings.AllowedNetworkList.Select(n => StrictCidr.TryParse(n, out var network, out _) ? network : (IPNetwork?)null).OfType<IPNetwork>()];

            if (settings.Port != _serverPort)
            {
                await StopServerAsync().ConfigureAwait(false);
                if (settings.Port > 0)
                {
                    try
                    {
                        await StartServerAsync(settings.Port).ConfigureAwait(false);
                    }
                    catch (IOException ex)
                    {
                        _lastError = Text.F("Port {0} could not be opened: {1}", settings.Port, ex.Message);
                        LogPortFailed(_logger, settings.Port, ex);
                    }
                }
            }

            var otlpKey = $"{settings.OtlpEndpoint}|{settings.OtlpProtocol}|{settings.OtlpIntervalSeconds}|{configuration.OtlpHeaders}";
            if (otlpKey != _otlpKey)
            {
                _otlp?.Dispose();
                _otlp = null;
                _otlpKey = otlpKey;
                if (settings.OtlpEndpoint.Length > 0)
                {
                    _otlp = BuildOtlp(settings, configuration.OtlpHeaders);
                    LogOtlpStarted(_logger, settings.OtlpEndpoint);
                }
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private static MeterProvider BuildOtlp(MonitoringSettings settings, string headers) =>
        Sdk.CreateMeterProviderBuilder()
            .AddMeter(Meters)
            .AddOtlpExporter((exporter, reader) =>
            {
                var http = settings.OtlpProtocol == "http";
                var endpoint = new Uri(settings.OtlpEndpoint);
                exporter.Protocol = http ? OtlpExportProtocol.HttpProtobuf : OtlpExportProtocol.Grpc;
                exporter.Endpoint = http && endpoint.AbsolutePath is "/" or "" ? new Uri(endpoint, "/v1/metrics") : endpoint;
                exporter.Headers = headers;
                reader.PeriodicExportingMetricReaderOptions.ExportIntervalMilliseconds = settings.OtlpIntervalSeconds * 1000;
            })
            .Build();

    /// <summary>The metrics endpoint for other machines: the allowlist first, then the bearer token.</summary>
    private async Task StartServerAsync(int port)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            if (_endpoints.PublicBindAddress == "*")
            {
                kestrel.ListenAnyIP(port);
            }
            else
            {
                kestrel.Listen(IPAddress.Parse(_endpoints.PublicBindAddress), port);
            }
        });

        var app = builder.Build();
        app.Use((context, next) => Allows(context) ? next(context) : Refuse(context));
        app.UseOpenTelemetryPrometheusScrapingEndpoint(_provider, context => context.Request.Path == MetricsPath, null, null, null);
        app.Run(context =>
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return Task.CompletedTask;
        });

        await app.StartAsync().ConfigureAwait(false);
        _server = app;
        _serverPort = port;
        LogPortStarted(_logger, port);
    }

    /// <summary>True for an address on the allowlist (or any, without one) with the right token.</summary>
    internal bool Allows(HttpContext context)
    {
        var address = context.Connection.RemoteIpAddress is { } ip ? ClientIpResolver.Normalize(ip) : IPAddress.None;
        var allowed = _allowed;
        if (allowed.Length > 0 && !allowed.Any(n => n.Contains(address)))
        {
            return false;
        }

        var expected = _tokenHash;
        var header = context.Request.Headers.Authorization.ToString();
        if (expected.Length == 0 || !header.StartsWith("Bearer ", StringComparison.Ordinal))
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(MonitoringSettingsStore.HashToken(header["Bearer ".Length..].Trim())), Encoding.ASCII.GetBytes(expected));
    }

    private static Task Refuse(HttpContext context)
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        context.Response.Headers.WWWAuthenticate = "Bearer";
        return Task.CompletedTask;
    }

    private async Task StopServerAsync()
    {
        if (_server is { } server)
        {
            _server = null;
            _serverPort = 0;
            await server.StopAsync().ConfigureAwait(false);
            await server.DisposeAsync().ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync(CancellationToken.None).ConfigureAwait(false);
        _gate.Dispose();
    }

    [LoggerMessage(EventId = 470, Level = LogLevel.Information, Message = "Metrics port {Port} is open (bearer token required).")]
    private static partial void LogPortStarted(ILogger logger, int port);

    [LoggerMessage(EventId = 471, Level = LogLevel.Error, Message = "Metrics port {Port} could not be opened.")]
    private static partial void LogPortFailed(ILogger logger, int port, Exception exception);

    [LoggerMessage(EventId = 472, Level = LogLevel.Information, Message = "Metrics are exported over OTLP to {Endpoint}.")]
    private static partial void LogOtlpStarted(ILogger logger, string endpoint);

    [LoggerMessage(EventId = 473, Level = LogLevel.Error, Message = "The monitoring settings could not be applied.")]
    private static partial void LogApplyFailed(ILogger logger, Exception exception);
}
