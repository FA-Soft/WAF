using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using FASoft.Waf.Core;
using FASoft.Waf.Core.Tls;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Web;

/// <summary>How a stat or bar is coloured.</summary>
public enum DashboardTone
{
    Neutral,
    Ok,
    Warn,
    Danger,
    Info,
}

/// <summary>One figure: the value as shown, its colour and a line below it.</summary>
public sealed record DashboardStat(string Id, string Title, string Value, DashboardTone Tone, string? Note = null, string? Description = null);

/// <summary>A line of a chart: a value per time of <see cref="BuiltInDashboard.Times"/> (null: no data).</summary>
/// <param name="Color">ok, warn, danger, accent or muted for a fixed meaning; null for the next colour of the palette.</param>
public sealed record DashboardLine(string Label, IReadOnlyList<double?> Values, string? Color = null);

/// <summary>A chart over the period.</summary>
/// <param name="Unit">rate (per second), percent (0 to 1), bytes, ms, count or state (1 healthy, 0 not).</param>
public sealed record DashboardChart(string Id, string Title, string Unit, IReadOnlyList<DashboardLine> Lines, bool Stacked = false, string? Description = null);

public sealed record DashboardBar(string Label, double Value, string Text, DashboardTone Tone);

/// <summary>A ranked list with a bar per row, largest first.</summary>
public sealed record DashboardBars(string Id, string Title, IReadOnlyList<DashboardBar> Rows, string Empty, string? Description = null);

/// <summary>A titled group of a dashboard: figures, then charts and lists.</summary>
public sealed record DashboardSection(string Title, IReadOnlyList<DashboardStat> Stats, IReadOnlyList<DashboardChart> Charts, IReadOnlyList<DashboardBars> Bars)
{
    public DashboardSection(string title, IReadOnlyList<DashboardStat> stats)
        : this(title, stats, [], [])
    {
    }
}

/// <summary>
/// A built-in dashboard of the Performance page: the Grafana dashboards of step 83 (Overview, Attacks, Backends, Gateway
/// health) from metrics.db and the gateway's own samples, for whoever has no Grafana.
/// </summary>
public sealed record BuiltInDashboard(string View, DateTimeOffset From, DateTimeOffset To, MetricsTier Tier, IReadOnlyList<long> Times, IReadOnlyList<DashboardSection> Sections)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public IEnumerable<DashboardStat> Stats => Sections.SelectMany(s => s.Stats);

    public IEnumerable<DashboardChart> Charts => Sections.SelectMany(s => s.Charts);

    public IEnumerable<DashboardBars> Bars => Sections.SelectMany(s => s.Bars);

    /// <summary>What the page's script draws and updates: times, and stats, charts and lists by id.</summary>
    public string ToJson() => JsonSerializer.Serialize(new
    {
        view = View,
        from = From.ToUnixTimeSeconds(),
        to = To.ToUnixTimeSeconds(),
        times = Times,
        stats = Stats.ToDictionary(s => s.Id, s => new { s.Value, s.Tone, s.Note }),
        charts = Charts.ToDictionary(c => c.Id, c => new { c.Unit, c.Stacked, c.Lines }),
        bars = Bars.ToDictionary(b => b.Id, b => new { b.Rows, b.Empty }),
    }, Json);
}

/// <summary>Builds the built-in dashboards.</summary>
internal static class Dashboards
{
    public const string Traffic = "traffic";
    public const string Overview = "overview";
    public const string Attacks = "attacks";
    public const string Backends = "backends";
    public const string Health = "health";

    /// <summary>The views of the Performance page: the traffic view, then the dashboards.</summary>
    public static readonly (string Value, string Label)[] Views =
    [
        (Traffic, Text.N("Traffic")),
        (Overview, Text.N("Overview")),
        (Attacks, Text.N("Attacks")),
        (Backends, Text.N("Backends")),
        (Health, Text.N("Gateway health")),
    ];

    /// <summary>Most points of a chart: a day per minute.</summary>
    public const int MaxPoints = 1500;

    /// <summary>The period the current figures (requests per second, refused share) are taken over.</summary>
    public static readonly TimeSpan RecentWindow = TimeSpan.FromMinutes(5);

    /// <summary>Most routes drawn as separate lines.</summary>
    public const int MaxRoutes = 8;

    /// <summary>Kinds that are a server error (502, 503, 504, 500).</summary>
    private static readonly TrafficKind[] ServerErrors = [TrafficKind.NoBackend, TrafficKind.BackendError, TrafficKind.BackendTimeout, TrafficKind.GatewayError];

    /// <summary>Blocks by a rule, a limit or a list (attack detection has its own chart).</summary>
    private static readonly TrafficKind[] RuleBlocks = [TrafficKind.RuleBlocked, TrafficKind.RateLimited, TrafficKind.IpListBlocked];

    /// <summary>The time resolution of a dashboard: the finest tier from the minute on that fits <see cref="MaxPoints"/> and is still kept.</summary>
    public static MetricsTier TierFor(DateTimeOffset from, DateTimeOffset to, DateTimeOffset now, MetricsRetention retention)
    {
        ArgumentNullException.ThrowIfNull(retention);
        foreach (var tier in MetricsBuckets.Tiers.Where(t => t != MetricsTier.Second))
        {
            if (SqliteMetricsStore.Buckets(tier, from, to) <= MaxPoints && now - retention.For(tier) <= from)
            {
                return tier;
            }
        }

        return MetricsTier.Month;
    }

    /// <summary>What a dashboard shows besides metrics.db: the newest samples and the gateway's state.</summary>
    internal sealed record Context(
        IGatewayVitals? Vitals, long? ConfigurationVersion, IReadOnlyList<CertificateStatus> Certificates, HaStatus? Pair)
    {
        /// <summary>Certificates and client secrets of the apps the gateway signs in to (e-mail, identity providers) with a known expiry.</summary>
        public IReadOnlyList<AppCredential> Credentials { get; init; } = [];
    }

    /// <summary>A certificate or client secret of an app registration, and when it expires.</summary>
    /// <param name="Name">What it is, as shown: "E-mail (Microsoft 365): client secret".</param>
    /// <param name="Url">The page where it is renewed.</param>
    internal sealed record AppCredential(string Name, DateTime ExpiresAtUtc, string Url);

    /// <summary>The newest samples and the gateway's state, from the services that are there.</summary>
    public static async Task<Context> ContextAsync(IServiceProvider services, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(services);
        var configurations = services.GetService(typeof(IGatewayConfigurationService)) as IGatewayConfigurationService;
        var active = configurations is null ? null : await configurations.GetActiveAsync(cancellationToken).ConfigureAwait(false);
        return new Context(
            services.GetService(typeof(IGatewayVitals)) as IGatewayVitals,
            active?.Version,
            (services.GetService(typeof(ICertificateManager)) as ICertificateManager)?.Statuses ?? [],
            (services.GetService(typeof(IHighAvailability)) as IHighAvailability)?.Status)
        {
            Credentials = await CredentialsAsync(services, active?.Configuration, cancellationToken).ConfigureAwait(false),
        };
    }

    /// <summary>The e-mail app's certificate and client secret, and the client secrets of the configured identity providers.</summary>
    private static async Task<IReadOnlyList<AppCredential>> CredentialsAsync(
        IServiceProvider services, FASoft.Waf.Core.Configuration.GatewayConfiguration? configuration, CancellationToken cancellationToken)
    {
        var credentials = new List<AppCredential>();
        try
        {
            if (services.GetService(typeof(MailSettingsStore)) is MailSettingsStore mail
                && await mail.GetAsync(cancellationToken).ConfigureAwait(false) is { Provider: MailProvider.Microsoft365 } settings)
            {
                if (settings.HasCertificate && settings.CertificateNotAfterUtc is { } notAfter)
                {
                    credentials.Add(new(Text.T("E-mail (Microsoft 365): certificate"), notAfter, "email"));
                }

                if (settings.HasClientSecret && settings.ClientSecretExpiresAtUtc is { } expires)
                {
                    credentials.Add(new(Text.T("E-mail (Microsoft 365): client secret"), expires, "email"));
                }
            }

            if (services.GetService(typeof(IdentityProviderSecretStore)) is IdentityProviderSecretStore secrets && configuration is not null)
            {
                var configured = configuration.IdentityProviders.Select(p => p.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
                foreach (var (name, info) in await secrets.InfoAsync(cancellationToken).ConfigureAwait(false))
                {
                    if (configured.Contains(name) && info.ExpiresAtUtc is { } expires)
                    {
                        credentials.Add(new(Text.T("Identity provider {0}: client secret", name), expires, "identity-providers"));
                    }
                }
            }
        }
        catch (Exception ex) when (ex is Microsoft.Data.Sqlite.SqliteException or InvalidOperationException)
        {
            // config.db is being created or migrated: the panel is empty this time.
        }

        return credentials;
    }

    public static async Task<BuiltInDashboard> BuildAsync(
        string view, SqliteMetricsStore store, MetricsRetention retention, PerformanceQuery query, Context context, DateTimeOffset now, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(context);

        var (from, to) = query.Range(now);
        var tier = TierFor(from, to, now, retention);
        var times = new List<long>();
        for (var t = MetricsBuckets.Start(tier, from.ToUnixTimeSeconds()); t < to.ToUnixTimeSeconds() && times.Count <= MaxPoints * 2; t = MetricsBuckets.Next(tier, t))
        {
            times.Add(t);
        }

        var b = new Builder(store, query, context, from, to, now, tier, times, cancellationToken);
        var sections = view switch
        {
            Attacks => await b.AttacksAsync().ConfigureAwait(false),
            Backends => await b.BackendsAsync().ConfigureAwait(false),
            Health => await b.HealthAsync().ConfigureAwait(false),
            _ => await b.OverviewAsync().ConfigureAwait(false),
        };
        return new BuiltInDashboard(view, from, to, tier, times, sections);
    }

    private sealed class Builder(
        SqliteMetricsStore store, PerformanceQuery query, Context context, DateTimeOffset from, DateTimeOffset to, DateTimeOffset now,
        MetricsTier tier, List<long> times, CancellationToken ct)
    {
        private readonly Dictionary<long, int> _index = times.Select((t, i) => (t, i)).ToDictionary(p => p.t, p => p.i);
        private readonly long _now = now.ToUnixTimeSeconds();

        private string? Route => query.Route;

        private TrafficQuery Traffic(IReadOnlyList<TrafficType>? types = null, string? route = null) =>
            new(from, to, tier, route ?? Route, types);

        /// <summary>Seconds of the bucket at <paramref name="i"/> that have passed (the running bucket is not over yet).</summary>
        private double Seconds(int i) =>
            Math.Max(1, Math.Min(MetricsBuckets.Next(tier, times[i]), _now) - times[i]);

        /// <summary>Requests per second per line, from counted rows.</summary>
        private List<DashboardLine> Rates(IEnumerable<TrafficBreakdownRow> rows, Func<TrafficBreakdownRow, string> line, Func<string, string?>? color = null, int? top = null)
        {
            var grouped = rows.GroupBy(line).Select(g => (Label: g.Key, Rows: g.ToList(), Total: g.Sum(r => r.Count))).OrderByDescending(g => g.Total).ToList();
            if (top is { } limit && grouped.Count > limit)
            {
                var rest = grouped.Skip(limit - 1).SelectMany(g => g.Rows).ToList();
                grouped = [.. grouped.Take(limit - 1), (Text.T("Other"), rest, rest.Sum(r => r.Count))];
            }

            return [.. grouped.Select(g =>
            {
                var values = new double?[times.Count];
                foreach (var row in g.Rows)
                {
                    if (_index.TryGetValue(row.Start, out var i))
                    {
                        values[i] = (values[i] ?? 0) + row.Count / Seconds(i);
                    }
                }

                // A bucket without requests is 0, not a gap; the future part of the period stays empty.
                for (var i = 0; i < values.Length; i++)
                {
                    values[i] ??= times[i] <= _now ? 0 : null;
                }

                return new DashboardLine(g.Label, values, color?.Invoke(g.Label));
            })];
        }

        /// <summary>A line per series of a sampled instrument: <paramref name="value"/> of each bucket's samples.</summary>
        private List<DashboardLine> Samples(IEnumerable<GatewaySample> samples, string metric, Func<GatewaySample, double> value, Func<string, string> label, string? color = null) =>
            [.. samples.Where(s => s.Metric == metric).GroupBy(s => s.Series).OrderBy(g => g.Key, StringComparer.Ordinal).Select(g =>
            {
                var values = new double?[times.Count];
                foreach (var sample in g)
                {
                    if (_index.TryGetValue(sample.BucketStart, out var i))
                    {
                        values[i] = value(sample);
                    }
                }

                return new DashboardLine(label(g.Key), values, color);
            })];

        private DashboardLine? Sample(IEnumerable<GatewaySample> samples, string metric, Func<GatewaySample, double> value, string label, string? color = null) =>
            Samples(samples, metric, value, _ => label, color).FirstOrDefault();

        private static IReadOnlyList<DashboardLine> Lines(params DashboardLine?[] lines) => [.. lines.OfType<DashboardLine>()];

        private Task<List<TrafficBreakdownRow>> BreakdownAsync(TrafficGrouping grouping, IReadOnlyList<TrafficType>? types = null) =>
            store.ReadBreakdownAsync(Traffic(types), grouping, ct);

        private Task<List<GatewaySample>> SamplesAsync(params string[] metrics) =>
            store.ReadSamplesAsync(from, to, tier, metrics, ct);

        private static IReadOnlyList<TrafficType> Of(params TrafficKind[] kinds) => [.. kinds.Select(k => new TrafficType(k))];

        private double? Latest(string metric) =>
            context.Vitals?.Latest(metric) is { Count: > 0 } values ? values.Values.Sum() : null;

        private static string Number(double value, int digits = 0) => value.ToString("N" + digits.ToString(CultureInfo.InvariantCulture), CultureInfo.CurrentCulture);

        private static string Bytes(long bytes) => bytes >= 1L << 30
            ? (bytes / (double)(1L << 30)).ToString("N1", CultureInfo.CurrentCulture) + " GB"
            : (bytes / (double)(1L << 20)).ToString("N0", CultureInfo.CurrentCulture) + " MB";

        private static string Duration(TimeSpan span) => span.TotalDays >= 1
            ? Text.T("{0} d {1} h", (int)span.TotalDays, span.Hours)
            : span.TotalHours >= 1 ? Text.T("{0} h {1} min", (int)span.TotalHours, span.Minutes) : Text.T("{0} min", (int)span.TotalMinutes);

        private static string Percent(double value) => value.ToString("P1", CultureInfo.CurrentCulture);

        private DashboardStat Engine(string id)
        {
            var failClosed = Latest(GatewayMetrics.FailClosed);
            return failClosed switch
            {
                null => new DashboardStat(id, Text.T("WAF engine"), "–", DashboardTone.Neutral),
                > 0 => new DashboardStat(id, Text.T("WAF engine"), Text.T("fail-closed"), DashboardTone.Danger, Text.T("public traffic is refused")),
                _ => new DashboardStat(id, Text.T("WAF engine"), Text.T("running"), DashboardTone.Ok),
            };
        }

        private static DashboardTone CertificateTone(double days) => days < 7 ? DashboardTone.Danger : days < 21 ? DashboardTone.Warn : DashboardTone.Ok;

        private IEnumerable<(string Host, double Days)> CertificateDays() =>
            context.Certificates.Where(c => c.NotAfterUtc is not null)
                .Select(c => (c.HostName, Math.Round((c.NotAfterUtc!.Value - now.UtcDateTime).TotalDays, 1)));

        private static string KindLabel(TrafficKind kind) => PerformanceText.Kind(kind);

        private static string? OutcomeColor(string label) =>
            label == Text.T("Good") ? "ok" : label == Text.T("Bad") ? "warn" : label == Text.T("Failed") ? "danger" : null;

        public async Task<IReadOnlyList<DashboardSection>> OverviewAsync()
        {
            // Figures of the last minutes, like Grafana's rate over 5 minutes.
            var recent = await store.ReadKindsAsync(new TrafficQuery(now - RecentWindow, now, MetricsTier.Second, Route), ct).ConfigureAwait(false);
            var total = recent.Sum(k => k.Count);
            var refused = recent.Where(k => k.Outcome == TrafficOutcome.Bad).Sum(k => k.Count);
            var errors = recent.Where(k => ServerErrors.Contains(k.Kind)).Sum(k => k.Count);
            var refusedShare = total > 0 ? (double)refused / total : 0;
            var errorShare = total > 0 ? (double)errors / total : 0;
            var certificates = CertificateDays().ToList();
            var lowest = certificates.Count > 0 ? certificates.Min(c => c.Days) : (double?)null;
            var recentNote = Text.T("last {0} minutes", (int)RecentWindow.TotalMinutes);

            var state = new DashboardSection(Text.T("State"),
            [
                Engine("engine"),
                new("rate", Text.T("Requests per second"), Number(total / RecentWindow.TotalSeconds, 1), DashboardTone.Info, recentNote),
                new("refused", Text.T("Refused"), Percent(refusedShare),
                    refusedShare >= 0.5 ? DashboardTone.Danger : refusedShare >= 0.2 ? DashboardTone.Warn : DashboardTone.Ok, recentNote),
                new("server-errors", Text.T("Server errors"), Percent(errorShare),
                    errorShare >= 0.05 ? DashboardTone.Danger : errorShare >= 0.01 ? DashboardTone.Warn : DashboardTone.Ok, recentNote,
                    Text.T("No backend (503), backend errors (502), timeouts (504) and gateway errors (500).")),
                new("version", Text.T("Configuration version"), context.ConfigurationVersion?.ToString(CultureInfo.CurrentCulture) ?? "–", DashboardTone.Info),
                lowest is { } days
                    ? new("certificates", Text.T("Certificate days left"), Number(days), CertificateTone(days), Text.T("soonest of {0}", certificates.Count))
                    : new("certificates", Text.T("Certificate days left"), Text.T("no certificates"), DashboardTone.Info),
            ]);

            var rows = await BreakdownAsync(TrafficGrouping.Kind | TrafficGrouping.Name).ConfigureAwait(false);
            static string Outcome(TrafficBreakdownRow r) => TrafficClassifier.OutcomeOf(r.Kind) switch
            {
                TrafficOutcome.Good => Text.T("Good"),
                TrafficOutcome.Bad => Text.T("Bad"),
                _ => Text.T("Failed"),
            };
            var byOutcome = Rates(rows, Outcome, OutcomeColor);
            var order = new[] { Text.T("Good"), Text.T("Bad"), Text.T("Failed") };
            byOutcome = [.. byOutcome.OrderBy(l => Array.IndexOf(order, l.Label))];

            var routes = await BreakdownAsync(TrafficGrouping.Route).ConfigureAwait(false);
            var traffic = new DashboardSection(Text.T("Traffic"), [],
            [
                new("by-outcome", Text.T("Requests per second by outcome"), "rate", byOutcome, Stacked: true),
                new("refused-by-kind", Text.T("Refused per second by kind"), "rate",
                    Rates(rows.Where(r => TrafficClassifier.OutcomeOf(r.Kind) == TrafficOutcome.Bad), r => KindLabel(r.Kind), top: 10), Stacked: true),
                new("attack-categories", Text.T("Attack blocks by category"), "rate",
                    Rates(rows.Where(r => r.Kind == TrafficKind.AttackBlocked), r => PerformanceText.Name(r.Kind, r.Name)), Stacked: true),
            ],
            [
                new("top-routes", Text.T("Top routes (requests in the period)"), [.. routes.GroupBy(r => r.Route)
                    .Select(g => (Route: g.Key, Count: g.Sum(r => r.Count))).OrderByDescending(g => g.Count).Take(10)
                    .Select(g => new DashboardBar(g.Route.Length == 0 ? Text.T("No route") : g.Route, g.Count, Number(g.Count), DashboardTone.Info))],
                    Text.T("No requests in this period.")),
            ]);

            var certs = new DashboardSection(Text.T("Certificates and secrets"), [], [],
            [
                new("certificate-days", Text.T("Certificate days left per host name"), [.. certificates.OrderBy(c => c.Days)
                    .Select(c => new DashboardBar(c.Host, Math.Max(0, c.Days), Number(c.Days), CertificateTone(c.Days)))],
                    Text.T("No certificates: the gateway serves only HTTP, or none was obtained yet.")),
                new("app-credential-days", Text.T("Days left of app certificates and client secrets"), [.. context.Credentials
                    .Select(c => (c.Name, Days: SecretExpiry.DaysLeft(c.ExpiresAtUtc, now)))
                    .OrderBy(c => c.Days)
                    .Select(c => new DashboardBar(c.Name, Math.Max(0, c.Days), c.Days < 0 ? Text.T("Expired") : Number(c.Days), CertificateTone(c.Days)))],
                    Text.T("No certificates or client secrets with an expiry date. Enter the date of a client secret on the E-mail and Identity providers pages."),
                    Text.T("The Microsoft 365 app that sends e-mail, and the identity providers that routes sign in through. A client secret's expiry date is the one you entered with it; a certificate's is read from the certificate.")),
            ]);
            return [state, traffic, certs];
        }

        public async Task<IReadOnlyList<DashboardSection>> AttacksAsync()
        {
            var rows = await BreakdownAsync(TrafficGrouping.Kind | TrafficGrouping.Name).ConfigureAwait(false);
            var bad = rows.Where(r => TrafficClassifier.OutcomeOf(r.Kind) == TrafficOutcome.Bad && r.Kind is not (TrafficKind.NoRoute or TrafficKind.FailClosed));
            var blocked = Rates(bad, _ => Text.T("Blocked"), _ => "danger");
            var would = Rates(rows.Where(r => r.Kind == TrafficKind.WouldBeBlocked), _ => Text.T("Would block"), _ => "warn");

            var blocks = new DashboardSection(Text.T("Blocks"), [],
            [
                new("attack-categories", Text.T("Attack blocks per category"), "rate",
                    Rates(rows.Where(r => r.Kind == TrafficKind.AttackBlocked), r => PerformanceText.Name(r.Kind, r.Name)), Stacked: true),
                new("rule-blocks", Text.T("Blocks per rule, limit and list"), "rate",
                    Rates(rows.Where(r => RuleBlocks.Contains(r.Kind)), r => $"{KindLabel(r.Kind)}: {r.Name}", top: 10), Stacked: true),
                new("blocked-would-block", Text.T("Blocked and would block (detection only)"), "rate", [.. blocked, .. would],
                    Description: Text.T("Would block: a rule, attack category or limit in detection-only mode matched; the request was forwarded.")),
                new("would-block", Text.T("Would block per reason"), "rate",
                    Rates(rows.Where(r => r.Kind == TrafficKind.WouldBeBlocked), r => PerformanceText.Name(r.Kind, r.Name), top: 10), Stacked: true,
                    Description: Text.T("Check these before you switch a rule or category to blocking.")),
                new("bodies", Text.T("Bodies too large"), "rate",
                [
                    .. Rates(rows.Where(r => r.Kind == TrafficKind.BodyTooLarge), _ => Text.T("Refused"), _ => "danger"),
                    .. Rates(rows.Where(r => r.Kind == TrafficKind.BodyNotFullyInspected), _ => Text.T("forwarded, not fully inspected"), _ => "warn"),
                ]),
            ], []);

            var countries = await store.ReadTopCountriesAsync(new TrafficQuery(from, to, tier), 15, ct).ConfigureAwait(false);
            var samples = await SamplesAsync(GatewayMetrics.Bans, GatewayMetrics.ConnectionsRefused).ConfigureAwait(false);
            var sources = new DashboardSection(Text.T("Sources"), [],
            [
                new("bans", Text.T("Bans and refused connections"), "count", Lines(
                    Sample(samples, GatewayMetrics.Bans, s => s.Average, Text.T("Banned addresses"), "warn"),
                    Sample(samples, GatewayMetrics.ConnectionsRefused, s => s.PerSecond, Text.T("connections refused per second"), "danger"))),
            ],
            [
                new("countries", Text.T("Refused requests per country"), [.. countries
                    .Select(c => new DashboardBar(CountryLabel(c.Source), c.Count, Number(c.Count), DashboardTone.Warn))],
                    Text.T("No refused requests in this period."), Text.T("Local: a private address; unknown: no location (yet).")),
            ]);
            return [blocks, sources];
        }

        private static string CountryLabel(string country) => country switch
        {
            TrafficCounter.UnknownCountry => Text.T("Unknown"),
            TrafficCounter.LocalCountry => Text.T("Local network"),
            TrafficCounter.OtherSource => Text.T("Other countries"),
            _ => Countries.Name(country),
        };

        public async Task<IReadOnlyList<DashboardSection>> BackendsAsync()
        {
            var rows = await BreakdownAsync(TrafficGrouping.Kind | TrafficGrouping.Route, Of([TrafficKind.Forwarded, .. ServerErrors])).ConfigureAwait(false);
            var forwarded = rows.Where(r => r.Kind == TrafficKind.Forwarded).ToList();
            var routes = forwarded.GroupBy(r => r.Route).OrderByDescending(g => g.Sum(r => r.Count)).Select(g => g.Key).Where(r => r.Length > 0).Take(MaxRoutes).ToList();

            // Response times per route (the busiest ones).
            var percentiles = new[] { new List<DashboardLine>(), new List<DashboardLine>(), new List<DashboardLine>() };
            foreach (var route in routes)
            {
                var (points, _) = await store.ReadLatencyAsync(new TrafficQuery(from, to, tier, route), ct).ConfigureAwait(false);
                var values = new[] { new double?[times.Count], new double?[times.Count], new double?[times.Count] };
                foreach (var point in points)
                {
                    if (_index.TryGetValue(MetricsBuckets.Start(tier, point.Start), out var i))
                    {
                        (values[0][i], values[1][i], values[2][i]) = (point.P50, point.P95, point.P99);
                    }
                }

                for (var p = 0; p < 3; p++)
                {
                    percentiles[p].Add(new DashboardLine(route, values[p]));
                }
            }

            var description = routes.Count == MaxRoutes ? Text.T("The {0} routes with the most forwarded requests.", MaxRoutes) : null;
            var responses = new DashboardSection(Text.T("Response times"), [],
            [
                new("p50", Text.T("Backend response time p50 per route"), "ms", percentiles[0], Description: description),
                new("p95", Text.T("Backend response time p95 per route"), "ms", percentiles[1], Description: description),
                new("p99", Text.T("Backend response time p99 per route"), "ms", percentiles[2], Description: description),
                new("forwarded", Text.T("Forwarded per second per route"), "rate", Rates(forwarded, r => r.Route, top: MaxRoutes), Stacked: true),
                new("server-errors", Text.T("502, 503 and 504 per second"), "rate",
                    Rates(rows.Where(r => r.Kind != TrafficKind.Forwarded), r => $"{r.Route} · {KindLabel(r.Kind)}", top: 10), Stacked: true,
                    Description: Text.T("Backend error: 502; no backend: 503 (no healthy backend); backend timeout: 504.")),
            ], []);

            // Backend health from the samples (the lowest value in a bucket: unhealthy at some moment of it).
            var samples = await SamplesAsync(GatewayMetrics.BackendHealthy).ConfigureAwait(false);
            var health = Samples(samples, GatewayMetrics.BackendHealthy, s => s.Min, series => series.Replace("/", " / ", StringComparison.Ordinal));
            var latest = context.Vitals?.Latest(GatewayMetrics.BackendHealthy) ?? new Dictionary<string, double>();
            var clusters = latest.GroupBy(p => p.Key.Split('/')[0]).Select(g => (Up: g.Count(p => p.Value > 0), All: g.Count())).ToList();
            var down = clusters.Count(c => c.Up == 0);
            var failover = clusters.Count(c => c.Up > 0 && c.Up < c.All);
            var unhealthy = samples.GroupBy(s => s.Series.Split('/')[0]).OrderBy(g => g.Key, StringComparer.Ordinal).Select(g =>
            {
                var values = new double?[times.Count];
                foreach (var bucket in g.GroupBy(s => s.BucketStart))
                {
                    if (_index.TryGetValue(bucket.Key, out var i))
                    {
                        values[i] = bucket.Count(s => s.Min < 1);
                    }
                }

                return new DashboardLine(g.Key, values);
            }).ToList();

            var healthSection = new DashboardSection(Text.T("Health"),
            [
                new("clusters-down", Text.T("Clusters without a healthy backend"), Number(down), down > 0 ? DashboardTone.Danger : DashboardTone.Ok),
                new("clusters-failover", Text.T("Clusters on failover"), Number(failover), failover > 0 ? DashboardTone.Warn : DashboardTone.Ok,
                    Description: Text.T("Clusters where a destination is down and the others take its requests.")),
            ],
            [
                new("backend-health", Text.T("Backend health"), "state", health,
                    Description: Text.T("Per cluster and destination: 1 healthy (or not checked), 0 unhealthy. Needs active health checks (a health check path on the route).")),
                new("unhealthy", Text.T("Unhealthy destinations per cluster"), "count", unhealthy),
            ], []);
            return [responses, healthSection];
        }

        public async Task<IReadOnlyList<DashboardSection>> HealthAsync()
        {
            var vitals = context.Vitals;
            var workingSet = Latest(GatewayMetrics.WorkingSet);
            var limit = Latest(GatewayMetrics.MemoryLimit);
            var memoryShare = workingSet is { } w && limit is > 0 ? w / limit.Value : (double?)null;
            var uptime = vitals is null ? (TimeSpan?)null : now - vitals.Started;
            var pair = context.Pair is { IsPaired: true } p
                ? p.InSync
                    ? new DashboardStat("pair", Text.T("Pair in sync"), Text.T("in sync"), DashboardTone.Ok)
                    : new DashboardStat("pair", Text.T("Pair in sync"), Text.T("out of sync"), DashboardTone.Danger)
                : new DashboardStat("pair", Text.T("Pair in sync"), Text.T("Not paired"), DashboardTone.Info);

            var gateway = new DashboardSection(Text.T("Gateway"),
            [
                new("version", Text.T("Version"), ProductInfo.Version, DashboardTone.Info),
                new("uptime", Text.T("Uptime"), uptime is { } u ? Duration(u) : "–", DashboardTone.Info),
                new("memory", Text.T("Memory of the limit"), memoryShare is { } m ? Percent(m) : "–",
                    memoryShare is null ? DashboardTone.Neutral : memoryShare >= 0.8 ? DashboardTone.Danger : memoryShare >= 0.6 ? DashboardTone.Warn : DashboardTone.Ok,
                    workingSet is { } ws && limit is { } l ? Text.T("{0} of {1}", Bytes((long)ws), Bytes((long)l)) : null,
                    Text.T("The working set against the container or machine limit.")),
                Engine("engine"),
                pair,
                new("connections", Text.T("Open connections"), Latest(GatewayMetrics.ConnectionsOpen) is { } open ? Number(open) : "–", DashboardTone.Info),
            ]);

            var s = await SamplesAsync([.. GatewayMetrics.All.Keys.Where(k => k != GatewayMetrics.BackendHealthy)]).ConfigureAwait(false);
            var cores = s.Where(x => x.Metric == GatewayMetrics.CpuCount).GroupBy(x => x.BucketStart).ToDictionary(g => g.Key, g => g.Max(x => x.Max));
            var cpu = Sample(s, GatewayMetrics.CpuTime, x => cores.GetValueOrDefault(x.BucketStart) is > 0 and var n ? x.PerSecond / n : x.PerSecond, Text.T("CPU"), "accent");
            var process = new DashboardSection(Text.T("Process"), [],
            [
                new("cpu", Text.T("CPU"), "percent", Lines(cpu), Description: Text.T("Share of all the machine's cores.")),
                new("memory", Text.T("Memory"), "bytes", Lines(
                    Sample(s, GatewayMetrics.WorkingSet, x => x.Average, Text.T("working set"), "accent"),
                    Sample(s, GatewayMetrics.GcHeap, x => x.Average, Text.T("GC heap"), "ok"))),
                new("gc", Text.T("Garbage collections per second"), "rate", Samples(s, GatewayMetrics.GcCollections, x => x.PerSecond, g => g)),
                new("gc-pause", Text.T("GC pause time"), "percent", Lines(Sample(s, GatewayMetrics.GcPause, x => x.PerSecond, Text.T("paused"), "warn")),
                    Description: Text.T("Share of the time the process was paused by the garbage collector.")),
                new("threads", Text.T("Thread pool"), "count", Lines(
                    Sample(s, GatewayMetrics.Threads, x => x.Average, Text.T("threads"), "accent"),
                    Sample(s, GatewayMetrics.ThreadQueue, x => x.Average, Text.T("queued work items"), "warn"))),
            ], []);

            var queues = new DashboardSection(Text.T("Connections and queues"), [],
            [
                new("connections", Text.T("Connections"), "count", Lines(
                    Sample(s, GatewayMetrics.ConnectionsOpen, x => x.Average, Text.T("open"), "accent"),
                    Sample(s, GatewayMetrics.ConnectionsRefused, x => x.PerSecond, Text.T("refused per second"), "danger"))),
                new("request-log", Text.T("Request log and traffic counts"), "count", Lines(
                    Sample(s, GatewayMetrics.RequestLogQueue, x => x.Average, Text.T("request log queue"), "accent"),
                    Sample(s, GatewayMetrics.RequestLogDropped, x => x.PerSecond, Text.T("request log dropped per second"), "danger"),
                    Sample(s, GatewayMetrics.TrafficCountsDropped, x => x.PerSecond, Text.T("traffic counts dropped per second"), "warn"))),
                new("memory-users", Text.T("Rate limiter, bans and route sessions"), "count", Lines(
                    Sample(s, GatewayMetrics.RateLimiterClients, x => x.Average, Text.T("rate limiter clients")),
                    Sample(s, GatewayMetrics.Bans, x => x.Average, Text.T("bans")),
                    Sample(s, GatewayMetrics.RouteSessions, x => x.Average, Text.T("route sessions")))),
                new("export", Text.T("Event export and alerts"), "rate", Lines(
                    Sample(s, GatewayMetrics.EventsSent, x => x.PerSecond, Text.T("events sent"), "ok"),
                    Sample(s, GatewayMetrics.EventsDropped, x => x.PerSecond, Text.T("events dropped"), "danger"),
                    Sample(s, GatewayMetrics.AlertsSent, x => x.PerSecond, Text.T("alerts sent"), "accent"),
                    Sample(s, GatewayMetrics.AlertsDropped, x => x.PerSecond, Text.T("alerts dropped"), "warn"))),
                new("configuration-failures", Text.T("Configuration changes that failed"), "count",
                    Lines(Sample(s, GatewayMetrics.ConfigurationFailures, x => x.Sum, Text.T("Failed"), "danger"))),
                new("acme-failures", Text.T("Let's Encrypt failures"), "count",
                    Lines(Sample(s, GatewayMetrics.AcmeFailures, x => x.Sum, Text.T("Failed"), "danger"))),
            ], []);
            return [gateway, process, queues];
        }
    }
}
