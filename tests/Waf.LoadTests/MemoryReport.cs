using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FASoft.Waf.LoadTests;

/// <summary>
/// The gateway's memory at one moment (step 78): the process working set (what the OS counts), and from the gateway's
/// own metrics (<c>/metrics</c> on the admin port, step 75) the managed heap after the last collection and the memory
/// the garbage collector has committed.
/// </summary>
internal sealed record MemorySample(double WorkingSetMb, double? GcHeapMb, double? GcCommittedMb)
{
    public static async Task<MemorySample> TakeAsync(GatewayProcess gateway, CancellationToken cancellationToken)
    {
        var workingSet = gateway.WorkingSetMb;
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
            var text = await http.GetStringAsync(new Uri($"http://127.0.0.1:{gateway.AdminPort}/metrics"), cancellationToken).ConfigureAwait(false);
            return new(workingSet, Sum(text, "dotnet_gc_last_collection_heap_size_bytes"), Sum(text, "dotnet_gc_last_collection_memory_committed_size_bytes"));
        }
        catch (HttpRequestException)
        {
            return new(workingSet, null, null);
        }
    }

    /// <summary>The sum of a metric's samples (all its labels), in MB; null when it is not there.</summary>
    internal static double? Sum(string metrics, string name)
    {
        double? total = null;
        foreach (var line in metrics.Split('\n'))
        {
            if (!line.StartsWith(name, StringComparison.Ordinal) || line.Length == name.Length || line[name.Length] is not (' ' or '{'))
            {
                continue;
            }

            // name{labels} value [timestamp]
            var afterLabels = line.LastIndexOf('}') is var close and > 0 ? line[(close + 1)..] : line[name.Length..];
            var value = afterLabels.Trim().Split(' ')[0];
            if (double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var bytes))
            {
                total = (total ?? 0) + (bytes / 1024 / 1024);
            }
        }

        return total;
    }
}

/// <summary>Samples the gateway's working set every 200 ms while a scenario runs and keeps the highest.</summary>
internal sealed class MemorySampler : IAsyncDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;

    public MemorySampler(GatewayProcess gateway)
    {
        _loop = Task.Run(async () =>
        {
            while (!_stop.IsCancellationRequested)
            {
                Highest = Math.Max(Highest, gateway.WorkingSetMb);
                try
                {
                    await Task.Delay(200, _stop.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }
        });
    }

    public double Highest { get; private set; }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        await _loop.ConfigureAwait(false);
        _stop.Dispose();
    }
}

/// <summary>The memory of one suite run, for the report, the JSON file and the CI guard.</summary>
internal sealed record MemoryResult(
    string Machine, int ProcessorCount, string Gateway, IReadOnlyList<string> Settings, MemorySample AfterStart, int IdleSeconds, MemorySample Idle,
    IReadOnlyList<ScenarioMemory> Scenarios, double PeakMb, MemorySample End)
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    public string ToJson() => JsonSerializer.Serialize(this, Json);

    /// <summary>The Markdown table of the report.</summary>
    public string Table()
    {
        var text = new StringBuilder();
        text.AppendLine("| Moment | Working set MB | GC heap MB | GC committed MB | Requests/s |");
        text.AppendLine("|---|---:|---:|---:|---:|");
        Row(text, "After start", AfterStart, null);
        Row(text, string.Create(CultureInfo.InvariantCulture, $"Idle ({IdleSeconds} s)"), Idle, null);
        foreach (var scenario in Scenarios)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"| Peak during {scenario.Scenario} | {scenario.PeakMb:0} | | | {scenario.RequestsPerSecond:N0} |");
        }

        Row(text, "After the scenarios", End, null);
        text.AppendLine(CultureInfo.InvariantCulture, $"| **Peak of the run** | **{PeakMb:0}** | | | |");
        return text.ToString();
    }

    private static void Row(StringBuilder text, string moment, MemorySample sample, double? requests) =>
        text.AppendLine(CultureInfo.InvariantCulture,
            $"| {moment} | {sample.WorkingSetMb:0} | {Mb(sample.GcHeapMb)} | {Mb(sample.GcCommittedMb)} | {(requests is { } r ? r.ToString("N0", CultureInfo.InvariantCulture) : string.Empty)} |");

    private static string Mb(double? value) => value is { } v ? v.ToString("0", CultureInfo.InvariantCulture) : "–";
}

/// <summary>The highest working set during one scenario, with its throughput.</summary>
internal sealed record ScenarioMemory(string Scenario, double PeakMb, double RequestsPerSecond);

/// <summary>
/// The committed baseline the CI load test compares with (<c>tests/Waf.LoadTests/memory-baseline.json</c>): the run
/// fails when its peak working set is more than <see cref="MaxIncreasePercent"/> above <see cref="PeakMb"/>.
/// </summary>
internal sealed record MemoryBaseline(double PeakMb, double IdleMb, int ProcessorCount, string Measured, int MaxIncreasePercent = 20)
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true };

    public static MemoryBaseline Read(string path) =>
        JsonSerializer.Deserialize<MemoryBaseline>(File.ReadAllText(path), Json) ?? throw new ArgumentException($"{path} is not a memory baseline.");

    /// <summary>The verdict in one line, and whether the run is within the limit.</summary>
    public (bool Ok, string Verdict) Check(MemoryResult result)
    {
        var limit = PeakMb * (100 + MaxIncreasePercent) / 100;
        var change = (result.PeakMb - PeakMb) / PeakMb * 100;
        var cores = result.ProcessorCount == ProcessorCount
            ? string.Empty
            : string.Create(CultureInfo.InvariantCulture, $" (the baseline was measured with {ProcessorCount} cores, this run has {result.ProcessorCount}: the server garbage collector has a heap per core)");
        var verdict = string.Create(CultureInfo.InvariantCulture,
            $"Peak memory {result.PeakMb:0} MB, baseline {PeakMb:0} MB ({change:+0;-0;0}%), limit {limit:0} MB (+{MaxIncreasePercent}%){cores}.");
        return (result.PeakMb <= limit, verdict);
    }
}
