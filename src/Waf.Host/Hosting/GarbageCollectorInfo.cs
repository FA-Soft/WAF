using System.Globalization;
using System.Runtime;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// The garbage collector's settings as the runtime applies them (step 78): logged at startup, so a memory measurement
/// or a support question shows what was really active (server or workstation collector, DATAS, the number of heaps, a
/// hard limit, conserve-memory).
/// </summary>
internal static class GarbageCollectorInfo
{
    /// <summary>The runtime's names for the settings worth showing (from <see cref="GC.GetConfigurationVariables"/>).</summary>
    private static readonly string[] Shown =
        ["ServerGC", "ConcurrentGC", "HeapCount", "GCDynamicAdaptationMode", "GCHeapHardLimit", "GCHeapHardLimitPercent", "GCConserveMem", "RetainVM"];

    /// <summary>One line, e.g. "server, DATAS on, 20 heaps, total available 31.7 GB".</summary>
    public static string Describe()
    {
        var variables = GC.GetConfigurationVariables();
        var parts = new List<string> { GCSettings.IsServerGC ? "server" : "workstation" };
        if (variables.TryGetValue("ConcurrentGC", out var concurrent) && concurrent is bool background)
        {
            parts.Add(background ? "background collections" : "no background collections");
        }

        if (GCSettings.IsServerGC)
        {
            parts.Add(variables.TryGetValue("GCDynamicAdaptationMode", out var datas) && Convert.ToInt64(datas, CultureInfo.InvariantCulture) == 1
                ? "DATAS on"
                : "DATAS off");
            if (variables.TryGetValue("HeapCount", out var heaps))
            {
                parts.Add(string.Create(CultureInfo.InvariantCulture, $"{heaps} heaps at most"));
            }
        }

        if (variables.TryGetValue("GCHeapHardLimit", out var limit) && Convert.ToInt64(limit, CultureInfo.InvariantCulture) is > 0 and var bytes)
        {
            parts.Add(string.Create(CultureInfo.InvariantCulture, $"heap limit {bytes / 1024.0 / 1024:0} MB"));
        }

        if (variables.TryGetValue("GCConserveMem", out var conserve) && Convert.ToInt64(conserve, CultureInfo.InvariantCulture) is > 0 and var level)
        {
            parts.Add(string.Create(CultureInfo.InvariantCulture, $"conserve memory {level}"));
        }

        parts.Add(string.Create(CultureInfo.InvariantCulture, $"{GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / 1024.0 / 1024 / 1024:0.0} GB available"));
        return string.Join(", ", parts);
    }

    /// <summary>Every setting the runtime reports that is in <see cref="Shown"/>, for a test or a diagnosis.</summary>
    public static IReadOnlyDictionary<string, object> Settings() =>
        GC.GetConfigurationVariables().Where(v => Shown.Contains(v.Key)).ToDictionary(v => v.Key, v => v.Value);
}
