namespace FASoft.Waf.Core.Configuration;

/// <summary>
/// A subscription to an IP reputation list (step 70): a plain-text list of addresses and ranges (one per line, <c>#</c>
/// and <c>;</c> start a comment) downloaded over HTTPS and refreshed in the background. Rules and rate limits use it
/// with the <see cref="ConditionField.IpList"/> condition.
/// </summary>
public sealed class IpListSubscription
{
    public const int DefaultRefreshHours = 6;
    public const int MinRefreshHours = 1;
    public const int MaxRefreshHours = 24 * 7;
    public const int MaxNameLength = 64;
    public const int MaxUrlLength = 2000;

    /// <summary>The name rules use, e.g. <c>spamhaus-drop</c>: lower-case letters, digits and hyphens.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Where the list is downloaded from; https only.</summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>Hours between refreshes (1 to 168; default 6).</summary>
    public int RefreshHours { get; set; } = DefaultRefreshHours;

    /// <summary>
    /// Also match local and private addresses (10.0.0.0/8, 192.168.0.0/16, loopback, …). Off by default: several lists
    /// (FireHOL level 1) include these "bogon" ranges, which would otherwise block the gateway's own network.
    /// </summary>
    public bool IncludeLocalAddresses { get; set; }

    /// <summary>What the list is, shown on the Blocklists page.</summary>
    public string? Description { get; set; }
}

/// <summary>A ready-made list on the Blocklists page (step 70).</summary>
/// <param name="Name">The subscription name it gets.</param>
/// <param name="Title">Its name in the admin UI.</param>
/// <param name="Url">Where it is downloaded from.</param>
/// <param name="Description">What it contains.</param>
/// <param name="Licence">Its terms of use, in short (see docs/admin-guide.md).</param>
public sealed record IpListSource(string Name, string Title, string Url, string Description, string Licence);

/// <summary>The ready-made IP reputation lists (step 70).</summary>
public static class IpListCatalog
{
    public static IReadOnlyList<IpListSource> All { get; } =
    [
        new("spamhaus-drop", "Spamhaus DROP (IPv4)", "https://www.spamhaus.org/drop/drop.txt",
            "Hijacked and criminal networks (\"Don't Route Or Peer\"); since 2024 it also holds the former EDROP list.",
            "Free to use, including commercially, under the Spamhaus DROP terms; do not redistribute the data."),
        new("spamhaus-drop-v6", "Spamhaus DROP (IPv6)", "https://www.spamhaus.org/drop/dropv6.txt",
            "The IPv6 networks of Spamhaus DROP.",
            "As Spamhaus DROP."),
        new("firehol-level1", "FireHOL level 1", "https://iplists.firehol.org/files/firehol_level1.netset",
            "A combination of lists with very few false positives: Spamhaus DROP, DShield top attackers, Feodo, abuse lists and unroutable (bogon) ranges.",
            "Free; each source list keeps its own licence (FireHOL lists them)."),
        new("tor-exit-nodes", "Tor exit nodes", "https://check.torproject.org/torbulkexitlist",
            "Addresses of Tor exit relays: traffic from them is anonymous, not necessarily malicious.",
            "Public data of the Tor Project."),
        new("feodo-tracker", "abuse.ch Feodo Tracker", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
            "Botnet command-and-control servers (Dridex, Emotet, QakBot and others).",
            "CC0: free for any use."),
    ];

    /// <summary>The ready-made list of that name, or null.</summary>
    public static IpListSource? Find(string? name) => All.FirstOrDefault(s => s.Name == name);
}
