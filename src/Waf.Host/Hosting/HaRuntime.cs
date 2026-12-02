using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Proxy;
using FASoft.Waf.Web;

namespace FASoft.Waf.Host.Hosting;

/// <summary>The installed signature pack of the primary.</summary>
internal sealed record HaPack(string Version, string File);

/// <summary>
/// What a failover must not lose (step 74, part 3), from the primary (<c>GET /ha/v1/runtime</c>): the sign-in sessions of
/// protected routes and the bans, by hash; the signature pack, when the standby has another version; the downloaded IP
/// lists, by hash. A part that did not change is left out.
/// </summary>
internal sealed record HaRuntimeMessage(
    string StateHash, List<RouteSessionState>? Sessions, List<Ban>? Bans, HaPack? Pack, string ListsHash, List<CachedIpList>? Lists);

/// <summary>Builds <see cref="HaRuntimeMessage"/> on the primary and applies it on the standby.</summary>
internal sealed class HaRuntime(
    RouteAccessSessions sessions, BanList bans, SignaturePackStore packs, IpListCache lists, IServiceProvider services)
{
    private static readonly JsonSerializerOptions Options = new();

    /// <summary>The primary's state, leaving out what the standby already has.</summary>
    public async Task<HaRuntimeMessage> BuildAsync(string? haveState, string? havePack, string? haveLists, CancellationToken cancellationToken)
    {
        // A session's last request in whole minutes: the hash changes when one starts or ends, not with every request.
        var sessionList = sessions.Snapshot().OrderBy(s => s.Key, StringComparer.Ordinal).ToList();
        var banList = bans.Active().OrderBy(b => b.Network, StringComparer.Ordinal).ToList();
        var stateHash = Hash(JsonSerializer.Serialize(new
        {
            Sessions = sessionList.Select(s => new { s.Key, s.SecurityStamp, Minute = s.LastSeen.ToUnixTimeSeconds() / 60 }),
            Bans = banList,
        }, Options));

        var active = await packs.GetActiveAsync(cancellationToken).ConfigureAwait(false);
        var cached = (await lists.GetAllAsync(cancellationToken).ConfigureAwait(false)).Where(l => l.Text is not null).OrderBy(l => l.Name, StringComparer.Ordinal).ToList();
        var listsHash = Hash(string.Join('\n', cached.Select(l => $"{l.Name}|{l.Url}|{l.FetchedAt?.ToUnixTimeMilliseconds()}")));

        var sendState = haveState != stateHash;
        return new HaRuntimeMessage(
            stateHash,
            sendState ? sessionList : null,
            sendState ? banList : null,
            active is not null && active.Version != havePack ? new HaPack(active.Version, active.File) : null,
            listsHash,
            haveLists != listsHash ? cached : null);
    }

    /// <summary>Takes over what the message carries; returns a short description of what changed, or null.</summary>
    public async Task<string?> ApplyAsync(HaRuntimeMessage message, AuditActor replication, CancellationToken cancellationToken)
    {
        var changes = new List<string>();
        if (message.Sessions is { } kept)
        {
            if (sessions.Synchronize(kept) > 0)
            {
                changes.Add("sign-in sessions");
            }
        }

        if (message.Bans is { } banned)
        {
            if (bans.Synchronize(banned) > 0)
            {
                changes.Add("bans");
            }
        }

        if (message.Pack is { } pack)
        {
            var result = await services.GetRequiredService<ISignaturePacks>().ImportAsync(Encoding.UTF8.GetBytes(pack.File), replication, cancellationToken).ConfigureAwait(false);
            changes.Add(result.Succeeded ? $"signature pack {pack.Version}" : $"signature pack {pack.Version} refused: {result.Message}");
        }

        if (message.Lists is { } downloaded)
        {
            var mine = (await lists.GetAllAsync(cancellationToken).ConfigureAwait(false)).ToDictionary(l => l.Name, StringComparer.Ordinal);
            var newer = 0;
            foreach (var list in downloaded)
            {
                if (list.Text is not null && list.FetchedAt is { } fetched
                    && (!mine.TryGetValue(list.Name, out var own) || own.Url != list.Url || own.Text is null || own.FetchedAt < fetched))
                {
                    await lists.SaveAsync(list.Name, list.Url, list.Text, list.ETag, list.LastModified, fetched, cancellationToken).ConfigureAwait(false);
                    newer++;
                }
            }

            // Loaded also when none is newer: the subscriptions may have arrived with the configuration since.
            await services.GetRequiredService<IpListService>().LoadAsync(cancellationToken).ConfigureAwait(false);
            if (newer > 0)
            {
                changes.Add("IP lists");
            }
        }

        return changes.Count == 0 ? null : string.Join(", ", changes);
    }

    private static string Hash(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
}
