using System.Globalization;
using FASoft.Waf.Core;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.Web;

namespace FASoft.Waf.Host.Hosting;

/// <summary>Where signature packs are downloaded from (<c>Gateway:SignatureUpdates</c>).</summary>
public sealed class SignatureUpdateOptions
{
    public const string SectionName = "Gateway:SignatureUpdates";

    /// <summary>The release asset FA-Soft publishes every pack as (the <c>signatures</c> release of the repository).</summary>
    public const string DefaultUrl = "https://github.com/FA-Soft/WAF/releases/download/signatures/signatures.json";

    /// <summary>The pack file to download. Only this file is fetched; nothing about the gateway is sent.</summary>
    public string Url { get; set; } = DefaultUrl;
}

/// <summary>The public keys whose packs are installed: the built-in ones (tests replace them).</summary>
public sealed class TrustedSignatureKeys(IReadOnlyDictionary<string, byte[]> keys)
{
    public static TrustedSignatureKeys Production { get; } = new(SignaturePackKeys.Production);

    public IReadOnlyDictionary<string, byte[]> Keys { get; } = keys;
}

/// <summary>A pack in use: its stored row, content and when each signature was first installed.</summary>
internal sealed record LoadedSignaturePack(InstalledSignaturePack Row, SignaturePackContent Content, IReadOnlyDictionary<string, DateTimeOffset> FirstInstalled);

/// <summary>
/// The signature pack the WAF engine is built with. Kept apart from <see cref="SignaturePackService"/> so the
/// configuration service can read it without depending on the service that installs packs.
/// </summary>
internal sealed class SignaturePackHolder
{
    private volatile LoadedSignaturePack? _current;

    public LoadedSignaturePack? Current => _current;

    public void Set(LoadedSignaturePack? pack) => _current = pack;

    /// <summary>The pack's signatures for the detector, with the test period of <paramref name="testDays"/> days.</summary>
    public IReadOnlyList<PackSignature> SignaturesFor(int testDays) =>
        _current is { } pack ? SignaturePack.ToDetector(pack.Content, pack.FirstInstalled, testDays) : [];
}

/// <summary>
/// Installs signature packs (step 69): checked downloads once a day when updates are on, imported files, rollback,
/// and packs changed by <c>wafctl</c>. A pack is verified (FA-Soft's signature, this version, every pattern) and an
/// engine is built with it before it is stored; a pack that fails any check is refused, logged and audited, and the
/// signatures in use stay as they are. Applying a pack swaps in a new engine for the running configuration, without
/// a restart.
/// </summary>
internal sealed partial class SignaturePackService(
    SignaturePackStore store,
    SignaturePackHolder holder,
    GatewayConfigurationService configurations,
    AuditLogStore audit,
    SignatureUpdateOptions options,
    TrustedSignatureKeys keys,
    TimeProvider time,
    ILogger<SignaturePackService> logger) : BackgroundService, ISignaturePacks
{
    /// <summary>How often a new pack is looked for, when updates are on.</summary>
    public static readonly TimeSpan CheckInterval = TimeSpan.FromHours(24);

    /// <summary>How often <c>config.db</c> is checked for a pack changed by wafctl: one small query.</summary>
    public static readonly TimeSpan SyncInterval = TimeSpan.FromSeconds(10);

    /// <summary>The audit action of every installation and rollback.</summary>
    public const string AuditAction = "signatures.updated";

    /// <summary>The audit action of a refused pack.</summary>
    public const string RefusedAuditAction = "signatures.refused";

    private static readonly AuditActor AutomaticUpdate = AuditActor.System("automatic signature update");

    private readonly SemaphoreSlim _gate = new(1, 1);
    private VerifiedSignaturePack? _available;
    private DateTimeOffset? _lastCheck;
    private string? _lastError;

    public SignaturePackStatus Status
    {
        get
        {
            var pack = holder.Current;
            var testDays = configurations.RunningSettings?.NewSignatureTestDays ?? AttackDetectionSettings.DefaultNewSignatureTestDays;
            var now = time.GetUtcNow();
            return pack is null
                ? SignaturePackStatus.None with { AvailableVersion = _available?.Content.Version, LastCheck = _lastCheck, LastError = _lastError }
                : new SignaturePackStatus(
                    pack.Row.Version, pack.Row.InstalledAt, pack.Row.InstalledBy, pack.Content.Changelog, pack.Content.Signatures.Count,
                    holder.SignaturesFor(testDays).Count(s => s.TestUntil > now), _available?.Content.Version, _lastCheck, _lastError);
        }
    }

    /// <summary>Loads the active pack from <c>config.db</c> (at start, before the engine is built). A pack that no longer verifies is not used.</summary>
    public async Task LoadAsync(CancellationToken cancellationToken)
    {
        var row = await store.GetActiveAsync(cancellationToken).ConfigureAwait(false);
        holder.Set(row is null ? null : Load(row));
    }

    private LoadedSignaturePack? Load(InstalledSignaturePack row)
    {
        var (pack, error) = SignaturePack.Verify(System.Text.Encoding.UTF8.GetBytes(row.File), keys.Keys);
        if (pack is null)
        {
            LogStoredInvalid(logger, row.Version, error ?? string.Empty);
            return null;
        }

        return new LoadedSignaturePack(row, pack.Content, row.FirstInstalledTimes());
    }

    public Task<SignaturePackResult> ImportAsync(byte[] file, AuditActor actor, CancellationToken cancellationToken) =>
        LockedAsync(() => InstallCoreAsync(file, "import", actor, onlyNewer: false, cancellationToken), cancellationToken);

    public Task<SignaturePackResult> CheckNowAsync(AuditActor actor, CancellationToken cancellationToken) =>
        LockedAsync(() => CheckCoreAsync(actor, configurations.RunningSettings?.SignatureUpdates == SignatureUpdateMode.Install, cancellationToken), cancellationToken);

    public Task<SignaturePackResult> InstallAvailableAsync(AuditActor actor, CancellationToken cancellationToken) =>
        LockedAsync(
            () => _available is { } available
                ? InstallCoreAsync(available.File, "update", actor, onlyNewer: false, cancellationToken)
                : Task.FromResult(new SignaturePackResult(false, "No new signature pack is waiting to be installed.")),
            cancellationToken);

    public Task<SignaturePackResult> RollbackAsync(AuditActor actor, CancellationToken cancellationToken) =>
        LockedAsync(async () =>
        {
            var before = holder.Current?.Row.Version;
            var previous = await store.RollbackAsync(cancellationToken).ConfigureAwait(false);
            if (previous is null)
            {
                return new SignaturePackResult(false, "There is no previous signature pack to return to.");
            }

            await ApplyAsync(cancellationToken).ConfigureAwait(false);
            var summary = $"Signature pack {previous.Version} active again (was {before}).";
            await audit.RecordAsync(AuditCategory.Configuration, AuditAction, actor, summary, cancellationToken: cancellationToken).ConfigureAwait(false);
            LogRolledBack(logger, previous.Version, actor.UserName);
            return new SignaturePackResult(true, summary);
        }, cancellationToken);

    public Task<IReadOnlyList<InstalledSignaturePack>> GetHistoryAsync(CancellationToken cancellationToken) => store.GetHistoryAsync(20, cancellationToken);

    private async Task<SignaturePackResult> LockedAsync(Func<Task<SignaturePackResult>> action, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await action().ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<SignaturePackResult> CheckCoreAsync(AuditActor actor, bool install, CancellationToken cancellationToken)
    {
        _lastCheck = time.GetUtcNow();
        byte[] file;
        try
        {
            file = await DownloadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidDataException)
        {
            _lastError = $"The signature pack could not be downloaded from {options.Url}: {ex.Message}";
            LogDownloadFailed(logger, options.Url, ex.Message);
            return new SignaturePackResult(false, _lastError);
        }

        var (pack, error) = SignaturePack.Verify(file, keys.Keys);
        if (pack is null)
        {
            return await RefuseAsync(error!, "update", actor, cancellationToken).ConfigureAwait(false);
        }

        if (!IsNewer(pack.Content.Version))
        {
            _available = null;
            _lastError = null;
            return new SignaturePackResult(true, $"The signatures are up to date (pack {holder.Current?.Row.Version ?? pack.Content.Version}).");
        }

        if (!install)
        {
            _available = pack;
            _lastError = null;
            return new SignaturePackResult(true, $"Signature pack {pack.Content.Version} is available.");
        }

        return await InstallCoreAsync(file, "update", actor, onlyNewer: true, cancellationToken).ConfigureAwait(false);
    }

    private bool IsNewer(string version) =>
        holder.Current is not { } current
        || (SignaturePack.ParseVersion(version) is { } candidate && SignaturePack.ParseVersion(current.Row.Version) is { } installed && candidate > installed);

    private async Task<byte[]> DownloadAsync(CancellationToken cancellationToken)
    {
        using var http = new HttpClient(new SocketsHttpHandler { AutomaticDecompression = System.Net.DecompressionMethods.All }, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(60),
        };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("WafGateway-signature-update"); // no version, no identifiers
        using var response = await http.GetAsync(new Uri(options.Url), HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length > SignaturePack.MaxFileBytes)
            {
                throw new InvalidDataException($"The file is larger than {SignaturePack.MaxFileBytes / 1024 / 1024} MB.");
            }
        }

        return buffer.ToArray();
    }

    private async Task<SignaturePackResult> InstallCoreAsync(byte[] file, string source, AuditActor actor, bool onlyNewer, CancellationToken cancellationToken)
    {
        var (pack, error) = SignaturePack.Verify(file, keys.Keys);
        if (pack is null)
        {
            return await RefuseAsync(error!, source, actor, cancellationToken).ConfigureAwait(false);
        }

        if (onlyNewer && !IsNewer(pack.Content.Version))
        {
            return new SignaturePackResult(true, $"The signatures are up to date (pack {holder.Current?.Row.Version}).");
        }

        // An engine must build with the pack before anything changes.
        if (await configurations.TryBuildWithAsync(SignaturePack.ToDetector(pack.Content, new Dictionary<string, DateTimeOffset>(), 0), cancellationToken)
            .ConfigureAwait(false) is { } buildError)
        {
            return await RefuseAsync(buildError, source, actor, cancellationToken).ConfigureAwait(false);
        }

        var previousIds = holder.Current?.Content.Signatures.Select(s => s.Id).ToHashSet(StringComparer.Ordinal) ?? [];
        await store.InstallAsync(pack.Content.Version, SignaturePack.Text(file), pack.Content.Signatures.Select(s => s.Id), source, actor.UserName, cancellationToken)
            .ConfigureAwait(false);
        await ApplyAsync(cancellationToken).ConfigureAwait(false);
        _available = null;
        _lastError = null;

        var added = pack.Content.Signatures.Count(s => !previousIds.Contains(s.Id));
        var urgent = pack.Content.Signatures.Count(s => s.Urgent && !previousIds.Contains(s.Id));
        var summary = string.Create(CultureInfo.InvariantCulture,
            $"Signature pack {pack.Content.Version} installed ({source}): {pack.Content.Signatures.Count} signatures, {added} new ({urgent} urgent).");
        await audit.RecordAsync(AuditCategory.Configuration, AuditAction, actor, summary, $"SHA-256 {SignaturePack.Fingerprint(file)}. {pack.Content.Changelog}",
            cancellationToken).ConfigureAwait(false);
        LogInstalled(logger, pack.Content.Version, source, actor.UserName, added);
        return new SignaturePackResult(true, summary);
    }

    private async Task<SignaturePackResult> RefuseAsync(string reason, string source, AuditActor actor, CancellationToken cancellationToken)
    {
        _lastError = $"A signature pack was refused: {reason} The signatures in use did not change.";
        LogRefused(logger, source, reason);
        await audit.RecordAsync(AuditCategory.Configuration, RefusedAuditAction, actor, $"Signature pack refused ({source}).", reason, cancellationToken)
            .ConfigureAwait(false);
        return new SignaturePackResult(false, _lastError);
    }

    /// <summary>Loads the active pack and swaps in an engine built with it.</summary>
    private async Task ApplyAsync(CancellationToken cancellationToken)
    {
        await LoadAsync(cancellationToken).ConfigureAwait(false);
        await configurations.RebuildEngineAsync(cancellationToken).ConfigureAwait(false);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var nextCheck = time.GetUtcNow().AddMinutes(1);
        using var timer = new PeriodicTimer(SyncInterval, time);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                try
                {
                    await SyncWithStoreAsync(stoppingToken).ConfigureAwait(false);
                    if (time.GetUtcNow() >= nextCheck)
                    {
                        nextCheck = time.GetUtcNow() + CheckInterval;
                        var mode = configurations.RunningSettings?.SignatureUpdates ?? SignatureUpdateMode.Off;
                        if (mode != SignatureUpdateMode.Off)
                        {
                            await LockedAsync(() => CheckCoreAsync(AutomaticUpdate, mode == SignatureUpdateMode.Install, stoppingToken), stoppingToken).ConfigureAwait(false);
                        }
                    }
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    throw;
                }
#pragma warning disable CA1031 // Signature updates must never stop the gateway.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    LogLoopFailed(logger, ex);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // shutting down
        }
    }

    /// <summary>Applies a pack change made outside the gateway (<c>wafctl signatures rollback</c>).</summary>
    private async Task SyncWithStoreAsync(CancellationToken cancellationToken)
    {
        var active = await store.GetActiveIdAsync(cancellationToken).ConfigureAwait(false);
        if (active == (holder.Current?.Row.Id ?? 0))
        {
            return;
        }

        await LockedAsync(async () =>
        {
            await ApplyAsync(cancellationToken).ConfigureAwait(false);
            LogExternalChange(logger, holder.Current?.Row.Version ?? "(none)");
            return new SignaturePackResult(true, string.Empty);
        }, cancellationToken).ConfigureAwait(false);
    }

    public override void Dispose()
    {
        _gate.Dispose();
        base.Dispose();
    }

    [LoggerMessage(EventId = 400, Level = LogLevel.Information, Message = "Signature pack {Version} installed ({Source}) by {Author}: {Added} new signature(s).")]
    private static partial void LogInstalled(ILogger logger, string version, string source, string author, int added);

    [LoggerMessage(EventId = 401, Level = LogLevel.Error, Message = "Signature pack refused ({Source}): {Reason} The signatures in use did not change.")]
    private static partial void LogRefused(ILogger logger, string source, string reason);

    [LoggerMessage(EventId = 402, Level = LogLevel.Warning, Message = "Signature pack {Version} is active again (rollback by {Author}).")]
    private static partial void LogRolledBack(ILogger logger, string version, string author);

    [LoggerMessage(EventId = 403, Level = LogLevel.Warning, Message = "Checking for a signature pack at {Url} failed: {Reason}")]
    private static partial void LogDownloadFailed(ILogger logger, string url, string reason);

    [LoggerMessage(EventId = 404, Level = LogLevel.Error, Message = "The stored signature pack {Version} does not verify and is not used: {Reason}")]
    private static partial void LogStoredInvalid(ILogger logger, string version, string reason);

    [LoggerMessage(EventId = 405, Level = LogLevel.Warning, Message = "Signature pack {Version}, changed outside the gateway (wafctl), is now in use.")]
    private static partial void LogExternalChange(ILogger logger, string version);

    [LoggerMessage(EventId = 406, Level = LogLevel.Error, Message = "Signature updates failed; retrying.")]
    private static partial void LogLoopFailed(ILogger logger, Exception exception);
}
