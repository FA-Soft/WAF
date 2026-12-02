using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Hosting;
using FASoft.Waf.Data;
using FASoft.Waf.Web;

namespace FASoft.Waf.Host.Hosting;

/// <summary>What one gateway of a pair tells the other about itself (<c>GET /ha/v1/state</c>).</summary>
internal sealed record HaNodeState(
    string Name, HaRole Role, long Version, string Sha256, DateTime CreatedAtUtc, DateTimeOffset? PrimarySince, string Author, string? Comment, string? Json);

/// <summary>An audit entry as it crosses the replication channel.</summary>
internal sealed record HaAuditEntry(long Id, DateTime TimestampUtc, AuditCategory Category, string Action, string UserName, string? ClientIp, string Source, string Summary, string? Details);

internal sealed record HaPairRequest(string Name, int Port, string Proof);

/// <summary>The certificates, accounts and settings of the primary (<c>GET /ha/v1/secrets</c>), with their hash.</summary>
internal sealed record HaSecretsMessage(string Hash, string Bundle);

internal sealed record HaPairResponse(string Name, string Proof);

/// <summary>
/// High availability, part 1 (step 74): pairing two gateways, the mutual-TLS replication channel, and the standby following
/// the primary's configuration.
/// </summary>
/// <remarks>
/// <para>
/// Pairing: the primary opens a pairing and shows a one-time code (10 minutes). The standby connects, learns the primary's
/// certificate, and sends proof that it knows the code bound to both certificates' fingerprints; the primary answers with
/// its own proof. A man in the middle without the code cannot produce either, so each side pins the other's real
/// certificate. From then on the replication port only completes a TLS handshake with the paired certificate.
/// </para>
/// <para>
/// Replication: the primary tells the standby when a configuration was activated; each side also asks the other for its
/// state every <see cref="HighAvailabilityOptions.CheckIntervalSeconds"/>. The standby activates the primary's
/// configuration when it differs from its own (the same checks and engine as any change) and copies the primary's audit
/// entries. A configuration change made on the standby itself is refused.
/// </para>
/// <para>
/// Split brain: when both act as primary, the one with the older configuration (then, the one that became primary
/// earlier) refuses changes until it is made the standby again.
/// </para>
/// </remarks>
internal sealed partial class HighAvailabilityService : BackgroundService, IHighAvailability
{
    /// <summary>The end of the source of audit entries copied from the primary (the event export skips them, step 76).</summary>
    public const string CopiedSourceSuffix = " (primary)";

    /// <summary>How long a pairing code is valid.</summary>
    public static readonly TimeSpan PairingValidity = TimeSpan.FromMinutes(10);

    private const string Purpose = "FASoft.Waf.HighAvailability.v1";
    private const int AuditPage = 200;
    private static readonly AuditActor Self = AuditActor.System("high availability");

    private readonly HaGate _gate;
    private readonly StoragePaths _paths;
    private readonly ConfigurationStore _store;
    private readonly AuditLogStore _audit;
    private readonly IServiceProvider _services;
    private readonly IDataProtector _protector;
    private readonly HighAvailabilityOptions _options;
    private readonly GatewayEndpointOptions _endpoints;
    private readonly TimeProvider _time;
    private readonly ILogger<HighAvailabilityService> _logger;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly SemaphoreSlim _wake = new(0, int.MaxValue);
    private readonly string _nodeName;

    private HaState _state = new();
    private DateTime? _stateWritten;
    private X509Certificate2? _certificate;
    private (string Code, DateTimeOffset Expires)? _pairing;
    private WebApplication? _server;
    private HttpClient? _client;
    private string? _clientFor;
    private HaNodeState? _peerState;
    private DateTimeOffset? _lastContact;
    private string? _lastError;
    private bool _splitBrain;
    private long? _localVersion;
    private string? _localSha;

    public HighAvailabilityService(
        HaGate gate, StoragePaths paths, ConfigurationStore store, AuditLogStore audit, IServiceProvider services, IDataProtectionProvider protection,
        IOptions<HighAvailabilityOptions> options, IOptions<GatewayEndpointOptions> endpoints, IConfiguration configuration, TimeProvider time,
        ILogger<HighAvailabilityService> logger)
    {
        _gate = gate;
        _paths = paths;
        _store = store;
        _audit = audit;
        _services = services;
        _protector = protection.CreateProtector(Purpose);
        _options = options.Value;
        _endpoints = endpoints.Value;
        _time = time;
        _logger = logger;
        _nodeName = configuration["Gateway:HighAvailability:NodeName"] is { Length: > 0 } name ? name : Environment.MachineName;
    }

    private GatewayConfigurationService Configurations => _services.GetRequiredService<GatewayConfigurationService>();

    private HaSecrets Secrets => _services.GetRequiredService<HaSecrets>();

    private HaRuntime Runtime => _services.GetRequiredService<HaRuntime>();

    // Standby: what of the primary's runtime state it already has (step 74, part 3; asked again after a restart).
    private string? _runtimeHash;
    private string? _listsHash;
    private long _lastPokeTicks;

    private bool Enabled => _options.Port > 0;

    // ---------------------------------------------------------------------------------------------------------------
    // Status and actions (admin UI, wafctl through ha.json)
    // ---------------------------------------------------------------------------------------------------------------

    public HaStatus Status
    {
        get
        {
            var state = _state;
            var peer = _peerState;
            var inSync = peer is not null && _localSha is not null && peer.Sha256 == _localSha;
            long? lag = state.Role == HaRole.Standby && peer is not null
                ? inSync ? 0 : Math.Max(0, peer.Version - (state.PrimaryVersion ?? 0))
                : null;
            var pairing = _pairing is { } open && open.Expires > _time.GetUtcNow() ? open : ((string, DateTimeOffset)?)null;
            var now = _time.GetUtcNow();
            return new HaStatus(
                state.Role, _nodeName, state.Peer, peer?.Role, _lastContact, _lastError, inSync, peer?.Version, lag, _splitBrain, _gate.Refusal,
                pairing?.Item1, pairing?.Item2, _options.Port)
            {
                BehindFor = _behindSince is { } since && state.Peer is not null ? now - since : null,
                Alert = state.Peer is not null && HaBehind.IsAlert(_behindSince, now),
            };
        }
    }

    public async Task<(string Code, DateTimeOffset Expires)> StartPairingAsync(AuditActor actor, CancellationToken cancellationToken)
    {
        EnsureEnabled();
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_state.Role == HaRole.Standby)
            {
                throw new InvalidOperationException("This gateway is a standby: open the pairing on the primary.");
            }

            EnsureCertificate();
            var code = NewCode();
            _pairing = (code, _time.GetUtcNow() + PairingValidity);
            await EnsureServerAsync().ConfigureAwait(false);
            await _audit.RecordAsync(AuditCategory.Security, AuditActions.HaPairingStarted, actor, "Opened a pairing for a standby (10 minutes).",
                cancellationToken: cancellationToken).ConfigureAwait(false);
            return _pairing.Value;
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<string?> JoinAsync(string address, string code, AuditActor actor, CancellationToken cancellationToken)
    {
        EnsureEnabled();
        if (!TryParseAddress(address, out var url))
        {
            return Text.N("Enter the primary's address, e.g. 10.0.0.5 or 10.0.0.5:8901.");
        }

        var normalized = NormalizeCode(code);
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_state.Role != HaRole.Alone)
            {
                return Text.N("This gateway is already paired. End the pairing first.");
            }

            var certificate = EnsureCertificate();
            var mine = Thumbprint(certificate);

            // 1. Learn the primary's certificate (the pairing code proves it below).
            string? seen = null;
            using (var hello = NewClient(certificate, c => { seen = c is null ? null : Thumbprint(c); return c is not null; }))
            {
                try
                {
                    using var response = await hello.GetAsync(new Uri(url, "/ha/v1/hello"), cancellationToken).ConfigureAwait(false);
                    if (!response.IsSuccessStatusCode)
                    {
                        return Text.N("The other gateway has no open pairing. Open one there and enter its code within 10 minutes.");
                    }
                }
                catch (HttpRequestException ex)
                {
                    return Text.F("The other gateway could not be reached: {0}", ex.Message);
                }
            }

            if (seen is null)
            {
                return Text.N("The other gateway did not show a certificate.");
            }

            // 2. Prove the code, pinned to that certificate, and check the primary's proof.
            using var client = NewClient(certificate, c => c is not null && Thumbprint(c) == seen);
            var request = new HaPairRequest(_nodeName, _options.Port, Proof(normalized, "standby", mine, seen));
            HaPairResponse? answer;
            try
            {
                using var response = await client.PostAsJsonAsync(new Uri(url, "/ha/v1/pair"), request, cancellationToken).ConfigureAwait(false);
                if (!response.IsSuccessStatusCode)
                {
                    return Text.N("The pairing code is wrong or has expired.");
                }

                answer = await response.Content.ReadFromJsonAsync<HaPairResponse>(cancellationToken).ConfigureAwait(false);
            }
            catch (HttpRequestException ex)
            {
                return Text.F("The other gateway could not be reached: {0}", ex.Message);
            }

            if (answer is null || !Matches(answer.Proof, Proof(normalized, "primary", seen, mine)))
            {
                return Text.N("The other gateway could not prove it knows the pairing code. Nothing was changed.");
            }

            _state = _state with
            {
                Role = HaRole.Standby,
                Peer = new HaPeer(answer.Name, url.GetLeftPart(UriPartial.Authority), seen),
                PrimarySince = null,
                PrimaryVersion = null,
                AuditCursor = 0,
                SecretsHash = null,
            };
            _runtimeHash = null;
            _listsHash = null;
            WriteState();
            UpdateGate();
            await EnsureServerAsync().ConfigureAwait(false);
            await _audit.RecordAsync(AuditCategory.Security, AuditActions.HaPaired, actor, $"Joined {answer.Name} as its standby.",
                cancellationToken: cancellationToken).ConfigureAwait(false);
            LogPaired(_logger, answer.Name, "standby");
        }
        finally
        {
            _lock.Release();
        }

        _wake.Release();
        return null;
    }

    public async Task PromoteAsync(AuditActor actor, CancellationToken cancellationToken)
    {
        await ChangeRoleAsync(HaRole.Primary, actor, AuditActions.HaPromoted, "This gateway is now the primary.", cancellationToken).ConfigureAwait(false);
    }

    public async Task DemoteAsync(AuditActor actor, CancellationToken cancellationToken)
    {
        await ChangeRoleAsync(HaRole.Standby, actor, AuditActions.HaDemoted, "This gateway is now the standby.", cancellationToken).ConfigureAwait(false);
    }

    public async Task UnpairAsync(AuditActor actor, CancellationToken cancellationToken)
    {
        HaPeer? peer;
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            peer = _state.Peer;
            if (peer is not null)
            {
                await TryPostAsync("/ha/v1/unpaired", cancellationToken).ConfigureAwait(false);
            }

            await UnpairLockedAsync(actor, peer is null ? "Ended the pairing." : $"Ended the pairing with {peer.Name}.", cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task UnpairLockedAsync(AuditActor actor, string summary, CancellationToken cancellationToken)
    {
        _state = _state with { Role = HaRole.Alone, Peer = null, PrimarySince = null, PrimaryVersion = null, AuditCursor = 0, SecretsHash = null };
        _runtimeHash = null;
        _listsHash = null;
        _peerState = null;
        _splitBrain = false;
        _lastContact = null;
        _lastError = null;
        _behindSince = null;
        _behindLogged = false;
        WriteState();
        UpdateGate();
        if (_pairing is null)
        {
            await StopServerAsync().ConfigureAwait(false);
        }

        await _audit.RecordAsync(AuditCategory.Security, AuditActions.HaUnpaired, actor, summary, cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    private async Task ChangeRoleAsync(HaRole role, AuditActor actor, string action, string summary, CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_state.Peer is null)
            {
                throw new InvalidOperationException("This gateway is not paired.");
            }

            _state = _state with
            {
                Role = role,
                PrimarySince = role == HaRole.Primary ? _time.GetUtcNow() : null,
                PrimaryVersion = null,
            };
            _splitBrain = false;
            WriteState();
            UpdateGate();
            await _audit.RecordAsync(AuditCategory.Security, action, actor, summary, cancellationToken: cancellationToken).ConfigureAwait(false);
            LogRoleChanged(_logger, role.ToString());
        }
        finally
        {
            _lock.Release();
        }

        _wake.Release();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Background: start, the check loop, telling the standby
    // ---------------------------------------------------------------------------------------------------------------

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        LoadState();
        if (Enabled && _state.Role != HaRole.Alone)
        {
            try
            {
                EnsureCertificate();
                await EnsureServerAsync().ConfigureAwait(false);
            }
#pragma warning disable CA1031 // The gateway still serves traffic; the pair page shows the problem.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                _lastError = ex.Message;
                LogServerFailed(_logger, _options.Port, ex);
            }
        }

        Configurations.Activated += activated =>
        {
            if (_state.Role == HaRole.Primary && _state.Peer is not null)
            {
                _ = TellPeerAsync();
            }
        };

        // A new or lifted ban reaches the standby at once; sign-in sessions at its next check.
        var bans = _services.GetRequiredService<FASoft.Waf.Engine.BanList>();
        bans.Banned += _ => { if (_state.Role == HaRole.Primary && _state.Peer is not null) { TellPeerSoon(); } };
        bans.Unbanned += _ => { if (_state.Role == HaRole.Primary && _state.Peer is not null) { TellPeerSoon(); } };
        await base.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        await StopServerAsync().ConfigureAwait(false);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromSeconds(Math.Max(1, _options.CheckIntervalSeconds));
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await _wake.WaitAsync(interval, stoppingToken).ConfigureAwait(false);
                await CheckAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
#pragma warning disable CA1031 // Tried again at the next check.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                _lastError = ex.Message;
                LogCheckFailed(_logger, ex);
            }
        }
    }

    /// <summary>Asks the peer for its state; a standby takes over the primary's configuration and audit entries (tests call this).</summary>
    internal async Task CheckAsync(CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ReloadIfChanged();
            var local = await _store.GetLastKnownGoodAsync(cancellationToken).ConfigureAwait(false);
            _localVersion = local?.Version;
            _localSha = local?.Sha256;
            if (_pairing is { } open && open.Expires <= _time.GetUtcNow())
            {
                _pairing = null;
                if (_state.Role == HaRole.Alone)
                {
                    await StopServerAsync().ConfigureAwait(false);
                }
            }

            if (_state.Peer is not { } peer || !Enabled)
            {
                UpdateGate();
                return;
            }

            HaNodeState? remote;
            try
            {
                var want = _state.Role == HaRole.Standby ? "1" : "0";
                remote = await Client().GetFromJsonAsync<HaNodeState>(
                    new Uri(new Uri(peer.Url), $"/ha/v1/state?have={_localSha}&want={want}"), cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or AuthenticationException or System.Text.Json.JsonException)
            {
                _lastError = ex.Message;
                TrackBehind(behind: true);
                UpdateGate();
                return;
            }

            if (remote is null)
            {
                return;
            }

            _peerState = remote;
            _lastContact = _time.GetUtcNow();
            _lastError = null;

            if (_state.Role == HaRole.Standby && remote.Role == HaRole.Primary)
            {
                // Certificates first: the configuration may name an uploaded one.
                await CopySecretsAsync(remote.Name, cancellationToken).ConfigureAwait(false);
                await FollowAsync(remote, local, cancellationToken).ConfigureAwait(false);
                await CopyRuntimeAsync(remote.Name, cancellationToken).ConfigureAwait(false);
                await CopyAuditAsync(cancellationToken).ConfigureAwait(false);
            }

            _splitBrain = _state.Role == HaRole.Primary && remote.Role == HaRole.Primary;
            TrackBehind(behind: remote.Sha256 != _localSha || _lastError is not null);
            UpdateGate();
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>
    /// Since when the pair has not been in sync or in contact (step 74, part 4); null while it is. After
    /// <see cref="HaBehind.AlertAfter"/> the dashboard shows an alert, and the service log gets one line.
    /// </summary>
    private DateTimeOffset? _behindSince;
    private bool _behindLogged;

    private void TrackBehind(bool behind)
    {
        var now = _time.GetUtcNow();
        if (!behind)
        {
            if (_behindLogged)
            {
                LogInSyncAgain(_logger, _state.Peer?.Name ?? "?");
            }

            _behindSince = null;
            _behindLogged = false;
            return;
        }

        _behindSince ??= now;
        if (!_behindLogged && HaBehind.IsAlert(_behindSince, now))
        {
            _behindLogged = true;
            LogBehind(_logger, _state.Peer?.Name ?? "?", HaBehind.AlertAfter.TotalMinutes, _lastError ?? "the configurations differ");
        }
    }

    private async Task FollowAsync(HaNodeState primary, StoredConfiguration? local, CancellationToken cancellationToken)
    {
        if (primary.Json is null || primary.Sha256 == local?.Sha256)
        {
            if (primary.Sha256 == local?.Sha256 && _state.PrimaryVersion != primary.Version)
            {
                _state = _state with { PrimaryVersion = primary.Version };
                WriteState();
            }

            return;
        }

        var parsed = GatewayConfigurationJson.Parse(primary.Json);
        if (!parsed.IsValid)
        {
            _lastError = $"Version {primary.Version} of {primary.Name} is not valid here: {string.Join(" ", parsed.Errors)}";
            return;
        }

        var actor = new AuditActor(primary.Author, null, HaGate.ReplicationSource);
        var comment = string.IsNullOrWhiteSpace(primary.Comment)
            ? $"Version {primary.Version} of {primary.Name}."
            : $"Version {primary.Version} of {primary.Name}: {primary.Comment}";
        var result = await Configurations.ActivateAsync(parsed.Configuration!, actor, comment, cancellationToken).ConfigureAwait(false);
        if (!result.Succeeded)
        {
            _lastError = $"Version {primary.Version} of {primary.Name} could not be activated here: {string.Join(" ", result.Errors)}";
            LogFollowFailed(_logger, primary.Version, primary.Name, _lastError);
            return;
        }

        _localVersion = result.Version?.Version;
        _localSha = result.Version?.Sha256;
        _listsHash = null; // new subscriptions: the lists are asked for, and loaded, again
        _state = _state with { PrimaryVersion = primary.Version };
        WriteState();
        LogFollowed(_logger, primary.Version, primary.Name);
    }

    /// <summary>Takes over the primary's certificates, accounts and settings when they changed (step 74, part 2).</summary>
    private async Task CopySecretsAsync(string primary, CancellationToken cancellationToken)
    {
        var peer = _state.Peer!;
        using var response = await Client().GetAsync(
            new Uri(new Uri(peer.Url), $"/ha/v1/secrets?have={_state.SecretsHash}"), cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NoContent)
        {
            return;
        }

        response.EnsureSuccessStatusCode();
        var message = await response.Content.ReadFromJsonAsync<HaSecretsMessage>(cancellationToken).ConfigureAwait(false);
        if (message is null || message.Hash == _state.SecretsHash)
        {
            return;
        }

        try
        {
            await Secrets.ApplyAsync(message.Bundle, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or Microsoft.EntityFrameworkCore.DbUpdateException or CryptographicException)
        {
            _lastError = $"The certificates, accounts and settings of {primary} could not be taken over: {ex.Message}";
            LogSecretsFailed(_logger, primary, ex);
            return;
        }

        _state = _state with { SecretsHash = message.Hash };
        WriteState();
        await _audit.RecordAsync(AuditCategory.Security, AuditActions.HaSecretsCopied, Self,
            $"Certificates, accounts and settings copied from {primary}.", cancellationToken: cancellationToken).ConfigureAwait(false);
        LogSecretsCopied(_logger, primary);
    }

    /// <summary>Takes over the primary's sign-in sessions, bans, signature pack and IP lists (step 74, part 3).</summary>
    private async Task CopyRuntimeAsync(string primary, CancellationToken cancellationToken)
    {
        var peer = _state.Peer!;
        var pack = (await _services.GetRequiredService<SignaturePackStore>().GetActiveAsync(cancellationToken).ConfigureAwait(false))?.Version;
        var message = await Client().GetFromJsonAsync<HaRuntimeMessage>(
            new Uri(new Uri(peer.Url), $"/ha/v1/runtime?state={_runtimeHash}&pack={Uri.EscapeDataString(pack ?? string.Empty)}&lists={_listsHash}"),
            cancellationToken).ConfigureAwait(false);
        if (message is null)
        {
            return;
        }

        var replication = new AuditActor(primary, null, HaGate.ReplicationSource);
        var changed = await Runtime.ApplyAsync(message, replication, cancellationToken).ConfigureAwait(false);
        _runtimeHash = message.StateHash;
        _listsHash = message.ListsHash;
        if (changed is not null)
        {
            LogRuntimeCopied(_logger, changed, primary);
        }
    }

    /// <summary>Tells the standby at once, at most once a second (bans can come in floods).</summary>
    private void TellPeerSoon()
    {
        var now = _time.GetUtcNow().UtcTicks;
        var last = Interlocked.Read(ref _lastPokeTicks);
        if (now - last >= TimeSpan.TicksPerSecond && Interlocked.CompareExchange(ref _lastPokeTicks, now, last) == last)
        {
            _ = TellPeerAsync();
        }
    }

    private async Task CopyAuditAsync(CancellationToken cancellationToken)
    {
        var peer = _state.Peer!;
        for (var pages = 0; pages < 50; pages++)
        {
            var entries = await Client().GetFromJsonAsync<List<HaAuditEntry>>(
                new Uri(new Uri(peer.Url), string.Create(CultureInfo.InvariantCulture, $"/ha/v1/audit?after={_state.AuditCursor}")), cancellationToken).ConfigureAwait(false) ?? [];
            if (entries.Count == 0)
            {
                return;
            }

            // A configuration version made on the primary is recorded here when it is activated, with its own entry.
            await _audit.AppendCopiesAsync(
                entries.Where(e => e.Action != AuditActions.ConfigSaved).Select(e => new AuditEntry
                {
                    TimestampUtc = e.TimestampUtc, Category = e.Category, Action = e.Action, UserName = e.UserName, ClientIp = e.ClientIp,
                    Source = e.Source, Summary = e.Summary, Details = e.Details,
                }),
                peer.Name + CopiedSourceSuffix, cancellationToken).ConfigureAwait(false);
            _state = _state with { AuditCursor = entries[^1].Id };
            WriteState();
            if (entries.Count < AuditPage)
            {
                return;
            }
        }
    }

    private async Task TellPeerAsync()
    {
        await _lock.WaitAsync().ConfigureAwait(false);
        try
        {
            await TryPostAsync("/ha/v1/changed", CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task TryPostAsync(string path, CancellationToken cancellationToken)
    {
        if (_state.Peer is not { } peer || !Enabled)
        {
            return;
        }

        try
        {
            using var response = await Client().PostAsync(new Uri(new Uri(peer.Url), path), null, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or AuthenticationException)
        {
            _lastError = ex.Message; // the peer catches up at its next check
        }
    }

    /// <summary>Who may change the configuration here, as the rest of the gateway sees it.</summary>
    private void UpdateGate()
    {
        string? refusal = null;
        var peerName = _state.Peer?.Name ?? "?";
        if (_state.Role == HaRole.Standby)
        {
            refusal = $"This gateway is the standby of {peerName}: make configuration changes on the primary, or promote this gateway first (High availability page).";
        }
        else if (_splitBrain && _peerState is { } peer && !WinsSplitBrain(peer))
        {
            refusal = $"Both gateways act as primary, and {peerName} has the newer configuration. Changes are refused here until this gateway is made the standby again (High availability page).";
        }

        _gate.Set(_state.Role, refusal);
    }

    /// <summary>True when this primary keeps taking changes in a split brain: its configuration is newer, or, the same age, it became primary later.</summary>
    private bool WinsSplitBrain(HaNodeState peer)
    {
        var mine = _localSha is null ? DateTime.MinValue : CreatedAt();
        if (mine != peer.CreatedAtUtc)
        {
            return mine > peer.CreatedAtUtc;
        }

        return (_state.PrimarySince ?? DateTimeOffset.MinValue) >= (peer.PrimarySince ?? DateTimeOffset.MinValue);

        DateTime CreatedAt() => _store.GetLastKnownGoodAsync(CancellationToken.None).GetAwaiter().GetResult()?.CreatedAtUtc ?? DateTime.MinValue;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // The replication port
    // ---------------------------------------------------------------------------------------------------------------

    /// <summary>Whether a TLS client may connect: the paired gateway, or anyone while a pairing is open (only to pair).</summary>
    private bool AcceptsClient(X509Certificate2? certificate) =>
        certificate is not null
        && (_state.Peer is { } peer && Thumbprint(certificate) == peer.Thumbprint
            || _pairing is { } open && open.Expires > _time.GetUtcNow());

    private bool IsPeer(HttpContext context) =>
        context.Connection.ClientCertificate is { } certificate && _state.Peer is { } peer && Thumbprint(certificate) == peer.Thumbprint;

    private async Task EnsureServerAsync()
    {
        if (_server is not null || !Enabled)
        {
            return;
        }

        var certificate = EnsureCertificate();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            void Https(Microsoft.AspNetCore.Server.Kestrel.Core.ListenOptions listen) => listen.UseHttps(new HttpsConnectionAdapterOptions
            {
                ServerCertificate = certificate,
                ClientCertificateMode = ClientCertificateMode.RequireCertificate,
                ClientCertificateValidation = (client, _, _) => AcceptsClient(client),
                SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            });

            if (_endpoints.PublicBindAddress == "*")
            {
                kestrel.ListenAnyIP(_options.Port, Https);
            }
            else
            {
                kestrel.Listen(IPAddress.Parse(_endpoints.PublicBindAddress), _options.Port, Https);
            }
        });

        var app = builder.Build();
        app.MapGet("/ha/v1/hello", (HttpContext context) =>
            _pairing is { } open && open.Expires > _time.GetUtcNow() || IsPeer(context) ? Results.Json(new { Name = _nodeName }) : Results.StatusCode(403));
        app.MapPost("/ha/v1/pair", (Delegate)PairAsync);
        app.MapGet("/ha/v1/state", (Delegate)StateAsync);
        app.MapGet("/ha/v1/audit", (Delegate)AuditAsync);
        app.MapGet("/ha/v1/secrets", (Delegate)SecretsAsync);
        app.MapGet("/ha/v1/runtime", (Delegate)RuntimeAsync);
        app.MapPost("/ha/v1/changed", (HttpContext context) =>
        {
            if (!IsPeer(context))
            {
                return Results.StatusCode(403);
            }

            _wake.Release();
            return Results.NoContent();
        });
        app.MapPost("/ha/v1/unpaired", async (HttpContext context) =>
        {
            if (!IsPeer(context))
            {
                return Results.StatusCode(403);
            }

            _ = Task.Run(async () =>
            {
                await _lock.WaitAsync().ConfigureAwait(false);
                try
                {
                    await UnpairLockedAsync(Self, "The other gateway ended the pairing.", CancellationToken.None).ConfigureAwait(false);
                }
                finally
                {
                    _lock.Release();
                }
            });
            await Task.CompletedTask.ConfigureAwait(false);
            return Results.NoContent();
        });

        await app.StartAsync().ConfigureAwait(false);
        _server = app;
        LogServerStarted(_logger, _options.Port);
    }

    private async Task StopServerAsync()
    {
        if (_server is { } server)
        {
            _server = null;
            await server.StopAsync().ConfigureAwait(false);
            await server.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task<IResult> PairAsync(HttpContext context)
    {
        var request = await context.Request.ReadFromJsonAsync<HaPairRequest>(context.RequestAborted).ConfigureAwait(false);
        if (request is null || context.Connection.ClientCertificate is not { } client || context.Connection.RemoteIpAddress is not { } remote
            || request.Port is < 1 or > 65535 || string.IsNullOrWhiteSpace(request.Name) || request.Name.Length > 100)
        {
            return Results.BadRequest();
        }

        await _lock.WaitAsync(context.RequestAborted).ConfigureAwait(false);
        try
        {
            if (_pairing is not { } open || open.Expires <= _time.GetUtcNow() || _state.Role == HaRole.Standby)
            {
                return Results.StatusCode(403);
            }

            var mine = Thumbprint(EnsureCertificate());
            var theirs = Thumbprint(client);
            if (!Matches(request.Proof, Proof(open.Code, "standby", theirs, mine)))
            {
                LogPairingRefused(_logger, remote);
                return Results.StatusCode(403);
            }

            if (remote.IsIPv4MappedToIPv6)
            {
                remote = remote.MapToIPv4();
            }

            var host = remote.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"[{remote}]" : remote.ToString();
            _pairing = null; // the code works once
            _state = _state with
            {
                Role = HaRole.Primary,
                Peer = new HaPeer(request.Name.Trim(), string.Create(CultureInfo.InvariantCulture, $"https://{host}:{request.Port}"), theirs),
                PrimarySince = _time.GetUtcNow(),
                PrimaryVersion = null,
            };
            WriteState();
            UpdateGate();
            await _audit.RecordAsync(AuditCategory.Security, AuditActions.HaPaired, Self, $"{request.Name} joined as the standby of this gateway.",
                cancellationToken: context.RequestAborted).ConfigureAwait(false);
            LogPaired(_logger, request.Name, "primary");
            return Results.Json(new HaPairResponse(_nodeName, Proof(open.Code, "primary", mine, theirs)));
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task<IResult> StateAsync(HttpContext context)
    {
        if (!IsPeer(context))
        {
            return Results.StatusCode(403);
        }

        _lastContact = _time.GetUtcNow();
        var active = await _store.GetLastKnownGoodAsync(context.RequestAborted).ConfigureAwait(false);
        if (active is null)
        {
            return Results.StatusCode(503);
        }

        var have = context.Request.Query["have"].ToString();
        var send = context.Request.Query["want"] == "1" && _state.Role == HaRole.Primary && have != active.Sha256;
        return Results.Json(new HaNodeState(
            _nodeName, _state.Role, active.Version, active.Sha256, active.CreatedAtUtc, _state.PrimarySince, active.Author, active.Comment,
            send ? GatewayConfigurationJson.Serialize(active.Configuration) : null));
    }

    private async Task<IResult> SecretsAsync(HttpContext context)
    {
        if (!IsPeer(context) || _state.Role != HaRole.Primary)
        {
            return Results.StatusCode(403);
        }

        try
        {
            var (json, hash) = await Secrets.BuildAsync(context.RequestAborted).ConfigureAwait(false);
            return context.Request.Query["have"] == hash ? Results.NoContent() : Results.Json(new HaSecretsMessage(hash, json));
        }
#pragma warning disable CA1031 // Answered with 500; the standby tries again at its next check.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogSecretsNotBuilt(_logger, ex);
            return Results.StatusCode(500);
        }
    }

    private async Task<IResult> RuntimeAsync(HttpContext context)
    {
        if (!IsPeer(context) || _state.Role != HaRole.Primary)
        {
            return Results.StatusCode(403);
        }

        try
        {
            var query = context.Request.Query;
            return Results.Json(await Runtime.BuildAsync(query["state"], query["pack"], query["lists"], context.RequestAborted).ConfigureAwait(false));
        }
#pragma warning disable CA1031 // Answered with 500; the standby tries again at its next check.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogRuntimeNotBuilt(_logger, ex);
            return Results.StatusCode(500);
        }
    }

    private async Task<IResult> AuditAsync(HttpContext context)
    {
        if (!IsPeer(context))
        {
            return Results.StatusCode(403);
        }

        var after = long.TryParse(context.Request.Query["after"], NumberStyles.None, CultureInfo.InvariantCulture, out var id) ? id : 0;
        var entries = await _audit.ReadAfterAsync(after, AuditPage, context.RequestAborted).ConfigureAwait(false);
        return Results.Json(entries.Select(e => new HaAuditEntry(e.Id, e.TimestampUtc, e.Category, e.Action, e.UserName, e.ClientIp, e.Source, e.Summary, e.Details)));
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Certificates, state file, helpers
    // ---------------------------------------------------------------------------------------------------------------

    private X509Certificate2 EnsureCertificate()
    {
        if (_certificate is not null)
        {
            return _certificate;
        }

        if (_state.ProtectedCertificate is { } stored)
        {
            try
            {
                _certificate = X509CertificateLoader.LoadPkcs12(_protector.Unprotect(Convert.FromBase64String(stored)), password: null);
                return _certificate;
            }
            catch (CryptographicException ex)
            {
                LogCertificateUnreadable(_logger, ex); // a new certificate needs a new pairing
            }
        }

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={_nodeName} (WAF gateway pair)", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2")], critical: false)); // server and client
        using var created = request.CreateSelfSigned(_time.GetUtcNow().AddDays(-1), _time.GetUtcNow().AddYears(20));
        var pfx = created.Export(X509ContentType.Pkcs12);
        _certificate = X509CertificateLoader.LoadPkcs12(pfx, password: null);
        _state = _state with { ProtectedCertificate = Convert.ToBase64String(_protector.Protect(pfx)) };
        WriteState();
        return _certificate;
    }

    private HttpClient Client()
    {
        var peer = _state.Peer ?? throw new InvalidOperationException("Not paired.");
        if (_client is null || _clientFor != peer.Thumbprint)
        {
            _client?.Dispose();
            _client = NewClient(EnsureCertificate(), c => c is not null && Thumbprint(c) == peer.Thumbprint);
            _clientFor = peer.Thumbprint;
        }

        return _client;
    }

    private static HttpClient NewClient(X509Certificate2 certificate, Func<X509Certificate?, bool> acceptServer) =>
        new(new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            ConnectTimeout = TimeSpan.FromSeconds(5),
            SslOptions = new SslClientAuthenticationOptions
            {
                ClientCertificates = [certificate],
                RemoteCertificateValidationCallback = (_, server, _, _) => acceptServer(server),
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            },
        })
        {
            Timeout = TimeSpan.FromSeconds(10),
        };

    private void LoadState()
    {
        try
        {
            _state = HaState.Read(_paths.DataDirectory);
            _stateWritten = HaState.LastWritten(_paths.DataDirectory);
        }
        catch (InvalidDataException ex)
        {
            LogStateUnreadable(_logger, ex.Message);
            _state = new HaState();
        }

        UpdateGate();
    }

    /// <summary>Takes over a change made by <c>wafctl ha promote</c>.</summary>
    private void ReloadIfChanged()
    {
        if (HaState.LastWritten(_paths.DataDirectory) is { } written && written != _stateWritten)
        {
            var before = _state.Role;
            LoadState();
            if (_state.Role != before)
            {
                _splitBrain = false;
                LogRoleChanged(_logger, _state.Role.ToString());
            }
        }
    }

    private void WriteState()
    {
        // wafctl may have changed the role since this gateway last wrote the file: that change is kept.
        if (HaState.LastWritten(_paths.DataDirectory) is { } written && _stateWritten is { } mine && written != mine)
        {
            try
            {
                var external = HaState.Read(_paths.DataDirectory);
                if (external.Role != _state.Role)
                {
                    _state = _state with { Role = external.Role, PrimarySince = external.PrimarySince, PrimaryVersion = external.PrimaryVersion };
                    _splitBrain = false;
                    LogRoleChanged(_logger, _state.Role.ToString());
                    UpdateGate();
                }
            }
            catch (InvalidDataException)
            {
                // unreadable: this gateway's own state is written over it
            }
        }

        _state.Write(_paths.DataDirectory);
        _stateWritten = HaState.LastWritten(_paths.DataDirectory);
    }

    private void EnsureEnabled()
    {
        if (!Enabled)
        {
            throw new InvalidOperationException("High availability is switched off (Gateway:HighAvailability:Port is 0).");
        }
    }

    internal static string Thumbprint(X509Certificate certificate) =>
        Convert.ToHexString(SHA256.HashData(certificate.GetRawCertData()));

    /// <summary>Proof that the sender knows the pairing code, bound to both certificates (sender's first).</summary>
    internal static string Proof(string code, string role, string sender, string receiver) =>
        Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(code), Encoding.UTF8.GetBytes($"waf-pair|{role}|{sender}|{receiver}")));

    private static bool Matches(string? given, string expected) =>
        given is not null && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(given), Encoding.ASCII.GetBytes(expected));

    /// <summary>A code of 16 letters and digits (about 80 bits), shown in groups of four; no look-alike characters.</summary>
    internal static string NewCode()
    {
        const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        var code = new char[16];
        for (var i = 0; i < code.Length; i++)
        {
            code[i] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];
        }

        return string.Join('-', new string(code).Chunk(4).Select(c => new string(c)));
    }

    internal static string NormalizeCode(string? code) =>
        string.Join('-', new string([.. (code ?? string.Empty).ToUpperInvariant().Where(char.IsAsciiLetterOrDigit)]).Chunk(4).Select(c => new string(c)));

    /// <summary>"10.0.0.5", "10.0.0.5:8901", "[2001:db8::5]:8901", "gw1.example.com" or an https:// address.</summary>
    internal static bool TryParseAddress(string? text, out Uri url)
    {
        url = null!;
        var value = text?.Trim() ?? string.Empty;
        if (value.Length == 0)
        {
            return false;
        }

        if (!value.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            value = "https://" + value;
        }

        if (!Uri.TryCreate(value, UriKind.Absolute, out var parsed) || parsed.Scheme != Uri.UriSchemeHttps || parsed.AbsolutePath != "/" || parsed.UserInfo.Length > 0)
        {
            return false;
        }

        url = parsed.IsDefaultPort ? new UriBuilder(parsed) { Port = HighAvailabilityOptions.DefaultPort }.Uri : parsed;
        return true;
    }

    public override void Dispose()
    {
        _client?.Dispose();
        _certificate?.Dispose();
        _lock.Dispose();
        _wake.Dispose();
        base.Dispose();
    }

    [LoggerMessage(EventId = 465, Level = LogLevel.Warning, Message = "The pair with {Peer} has been out of sync or out of contact for more than {Minutes} minutes: {Reason}")]
    private static partial void LogBehind(ILogger logger, string peer, double minutes, string reason);

    [LoggerMessage(EventId = 466, Level = LogLevel.Information, Message = "The pair with {Peer} is in sync again.")]
    private static partial void LogInSyncAgain(ILogger logger, string peer);

    [LoggerMessage(EventId = 463, Level = LogLevel.Information, Message = "Copied {What} from {Primary}.")]
    private static partial void LogRuntimeCopied(ILogger logger, string what, string primary);

    [LoggerMessage(EventId = 464, Level = LogLevel.Error, Message = "The sign-in sessions, bans, signature pack and IP lists could not be prepared for the standby.")]
    private static partial void LogRuntimeNotBuilt(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 462, Level = LogLevel.Error, Message = "The certificates, accounts and settings could not be prepared for the standby.")]
    private static partial void LogSecretsNotBuilt(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 460, Level = LogLevel.Information, Message = "Certificates, accounts and settings copied from {Primary}.")]
    private static partial void LogSecretsCopied(ILogger logger, string primary);

    [LoggerMessage(EventId = 461, Level = LogLevel.Error, Message = "The certificates, accounts and settings of {Primary} could not be taken over; tried again at the next check.")]
    private static partial void LogSecretsFailed(ILogger logger, string primary, Exception exception);

    [LoggerMessage(EventId = 450, Level = LogLevel.Information, Message = "Paired with {Peer}; this gateway is the {Role}.")]
    private static partial void LogPaired(ILogger logger, string peer, string role);

    [LoggerMessage(EventId = 451, Level = LogLevel.Warning, Message = "This gateway is now the {Role} of its pair.")]
    private static partial void LogRoleChanged(ILogger logger, string role);

    [LoggerMessage(EventId = 452, Level = LogLevel.Information, Message = "Configuration version {Version} of {Primary} is active here.")]
    private static partial void LogFollowed(ILogger logger, long version, string primary);

    [LoggerMessage(EventId = 453, Level = LogLevel.Error, Message = "Configuration version {Version} of {Primary} could not be activated: {Reason}")]
    private static partial void LogFollowFailed(ILogger logger, long version, string primary, string reason);

    [LoggerMessage(EventId = 454, Level = LogLevel.Warning, Message = "The other gateway of the pair could not be reached; tried again at the next check.")]
    private static partial void LogCheckFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 455, Level = LogLevel.Information, Message = "Replication port {Port} is open (mutual TLS).")]
    private static partial void LogServerStarted(ILogger logger, int port);

    [LoggerMessage(EventId = 456, Level = LogLevel.Error, Message = "Replication port {Port} could not be opened.")]
    private static partial void LogServerFailed(ILogger logger, int port, Exception exception);

    [LoggerMessage(EventId = 457, Level = LogLevel.Warning, Message = "A pairing attempt from {Address} was refused: wrong code.")]
    private static partial void LogPairingRefused(ILogger logger, IPAddress address);

    [LoggerMessage(EventId = 458, Level = LogLevel.Error, Message = "ha.json cannot be read; this gateway runs unpaired: {Reason}")]
    private static partial void LogStateUnreadable(ILogger logger, string reason);

    [LoggerMessage(EventId = 459, Level = LogLevel.Error, Message = "The certificate of the replication channel cannot be read (other Data Protection keys?); a new one is made and the gateways must be paired again.")]
    private static partial void LogCertificateUnreadable(ILogger logger, Exception exception);
}

/// <summary>When the state of a pair is worth an alert (step 74, part 4).</summary>
internal static class HaBehind
{
    /// <summary>How long a pair may be out of sync or out of contact before the dashboard shows an alert.</summary>
    public static readonly TimeSpan AlertAfter = TimeSpan.FromMinutes(5);

    /// <summary>True when the pair has been behind since <paramref name="since"/> for longer than <see cref="AlertAfter"/>.</summary>
    public static bool IsAlert(DateTimeOffset? since, DateTimeOffset now) => since is { } start && now - start > AlertAfter;
}
