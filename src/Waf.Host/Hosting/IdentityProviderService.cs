using System.Net;
using System.Text.Json;
using System.Threading.Channels;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;
using FASoft.Waf.Engine.Tokens;
using FASoft.Waf.Web;
using Microsoft.IdentityModel.Tokens;

namespace FASoft.Waf.Host.Hosting;

/// <summary>Makes the HTTP client that reads identity providers (tests give a fake handler).</summary>
public sealed class IdentityProviderHttp(HttpMessageHandler? handler = null)
{
    public HttpClient CreateClient()
    {
        var client = handler is null
            ? new HttpClient(new SocketsHttpHandler { AutomaticDecompression = DecompressionMethods.All, AllowAutoRedirect = false }, disposeHandler: true)
            : new HttpClient(handler, disposeHandler: false);
        client.Timeout = TimeSpan.FromSeconds(15);
        client.DefaultRequestHeaders.UserAgent.ParseAdd("WafGateway-identity"); // no version, no identifiers
        client.DefaultRequestHeaders.Accept.ParseAdd("application/json");
        return client;
    }
}

/// <summary>
/// Reads the discovery documents and signing keys of the identity providers (step 80) into
/// <see cref="IdentityProviderKeys"/>, which the token checks of routes use: at start from <c>config.db</c> (no internet
/// needed), then every <see cref="RefreshInterval"/>, at once for a provider that was added or changed, and when a token
/// names a key that is not known (at most once a minute per provider). A read that fails keeps the last good keys.
/// </summary>
internal sealed partial class IdentityProviderService(
    IdentityProviderKeyStore cache,
    IdentityProviderSecretStore secrets,
    IdentityProviderKeys keys,
    GatewayConfigurationService configurations,
    AuditLogStore audit,
    IdentityProviderHttp http,
    IServiceScopeFactory scopes,
    TimeProvider time,
    ILogger<IdentityProviderService> logger) : BackgroundService, IIdentityProviders, FASoft.Waf.Proxy.IIdentityProviderClient
{
    /// <summary>Largest discovery document or key set read.</summary>
    public const int MaxDocumentBytes = 1024 * 1024;

    /// <summary>How often the keys are read again.</summary>
    public static readonly TimeSpan RefreshInterval = TimeSpan.FromHours(6);

    /// <summary>How often the providers are checked for one that is due.</summary>
    public static readonly TimeSpan CheckInterval = TimeSpan.FromMinutes(1);

    /// <summary>The shortest time between two attempts of a provider whose read failed while it has keys.</summary>
    public static readonly TimeSpan RetryAfterFailure = TimeSpan.FromMinutes(10);

    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>When the expiry of the client secrets was last checked (at most once an hour).</summary>
    private DateTimeOffset _expiryChecked = DateTimeOffset.MinValue;
    private readonly Channel<string?> _signals = Channel.CreateBounded<string?>(new BoundedChannelOptions(64) { FullMode = BoundedChannelFullMode.DropWrite });
    private volatile IReadOnlyList<IdentityProviderStatus> _status = [];

    /// <summary>The providers of the running configuration, for the sign-in of websites (read without waiting).</summary>
    private volatile Dictionary<string, IdentityProvider> _providers = new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<IdentityProviderStatus> Status => _status;

    private async Task<IReadOnlyList<IdentityProvider>> ProvidersAsync(CancellationToken cancellationToken)
    {
        var providers = (await configurations.GetActiveAsync(cancellationToken).ConfigureAwait(false))?.Configuration.IdentityProviders.ToList() ?? [];
        _providers = providers.Where(p => !string.IsNullOrEmpty(p.Name)).GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        return providers;
    }

    // ---- The sign-in of websites (step 80.2) ----

    public FASoft.Waf.Proxy.OidcClient? Find(string provider) =>
        _providers.TryGetValue(provider, out var configured) && configured.ClientId is { Length: > 0 } clientId
        && keys.Find(provider) is { } read && read.DiscoveryAddress == configured.DiscoveryAddress
        && read.AuthorizationEndpoint is not null && read.TokenEndpoint is not null
            ? new FASoft.Waf.Proxy.OidcClient(configured.Name, clientId, read)
            : null;

    public void RequestRefresh(string provider) => keys.RequestRefresh(provider);

    public async Task<string> RedeemCodeAsync(string provider, string code, string redirectUri, string codeVerifier, CancellationToken cancellationToken)
    {
        if (Find(provider) is not { } client)
        {
            throw new InvalidDataException($"Identity provider '{provider}' has no client ID, or its sign-in addresses were not read.");
        }

        if (string.IsNullOrEmpty(code) || code.Length > 4096)
        {
            throw new InvalidDataException("The provider sent no usable sign-in code.");
        }

        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["client_id"] = client.ClientId,
            ["code_verifier"] = codeVerifier,
        };
        if (await secrets.GetAsync(client.Provider, cancellationToken).ConfigureAwait(false) is { Length: > 0 } secret)
        {
            form["client_secret"] = secret;
        }

        try
        {
            using var httpClient = http.CreateClient();
            using var content = new FormUrlEncodedContent(form);
            using var response = await httpClient.PostAsync(new Uri(client.Keys.TokenEndpoint!), content, cancellationToken).ConfigureAwait(false);
            var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            if (body.Length > MaxDocumentBytes)
            {
                throw new InvalidDataException("The provider's answer is larger than 1 MB.");
            }

            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            string? Text(string name) => root.ValueKind == JsonValueKind.Object && root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
            if (!response.IsSuccessStatusCode || Text("id_token") is not { Length: > 0 } idToken)
            {
                var error = Text("error") ?? $"{(int)response.StatusCode} {response.ReasonPhrase}";
                var description = Text("error_description") is { } d ? " " + new string([.. d.Where(c => !char.IsControl(c)).Take(300)]) : string.Empty;
                throw new InvalidDataException($"The provider did not give an ID token for the code: {error}.{description}");
            }

            return idToken;
        }
        catch (JsonException)
        {
            throw new InvalidDataException("The provider's answer to the code is not JSON.");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException || ex is TaskCanceledException && !cancellationToken.IsCancellationRequested)
        {
            throw new InvalidDataException("The provider's token endpoint did not answer: " + Describe(ex));
        }
    }

    /// <summary>Loads the keys kept in <c>config.db</c> (at start, before the engine serves traffic).</summary>
    public async Task LoadAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var providers = await ProvidersAsync(cancellationToken).ConfigureAwait(false);
            var cached = (await cache.GetAllAsync(cancellationToken).ConfigureAwait(false)).ToDictionary(c => c.Name, StringComparer.OrdinalIgnoreCase);
            foreach (var provider in providers)
            {
                if (cached.TryGetValue(provider.Name, out var entry) && entry.DiscoveryAddress == provider.DiscoveryAddress
                    && entry.DiscoveryJson is { } discovery && entry.KeysJson is { } set && entry.FetchedAtUtc is { } fetched)
                {
                    try
                    {
                        var document = ReadDiscovery(discovery, provider);
                        keys.Set(provider.Name, new ProviderKeys(provider.DiscoveryAddress, document.Issuer, IdentityProviderKeys.ParseKeys(set), new DateTimeOffset(fetched, TimeSpan.Zero),
                            document.SignInAddress, document.TokenAddress, document.SignOutAddress));
                    }
                    catch (InvalidDataException ex)
                    {
                        LogCacheUnusable(logger, provider.Name, ex.Message);
                    }
                }
            }

            UpdateStatus(providers, cached.Values);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<IdentityProviderTest> TestAsync(IdentityProvider provider, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(provider);
        if (!IdentityProvider.IsAllowedAddress(provider.Issuer) || provider.DiscoveryUrl is not null && !IdentityProvider.IsAllowedAddress(provider.DiscoveryUrl))
        {
            return IdentityProviderTest.Failed("Enter the issuer as an https:// URL, e.g. https://login.microsoftonline.com/<tenant>/v2.0.");
        }

        try
        {
            // The address of the discovery document pasted as the issuer: read it there, and take the issuer it names.
            var pasted = IdentityProvider.IsDiscoveryAddress(provider.Issuer);
            var read = await ReadAsync(
                pasted ? new IdentityProvider { Name = provider.Name, Issuer = provider.Issuer, DiscoveryUrl = provider.Issuer.TrimEnd('/') } : provider,
                cancellationToken, checkIssuer: !pasted).ConfigureAwait(false);
            return new IdentityProviderTest(null, read.Document.Issuer, read.Document.KeysAddress,
                [.. read.Keys.Select(k => $"{(string.IsNullOrEmpty(k.KeyId) ? "(no key id)" : k.KeyId)} ({(k as JsonWebKey)?.Kty})")],
                read.Document.SignInAddress, read.Document.SignOutAddress);
        }
        catch (Exception ex) when (IsReadFailure(ex, cancellationToken))
        {
            return IdentityProviderTest.Failed(Describe(ex));
        }
    }

    public async Task<string?> RefreshAsync(string name, AuditActor actor, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var providers = await ProvidersAsync(cancellationToken).ConfigureAwait(false);
            if (providers.FirstOrDefault(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)) is not { } provider)
            {
                return $"There is no identity provider '{name}'.";
            }

            var error = await RefreshCoreAsync(provider, cancellationToken).ConfigureAwait(false);
            UpdateStatus(providers, await cache.GetAllAsync(cancellationToken).ConfigureAwait(false));
            await audit.RecordAsync(AuditCategory.Configuration, "identityprovider.refreshed", actor,
                error is null ? $"Keys of identity provider '{provider.Name}' read: {keys.Find(provider.Name)?.Keys.Count ?? 0} keys." : $"Keys of identity provider '{provider.Name}' could not be read.",
                error, cancellationToken).ConfigureAwait(false);
            return error;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Reads the providers that are due (never read, changed address, older than <see cref="RefreshInterval"/>) and those
    /// in <paramref name="forced"/> (a token named an unknown key); forgets providers that are no longer configured.
    /// </summary>
    public async Task RefreshDueAsync(IReadOnlySet<string> forced, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(forced);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var providers = await ProvidersAsync(cancellationToken).ConfigureAwait(false);
            var cached = (await cache.GetAllAsync(cancellationToken).ConfigureAwait(false)).ToDictionary(c => c.Name, StringComparer.OrdinalIgnoreCase);
            var now = time.GetUtcNow();
            foreach (var provider in providers)
            {
                cached.TryGetValue(provider.Name, out var entry);
                var inUse = keys.Find(provider.Name) is { } current && current.DiscoveryAddress == provider.DiscoveryAddress;
                var due = !inUse
                    || entry?.FetchedAtUtc is not { } fetched
                    || entry.DiscoveryAddress != provider.DiscoveryAddress
                    || now - new DateTimeOffset(fetched, TimeSpan.Zero) >= RefreshInterval;
                var waiting = inUse && entry?.LastError is not null && entry.AttemptedAtUtc is { } attempted
                    && now - new DateTimeOffset(attempted, TimeSpan.Zero) < RetryAfterFailure;
                if (forced.Contains(provider.Name) || due && !waiting)
                {
                    await RefreshCoreAsync(provider, cancellationToken).ConfigureAwait(false);
                }
            }

            var names = providers.Select(p => p.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            keys.Retain(names);
            if (cached.Keys.Any(k => !names.Contains(k)))
            {
                await cache.RemoveExceptAsync(names, cancellationToken).ConfigureAwait(false);
            }

            await secrets.RemoveExceptAsync(names, cancellationToken).ConfigureAwait(false);

            UpdateStatus(providers, await cache.GetAllAsync(cancellationToken).ConfigureAwait(false));
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Reads one provider and puts its keys in use; null when it worked. On failure the last good keys stay.</summary>
    private async Task<string?> RefreshCoreAsync(IdentityProvider provider, CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow();
        try
        {
            var read = await ReadAsync(provider, cancellationToken).ConfigureAwait(false);
            keys.Set(provider.Name, new ProviderKeys(provider.DiscoveryAddress, read.Document.Issuer, read.Keys, now,
                read.Document.SignInAddress, read.Document.TokenAddress, read.Document.SignOutAddress));
            await cache.SaveAsync(provider.Name, provider.DiscoveryAddress, read.DiscoveryJson, read.KeysJson, now, cancellationToken).ConfigureAwait(false);
            LogRead(logger, provider.Name, read.Keys.Count);
            return null;
        }
        catch (Exception ex) when (IsReadFailure(ex, cancellationToken))
        {
            var error = Describe(ex);
            await cache.RecordFailureAsync(provider.Name, provider.DiscoveryAddress, error, now, cancellationToken).ConfigureAwait(false);
            LogReadFailed(logger, provider.Name, error);
            return $"The keys of identity provider '{provider.Name}' could not be read: {error} The last good keys stay in use.";
        }
    }

    private sealed record Discovery(string Issuer, string KeysAddress, string? SignInAddress, string? TokenAddress = null, string? SignOutAddress = null);

    private sealed record ReadResult(Discovery Document, string DiscoveryJson, string KeysJson, IReadOnlyList<SecurityKey> Keys);

    /// <summary>Reads the discovery document, checks it, then reads and parses the key set.</summary>
    private async Task<ReadResult> ReadAsync(IdentityProvider provider, CancellationToken cancellationToken, bool checkIssuer = true)
    {
        using var client = http.CreateClient();
        var discoveryJson = await GetAsync(client, provider.DiscoveryAddress, "discovery document", cancellationToken).ConfigureAwait(false);
        var document = ReadDiscovery(discoveryJson, provider, checkIssuer);
        var keysJson = await GetAsync(client, document.KeysAddress, "key set", cancellationToken).ConfigureAwait(false);
        return new ReadResult(document, discoveryJson, keysJson, IdentityProviderKeys.ParseKeys(keysJson));
    }

    /// <summary>The parts of a discovery document the gateway uses; its issuer must be the configured one.</summary>
    private static Discovery ReadDiscovery(string json, IdentityProvider provider, bool checkIssuer = true)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            string? Text(string name) => root.ValueKind == JsonValueKind.Object && root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
                ? value.GetString() : null;

            var issuer = Text("issuer") ?? throw new InvalidDataException("The discovery document has no issuer.");
            if (checkIssuer && !string.Equals(issuer, provider.Issuer, StringComparison.Ordinal))
            {
                throw new InvalidDataException($"The provider names its issuer '{issuer}', not '{provider.Issuer}'. Enter the issuer exactly as the provider names it.");
            }

            var keysAddress = Text("jwks_uri");
            if (!IdentityProvider.IsAllowedAddress(keysAddress))
            {
                throw new InvalidDataException("The discovery document has no https:// address of the signing keys (jwks_uri).");
            }

            string? Address(string name) => Text(name) is { } address && IdentityProvider.IsAllowedAddress(address) ? address : null;
            return new Discovery(issuer, keysAddress!, Address("authorization_endpoint"), Address("token_endpoint"), Address("end_session_endpoint"));
        }
        catch (JsonException)
        {
            throw new InvalidDataException("The discovery document is not JSON (is the issuer right?).");
        }
    }

    private static async Task<string> GetAsync(HttpClient client, string address, string what, CancellationToken cancellationToken)
    {
        using var response = await client.GetAsync(new Uri(address), HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == System.Net.HttpStatusCode.NotFound && what == "discovery document")
        {
            throw new InvalidDataException($"There is no discovery document at {address} (the provider answered 404 Not Found). "
                + "Enter the issuer, for Microsoft Entra ID https://login.microsoftonline.com/<tenant ID>/v2.0, or the address of its OpenID Connect metadata document; "
                + "not the address of the sign-in (authorize) or token endpoint.");
        }

        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidDataException($"The {what} at {address} answered {(int)response.StatusCode} {response.ReasonPhrase}.");
        }

        if (response.Content.Headers.ContentLength > MaxDocumentBytes)
        {
            throw new InvalidDataException($"The {what} is larger than 1 MB.");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[16384];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length > MaxDocumentBytes)
            {
                throw new InvalidDataException($"The {what} is larger than 1 MB.");
            }
        }

        return System.Text.Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }

    private static bool IsReadFailure(Exception ex, CancellationToken cancellationToken) =>
        ex is HttpRequestException or InvalidDataException or IOException or UriFormatException
        || ex is TaskCanceledException && !cancellationToken.IsCancellationRequested;

    private static string Describe(Exception ex) => ex switch
    {
        TaskCanceledException => "The provider did not answer within 15 seconds.",
        HttpRequestException { InnerException: { } inner } => $"{ex.Message} ({inner.Message})",
        _ => ex.Message,
    };

    private void UpdateStatus(IReadOnlyList<IdentityProvider> providers, IEnumerable<IdentityProviderKeyCache> cached)
    {
        var entries = cached.ToDictionary(c => c.Name, StringComparer.OrdinalIgnoreCase);
        var now = time.GetUtcNow();
        _status = [.. providers.Select(provider =>
        {
            entries.TryGetValue(provider.Name, out var entry);
            var inUse = keys.Find(provider.Name);
            var fetched = inUse?.FetchedAt;
            DateTimeOffset? attempted = entry?.AttemptedAtUtc is { } at ? new DateTimeOffset(at, TimeSpan.Zero) : null;
            var stale = fetched is not { } f || now - f > TimeSpan.FromDays(1);
            return new IdentityProviderStatus(provider.Name, inUse?.Keys.Count ?? 0, fetched, attempted, entry?.LastError, stale);
        })];
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        keys.RefreshRequested += provider => _signals.Writer.TryWrite(provider);
        configurations.Activated += _ => _signals.Writer.TryWrite(null);
        var forced = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RefreshDueAsync(forced, stoppingToken).ConfigureAwait(false);
                forced.Clear();
                if (time.GetUtcNow() - _expiryChecked >= TimeSpan.FromHours(1))
                {
                    _expiryChecked = time.GetUtcNow();
                    await WarnOfExpiringSecretsAsync(stoppingToken).ConfigureAwait(false);
                }

                using var wait = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                wait.CancelAfter(CheckInterval);
                try
                {
                    await _signals.Reader.WaitToReadAsync(wait.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
                {
                    // the minute is up: check what is due
                }

                while (_signals.Reader.TryRead(out var name))
                {
                    if (name is not null)
                    {
                        forced.Add(name);
                    }
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
#pragma warning disable CA1031 // Identity providers must never stop the gateway.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogLoopFailed(logger, ex);
                await Task.Delay(CheckInterval, time, stoppingToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// E-mails the WAF Administrators (those with an e-mail address) when a client secret with an expiry date is 30, 14,
    /// 7 or 1 day from it, and when it has expired: each warning once. Only when e-mail is set up, and never on a standby
    /// (its primary sends). Secrets without an expiry date are never warned about.
    /// </summary>
    internal async Task WarnOfExpiringSecretsAsync(CancellationToken cancellationToken)
    {
        await using var scope = scopes.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var mail = services.GetService<IMailSender>();
        if (mail is not { IsConfigured: true } || services.GetService<IHighAvailability>()?.Status.Role == HaRole.Standby)
        {
            return;
        }

        var configured = (await ProvidersAsync(cancellationToken).ConfigureAwait(false)).Select(p => p.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var now = time.GetUtcNow();
        var due = (await secrets.ExpiringAsync(cancellationToken).ConfigureAwait(false))
            .Where(s => configured.Contains(s.Name))
            .Select(s => (Secret: s, Days: SecretExpiry.DueWarning(s.ExpiresAtUtc!.Value, s.WarnedDays, now)))
            .Where(s => s.Days is not null)
            .ToList();
        if (due.Count == 0)
        {
            return;
        }

        var recipients = (await services.GetRequiredService<AdminDirectory>().UsersAsync(cancellationToken).ConfigureAwait(false))
            .Where(u => u.IsAdministrator && !u.InviteOpen && !string.IsNullOrWhiteSpace(u.Email))
            .Select(u => u.Email!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var address = services.GetService<MailSettingsStore>() is { } settings ? (await settings.GetAsync(cancellationToken).ConfigureAwait(false)).BaseAddress : null;
        var gateway = Environment.MachineName;
        foreach (var (secret, days) in due)
        {
            var sent = 0;
            foreach (var to in recipients)
            {
                try
                {
                    await mail.SendAsync(SecretExpiry.Mail(to, gateway, secret.Name, secret.ExpiresAtUtc!.Value, now, address), cancellationToken).ConfigureAwait(false);
                    sent++;
                }
#pragma warning disable CA1031 // One address that fails must not keep the others from the warning.
                catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
                {
                    LogWarningNotSent(logger, secret.Name, ex.Message);
                }
            }

            // Recorded also when nobody could be mailed: the dashboard shows it anyway, and the next step is sent later.
            await secrets.MarkWarnedAsync(secret.Name, days!.Value, cancellationToken).ConfigureAwait(false);
            LogWarned(logger, secret.Name, days.Value, sent);
        }
    }

    public override void Dispose()
    {
        _gate.Dispose();
        base.Dispose();
    }

    [LoggerMessage(EventId = 491, Level = LogLevel.Information, Message = "Identity provider '{Name}': {Keys} signing keys read.")]
    private static partial void LogRead(ILogger logger, string name, int keys);

    [LoggerMessage(EventId = 492, Level = LogLevel.Warning, Message = "Identity provider '{Name}': the keys could not be read; the last good keys stay in use: {Reason}")]
    private static partial void LogReadFailed(ILogger logger, string name, string reason);

    [LoggerMessage(EventId = 493, Level = LogLevel.Warning, Message = "Identity provider '{Name}': the keys kept in config.db cannot be used: {Reason}")]
    private static partial void LogCacheUnusable(ILogger logger, string name, string reason);

    [LoggerMessage(EventId = 496, Level = LogLevel.Information, Message = "The client secret of identity provider '{Name}' expires within {Days} days (0: expired); the warning was e-mailed to {Count} administrators.")]
    private static partial void LogWarned(ILogger logger, string name, int days, int count);

    [LoggerMessage(EventId = 497, Level = LogLevel.Warning, Message = "The expiry warning of the client secret of identity provider '{Name}' could not be e-mailed: {Reason}")]
    private static partial void LogWarningNotSent(ILogger logger, string name, string reason);

    [LoggerMessage(EventId = 494, Level = LogLevel.Error, Message = "Reading the identity providers failed; retrying.")]
    private static partial void LogLoopFailed(ILogger logger, Exception exception);
}
