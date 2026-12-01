using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using FASoft.Waf.Data;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// Host settings of e-mail, bound from <c>Gateway:Mail</c>: other addresses of Microsoft's services, only for tests or a
/// national cloud.
/// </summary>
public sealed class MailOptions
{
    public const string SectionName = "Gateway:Mail";

    /// <summary>Microsoft Entra ID, where the app gets its token.</summary>
    public string LoginBaseUrl { get; set; } = "https://login.microsoftonline.com/";

    /// <summary>Microsoft Graph, which sends the e-mail.</summary>
    public string GraphBaseUrl { get; set; } = "https://graph.microsoft.com/";

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        foreach (var (name, value) in new[] { (nameof(LoginBaseUrl), LoginBaseUrl), (nameof(GraphBaseUrl), GraphBaseUrl) })
        {
            if (!Uri.TryCreate(value, UriKind.Absolute, out var url) || (url.Scheme != Uri.UriSchemeHttps && url.Scheme != Uri.UriSchemeHttp))
            {
                errors.Add($"{SectionName}:{name} must be an http or https address (is '{value}').");
            }
        }

        return errors;
    }
}

/// <summary>Why Microsoft 365 did not send an e-mail, in plain words (never with the secret).</summary>
internal sealed class MailServiceException(string message, bool temporary = false) : Exception(message)
{
    public bool Temporary { get; } = temporary;
}

/// <summary>
/// Sends e-mail through Microsoft 365 as an app registered in Microsoft Entra ID: the client-credentials flow (with the
/// client secret, or a signed assertion made with the app's certificate) gets a token for Microsoft Graph, and
/// <c>POST /v1.0/users/{sender}/sendMail</c> sends the message from the sender's mailbox. The app needs the application
/// permission <c>Mail.Send</c> with admin consent. No user password and no two-factor sign-in are involved.
/// </summary>
/// <remarks>The token is kept until shortly before it expires; a change of the settings makes a new one.</remarks>
internal sealed class MicrosoftGraphMail(HttpClient http, MailOptions options, TimeProvider time) : IDisposable
{
    private const string GraphScope = "https://graph.microsoft.com/.default";

    private readonly SemaphoreSlim _tokenLock = new(1, 1);
    private (string Key, string Token, DateTimeOffset Expires)? _token;

    public void Dispose()
    {
        _tokenLock.Dispose();
        http.Dispose();
    }

    /// <summary>Sends one plain-text message from <see cref="MailSettingsInfo.FromAddress"/>.</summary>
    /// <exception cref="MailServiceException">Entra ID or Graph refused, or could not be reached.</exception>
    public async Task SendAsync(
        MailSettingsInfo settings, string? clientSecret, byte[]? certificate, string to, string subject, string body, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var token = await TokenAsync(settings, clientSecret, certificate, cancellationToken).ConfigureAwait(false);

        var message = new JsonObject
        {
            ["message"] = new JsonObject
            {
                ["subject"] = subject,
                ["body"] = new JsonObject { ["contentType"] = "Text", ["content"] = body },
                ["toRecipients"] = new JsonArray(new JsonObject { ["emailAddress"] = new JsonObject { ["address"] = to } }),
                ["from"] = new JsonObject
                {
                    ["emailAddress"] = new JsonObject
                    {
                        ["address"] = settings.FromAddress,
                        ["name"] = settings.FromName.Length == 0 ? settings.FromAddress : settings.FromName,
                    },
                },
            },
            ["saveToSentItems"] = false,
        };

        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(new Uri(options.GraphBaseUrl), $"v1.0/users/{Uri.EscapeDataString(settings.FromAddress)}/sendMail"))
        {
            Content = new StringContent(message.ToJsonString(), Encoding.UTF8, "application/json"),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await SendAsync(request, "Microsoft Graph", cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Accepted || response.IsSuccessStatusCode)
        {
            return;
        }

        var (code, text) = Error(await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false));
        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            _token = null; // try a new token next time
        }

        throw new MailServiceException((response.StatusCode, code) switch
        {
            (HttpStatusCode.Forbidden, _) or (_, "ErrorAccessDenied") =>
                "Microsoft 365 refused: the app may not send e-mail. Give it the application permission Mail.Send of Microsoft Graph and grant admin consent; if access is limited to some mailboxes, include the sender's.",
            (HttpStatusCode.NotFound, _) or (_, "ErrorInvalidUser" or "MailboxNotEnabledForRESTAPI" or "ResourceNotFound") =>
                $"Microsoft 365 does not know the sender's mailbox {settings.FromAddress}: use the address of a mailbox (a user or a shared mailbox) of this tenant.",
            (HttpStatusCode.TooManyRequests, _) => "Microsoft 365 asks to wait: too many e-mails at once. Try again in a minute.",
            _ => $"Microsoft 365 refused the e-mail ({(int)response.StatusCode}{(code is null ? string.Empty : ", " + code)}){(text is null ? "." : ": " + text)}",
        }, temporary: (int)response.StatusCode >= 500 || response.StatusCode == HttpStatusCode.TooManyRequests);
    }

    /// <summary>A token for Microsoft Graph: the kept one, or a new one from Entra ID.</summary>
    private async Task<string> TokenAsync(MailSettingsInfo settings, string? clientSecret, byte[]? certificate, CancellationToken cancellationToken)
    {
        // The kept token belongs to these settings (another tenant, app or credential needs a new one).
        var key = $"{settings.TenantId}|{settings.ClientId}|{settings.CertificateThumbprint}|{(clientSecret is null ? 0 : clientSecret.GetHashCode(StringComparison.Ordinal))}";
        await _tokenLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var now = time.GetUtcNow();
            if (_token is { } kept && kept.Key == key && kept.Expires > now)
            {
                return kept.Token;
            }

            var endpoint = new Uri(new Uri(options.LoginBaseUrl), $"{Uri.EscapeDataString(settings.TenantId)}/oauth2/v2.0/token");
            var form = new Dictionary<string, string>
            {
                ["client_id"] = settings.ClientId,
                ["scope"] = GraphScope,
                ["grant_type"] = "client_credentials",
            };

            // The certificate first: it is the stronger credential, and its private key never leaves this machine.
            if (certificate is { Length: > 0 })
            {
                form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
                form["client_assertion"] = Assertion(certificate, settings.ClientId, endpoint, now);
            }
            else if (!string.IsNullOrEmpty(clientSecret))
            {
                form["client_secret"] = clientSecret;
            }
            else
            {
                throw new MailServiceException("The app has no client secret and no certificate: add one on the E-mail page.");
            }

            using var request = new HttpRequestMessage(HttpMethod.Post, endpoint) { Content = new FormUrlEncodedContent(form) };
            using var response = await SendAsync(request, "Microsoft Entra ID", cancellationToken).ConfigureAwait(false);
            var json = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw new MailServiceException(SignInError(json, settings), temporary: (int)response.StatusCode >= 500);
            }

            using var document = JsonDocument.Parse(json);
            var token = document.RootElement.GetProperty("access_token").GetString() ?? throw new MailServiceException("Microsoft Entra ID answered without a token.");
            var lifetime = document.RootElement.TryGetProperty("expires_in", out var expires) && expires.TryGetInt32(out var seconds) ? seconds : 3600;
            _token = (key, token, now + TimeSpan.FromSeconds(Math.Max(60, lifetime - 300)));
            return token;
        }
        catch (JsonException)
        {
            throw new MailServiceException("Microsoft Entra ID's answer could not be read.");
        }
        finally
        {
            _tokenLock.Release();
        }
    }

    /// <summary>
    /// The client assertion: a JWT signed with the app's certificate (RS256), naming the certificate by its SHA-1
    /// thumbprint (<c>x5t</c>) as Entra ID expects, valid for 10 minutes and for this token endpoint only.
    /// </summary>
    internal static string Assertion(byte[] pkcs12, string clientId, Uri endpoint, DateTimeOffset now)
    {
        using var certificate = X509CertificateLoader.LoadPkcs12(pkcs12, null, X509KeyStorageFlags.EphemeralKeySet);
        using var key = certificate.GetRSAPrivateKey() ?? throw new MailServiceException("The app's certificate has no RSA private key.");
        var header = new JsonObject
        {
            ["alg"] = "RS256",
            ["typ"] = "JWT",
            ["x5t"] = Base64Url(certificate.GetCertHash()), // SHA-1, the thumbprint Entra ID shows
        };
        var payload = new JsonObject
        {
            ["aud"] = endpoint.ToString(),
            ["iss"] = clientId,
            ["sub"] = clientId,
            ["jti"] = Guid.NewGuid().ToString(),
            ["nbf"] = now.ToUnixTimeSeconds(),
            ["iat"] = now.ToUnixTimeSeconds(),
            ["exp"] = now.AddMinutes(10).ToUnixTimeSeconds(),
        };
        var unsigned = Base64Url(Encoding.UTF8.GetBytes(header.ToJsonString())) + "." + Base64Url(Encoding.UTF8.GetBytes(payload.ToJsonString()));
        var signature = key.SignData(Encoding.ASCII.GetBytes(unsigned), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return unsigned + "." + Base64Url(signature);
    }

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, string service, CancellationToken cancellationToken)
    {
        try
        {
            return await http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw new MailServiceException($"{service} could not be reached: {ex.Message}", temporary: true);
        }
        catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new MailServiceException($"{service} did not answer in time.", temporary: true);
        }
    }

    /// <summary>Entra ID's refusal in plain words, by its AADSTS code.</summary>
    private static string SignInError(string json, MailSettingsInfo settings)
    {
        string description;
        try
        {
            using var document = JsonDocument.Parse(json);
            description = document.RootElement.TryGetProperty("error_description", out var d) ? d.GetString() ?? string.Empty : string.Empty;
        }
        catch (JsonException)
        {
            description = string.Empty;
        }

        var code = description.Split(':', 2)[0].Trim();
        return code switch
        {
            "AADSTS90002" or "AADSTS900023" => $"Microsoft Entra ID does not know the tenant '{settings.TenantId}': use the directory (tenant) ID or a domain of the tenant, e.g. contoso.onmicrosoft.com.",
            "AADSTS700016" => $"Microsoft Entra ID does not know the application (client) ID '{settings.ClientId}' in this tenant.",
            "AADSTS7000215" => "Microsoft Entra ID refused the client secret: use the secret's value (not its ID), and check that it has not expired.",
            "AADSTS7000222" => "The client secret has expired: make a new one in Microsoft Entra ID and enter it here.",
            "AADSTS700027" or "AADSTS700024" => "Microsoft Entra ID refused the certificate: upload this certificate (.cer) to the app under Certificates & secrets, and check that the clock of this machine is right.",
            "AADSTS7000112" => "The app is disabled in Microsoft Entra ID.",
            _ => "Microsoft Entra ID refused the sign-in of the app" + (code.StartsWith("AADSTS", StringComparison.Ordinal) ? $" ({code})." : "."),
        };
    }

    /// <summary>The code and message of a Graph error answer.</summary>
    private static (string? Code, string? Message) Error(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.Object)
            {
                var message = error.TryGetProperty("message", out var m) ? m.GetString() : null;
                return (error.TryGetProperty("code", out var c) ? c.GetString() : null, message is { Length: > 200 } ? message[..200] : message);
            }
        }
        catch (JsonException)
        {
        }

        return (null, null);
    }

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
