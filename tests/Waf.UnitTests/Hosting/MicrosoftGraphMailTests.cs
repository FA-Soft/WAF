using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using FASoft.Waf.Data;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.UnitTests.Engine;
using FASoft.Waf.Web;

namespace FASoft.Waf.UnitTests.Hosting;

/// <summary>E-mail through Microsoft 365 as an app: the token (client secret or certificate), sendMail, and the errors in plain words.</summary>
public sealed class MicrosoftGraphMailTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 9, 0, 0, TimeSpan.Zero);
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static MailSettingsInfo Settings(bool secret = true, string thumbprint = "") =>
        MailSettingsInfo.NotSetUp with
        {
            FromAddress = "waf@contoso.com",
            FromName = "WAF Gateway",
            Provider = MailProvider.Microsoft365,
            TenantId = "contoso.onmicrosoft.com",
            ClientId = "1b2c3d4e-0000-4f5a-9b8c-123456789abc",
            HasClientSecret = secret,
            CertificateThumbprint = thumbprint,
        };

    /// <summary>Stands in for Entra ID and Graph: answers as told and keeps what was asked.</summary>
    private sealed class FakeMicrosoft : HttpMessageHandler
    {
        public List<(Uri Url, string? Authorization, string Body)> Requests { get; } = [];

        public HttpStatusCode SendStatus { get; set; } = HttpStatusCode.Accepted;

        public string SendBody { get; set; } = string.Empty;

        public string? TokenError { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
            Requests.Add((request.RequestUri!, request.Headers.Authorization?.ToString(), body));
            if (request.RequestUri!.AbsolutePath.EndsWith("/oauth2/v2.0/token", StringComparison.Ordinal))
            {
                return TokenError is { } error
                    ? new HttpResponseMessage(HttpStatusCode.Unauthorized) { Content = new StringContent($$"""{"error":"invalid_client","error_description":"{{error}}: something"}""") }
                    : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"access_token":"token-1","expires_in":3599,"token_type":"Bearer"}""") };
            }

            return new HttpResponseMessage(SendStatus) { Content = new StringContent(SendBody, Encoding.UTF8, "application/json") };
        }
    }

    private static (MicrosoftGraphMail Mail, FakeMicrosoft Fake) Create()
    {
        var fake = new FakeMicrosoft();
        var options = new MailOptions { LoginBaseUrl = "https://login.test/", GraphBaseUrl = "https://graph.test/" };
        return (new MicrosoftGraphMail(new HttpClient(fake), options, new ManualTimeProvider { Now = Now }), fake);
    }

    [Fact]
    public async Task With_a_client_secret_the_app_gets_a_token_once_and_sends_from_the_senders_mailbox()
    {
        var (mail, fake) = Create();
        using var _ = mail;
        await mail.SendAsync(Settings(), "the secret", null, "anna@example.com", "Invitation", "Hello", Ct);
        await mail.SendAsync(Settings(), "the secret", null, "bob@example.com", "Invitation", "Hello", Ct);

        Assert.Equal(3, fake.Requests.Count); // one token, two messages
        var token = fake.Requests[0];
        Assert.Equal("https://login.test/contoso.onmicrosoft.com/oauth2/v2.0/token", token.Url.ToString());
        Assert.Contains("grant_type=client_credentials", token.Body, StringComparison.Ordinal);
        Assert.Contains("client_secret=the+secret", token.Body, StringComparison.Ordinal);
        Assert.Contains("scope=https%3A%2F%2Fgraph.microsoft.com%2F.default", token.Body, StringComparison.Ordinal);

        var send = fake.Requests[1];
        Assert.Equal("https://graph.test/v1.0/users/waf%40contoso.com/sendMail", send.Url.ToString());
        Assert.Equal("Bearer token-1", send.Authorization);
        using var message = JsonDocument.Parse(send.Body);
        var m = message.RootElement.GetProperty("message");
        Assert.Equal("Invitation", m.GetProperty("subject").GetString());
        Assert.Equal("Text", m.GetProperty("body").GetProperty("contentType").GetString());
        Assert.Equal("anna@example.com", m.GetProperty("toRecipients")[0].GetProperty("emailAddress").GetProperty("address").GetString());
        Assert.Equal("WAF Gateway", m.GetProperty("from").GetProperty("emailAddress").GetProperty("name").GetString());
        Assert.False(message.RootElement.GetProperty("saveToSentItems").GetBoolean());

        // Another secret (the settings changed): a new token.
        await mail.SendAsync(Settings(), "another secret", null, "anna@example.com", "x", "y", Ct);
        Assert.Equal(5, fake.Requests.Count);
    }

    [Fact]
    public async Task With_a_certificate_the_app_signs_an_assertion_that_entra_id_can_check()
    {
        var certificate = MailCertificates.Create(Now);
        var (mail, fake) = Create();
        using var _ = mail;
        await mail.SendAsync(Settings(secret: false, thumbprint: certificate.Thumbprint), null, certificate.Pkcs12, "anna@example.com", "x", "y", Ct);

        var form = System.Web.HttpUtility.ParseQueryString(fake.Requests[0].Body);
        Assert.Null(form["client_secret"]);
        Assert.Equal("urn:ietf:params:oauth:client-assertion-type:jwt-bearer", form["client_assertion_type"]);
        var parts = form["client_assertion"]!.Split('.');
        Assert.Equal(3, parts.Length);

        using var header = JsonDocument.Parse(Base64Url(parts[0]));
        using var payload = JsonDocument.Parse(Base64Url(parts[1]));
        Assert.Equal("RS256", header.RootElement.GetProperty("alg").GetString());
        Assert.Equal(Convert.FromHexString(certificate.Thumbprint), Base64Url(header.RootElement.GetProperty("x5t").GetString()!));
        Assert.Equal("https://login.test/contoso.onmicrosoft.com/oauth2/v2.0/token", payload.RootElement.GetProperty("aud").GetString());
        Assert.Equal(Settings().ClientId, payload.RootElement.GetProperty("iss").GetString());
        Assert.Equal(Settings().ClientId, payload.RootElement.GetProperty("sub").GetString());
        Assert.Equal(Now.AddMinutes(10).ToUnixTimeSeconds(), payload.RootElement.GetProperty("exp").GetInt64());

        // Signed with the certificate's key: the public part (what Entra ID has) verifies it.
        using var publicPart = X509CertificateLoader.LoadCertificate(MailCertificates.PublicPart(certificate.Pkcs12));
        Assert.False(publicPart.HasPrivateKey);
        using var key = publicPart.GetRSAPublicKey()!;
        Assert.True(key.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Base64Url(parts[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [Theory]
    [InlineData(null, HttpStatusCode.Forbidden, """{"error":{"code":"ErrorAccessDenied","message":"Access is denied."}}""", "Mail.Send", false)]
    [InlineData(null, HttpStatusCode.NotFound, """{"error":{"code":"ErrorInvalidUser","message":"The requested user is invalid."}}""", "does not know the sender's mailbox", false)]
    [InlineData(null, HttpStatusCode.ServiceUnavailable, "", "refused the e-mail (503)", true)]
    [InlineData("AADSTS7000215", HttpStatusCode.Accepted, "", "refused the client secret", false)]
    [InlineData("AADSTS700016", HttpStatusCode.Accepted, "", "does not know the application (client) ID", false)]
    [InlineData("AADSTS90002", HttpStatusCode.Accepted, "", "does not know the tenant", false)]
    public async Task A_refusal_is_said_in_plain_words_without_the_secret(string? tokenError, HttpStatusCode status, string body, string expected, bool temporary)
    {
        var (mail, fake) = Create();
        using var _ = mail;
        fake.TokenError = tokenError;
        fake.SendStatus = status;
        fake.SendBody = body;

        var error = await Assert.ThrowsAsync<MailServiceException>(() => mail.SendAsync(Settings(), "Xq7~SecretValue", null, "anna@example.com", "x", "y", Ct));
        Assert.Contains(expected, error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("Xq7~SecretValue", error.Message, StringComparison.Ordinal);
        Assert.Equal(temporary, error.Temporary);
    }

    [Fact]
    public void A_certificate_is_made_here_or_taken_from_a_pfx_file_with_its_password()
    {
        var made = MailCertificates.Create(Now);
        Assert.Equal(40, made.Thumbprint.Length);
        Assert.Equal(Now.UtcDateTime + MailCertificates.Validity, made.NotAfterUtc, TimeSpan.FromSeconds(1));

        // The same certificate as a PFX file with a password.
        using var loaded = X509CertificateLoader.LoadPkcs12(made.Pkcs12, null, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);
        var pfx = loaded.Export(X509ContentType.Pkcs12, "file password");
        var (uploaded, problem) = MailCertificates.FromPfx(pfx, "file password", Now);
        Assert.Null(problem);
        Assert.Equal(made.Thumbprint, uploaded!.Thumbprint);

        Assert.NotNull(MailCertificates.FromPfx(pfx, "wrong", Now).Problem);
        Assert.NotNull(MailCertificates.FromPfx(pfx, "file password", Now.AddYears(3)).Problem); // expired
        Assert.NotNull(MailCertificates.FromPfx(MailCertificates.PublicPart(made.Pkcs12), null, Now).Problem); // no private key
    }

    private static byte[] Base64Url(string text)
    {
        var base64 = text.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(base64.PadRight(base64.Length + ((4 - (base64.Length % 4)) % 4), '='));
    }
}
