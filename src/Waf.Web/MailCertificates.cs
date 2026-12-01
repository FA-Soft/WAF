using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FASoft.Waf.Web;

/// <summary>A certificate of the Microsoft 365 app, ready to store: PKCS#12 with its private key and no password.</summary>
/// <param name="Pkcs12">The certificate and its key.</param>
/// <param name="Thumbprint">Its SHA-1 thumbprint, as Microsoft Entra ID shows it.</param>
/// <param name="NotAfterUtc">Until when it is valid.</param>
public sealed record MailAppCertificate(byte[] Pkcs12, string Thumbprint, DateTime NotAfterUtc);

/// <summary>
/// The certificate the Microsoft 365 app signs in with: made here (the private key never leaves this machine; only the
/// public part is uploaded to Entra ID), or uploaded as a PFX file.
/// </summary>
public static class MailCertificates
{
    /// <summary>How long a certificate made here is valid.</summary>
    public static readonly TimeSpan Validity = TimeSpan.FromDays(730);

    /// <summary>The largest PFX file accepted.</summary>
    public const int MaxFileBytes = 64 * 1024;

    /// <summary>A new self-signed certificate (RSA 3072, SHA-256) for the app, valid for two years.</summary>
    public static MailAppCertificate Create(DateTimeOffset now)
    {
        using var key = RSA.Create(3072);
        var request = new CertificateRequest($"CN={FASoft.Waf.Core.ProductInfo.Name} e-mail", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        using var certificate = request.CreateSelfSigned(now.AddMinutes(-5), now + Validity);
        return Ready(certificate);
    }

    /// <summary>
    /// The certificate of an uploaded PFX file; null and the reason when it cannot be used (wrong password, no RSA
    /// private key, expired).
    /// </summary>
    public static (MailAppCertificate? Certificate, string? Problem) FromPfx(byte[] pfx, string? password, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(pfx);
        if (pfx.Length == 0 || pfx.Length > MaxFileBytes)
        {
            return (null, Text.N("Choose a PFX file of at most 64 KB."));
        }

        try
        {
            using var certificate = X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);
            if (certificate.GetRSAPrivateKey() is not { } key)
            {
                return (null, Text.N("The file has no RSA private key: export the certificate with its private key."));
            }

            key.Dispose();
            if (certificate.NotAfter.ToUniversalTime() <= now.UtcDateTime)
            {
                return (null, Text.N("The certificate has expired."));
            }

            return (Ready(certificate), null);
        }
        catch (CryptographicException)
        {
            return (null, Text.N("The PFX file could not be read: check the file and its password."));
        }
    }

    /// <summary>The public part (DER, a .cer file) to upload to the app in Microsoft Entra ID.</summary>
    public static byte[] PublicPart(byte[] pkcs12)
    {
        using var certificate = X509CertificateLoader.LoadPkcs12(pkcs12, null, X509KeyStorageFlags.EphemeralKeySet);
        return certificate.Export(X509ContentType.Cert);
    }

    /// <summary>Exported with its key and without a password (the store encrypts it).</summary>
    private static MailAppCertificate Ready(X509Certificate2 certificate) =>
        new(certificate.Export(X509ContentType.Pkcs12), certificate.Thumbprint, certificate.NotAfter.ToUniversalTime());
}
