using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FASoft.Waf.UnitTests.Tls;

/// <summary>Certificates made on the fly for tests: self-signed, or issued by a test CA (root → intermediate → leaf).</summary>
internal static class TestCertificates
{
    public static X509Certificate2 SelfSigned(params string[] dnsNames) => SelfSigned(TimeSpan.FromDays(365), dnsNames);

    public static X509Certificate2 SelfSigned(TimeSpan validFor, params string[] dnsNames)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = LeafRequest(key, dnsNames);
        var now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddDays(-1), now.Add(validFor));
    }

    /// <summary>The start of the names of the test CAs; followed by the day (yyyyMMdd) and a unique id.</summary>
    private const string CaPrefix = "CN=WAF Test ";

    private static readonly Lazy<bool> Cleaned = new(RemoveOldTestCas);

    /// <summary>
    /// On Windows, .NET keeps the intermediates a TLS server sends in the user's "Intermediate Certification Authorities"
    /// store. Test CAs that all had the same name piled up there (hundreds, each with another key) until Windows could no
    /// longer build any chain with that name ("An unknown chain building error occurred"). So every run's CAs have names of
    /// their own, and the test CAs of earlier days (and the old fixed name) are removed once per run.
    /// </summary>
    private static bool RemoveOldTestCas()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        var today = DateTime.UtcNow.ToString("yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture);

        // The user's store, and the machine's (where tests run by a service, such as the CI runner, leave them): each
        // when it can be written; a store that cannot is skipped, the unique names alone keep the chains apart.
        foreach (var location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        {
            try
            {
                using var store = new X509Store(StoreName.CertificateAuthority, location);
                store.Open(OpenFlags.ReadWrite);
                foreach (var certificate in store.Certificates)
                {
                    var subject = certificate.Subject;
                    var old = subject is "CN=Test Intermediate CA" or "CN=Test Root CA"
                        || subject.StartsWith(CaPrefix, StringComparison.Ordinal) && !subject.Contains($" {today} ", StringComparison.Ordinal);
                    if (old)
                    {
                        try
                        {
                            store.Remove(certificate);
                        }
                        catch (CryptographicException)
                        {
                            // gone already (another test process), or of another store: the others still are removed
                        }
                    }

                    certificate.Dispose();
                }
            }
            catch (Exception ex) when (ex is CryptographicException or UnauthorizedAccessException)
            {
                // not writable here
            }
        }

        return true;
    }

    /// <summary>Root CA, intermediate CA and a leaf for <paramref name="dnsNames"/> issued by the intermediate.</summary>
    public static (X509Certificate2 Root, X509Certificate2 Intermediate, X509Certificate2 Leaf) Chain(params string[] dnsNames)
    {
        _ = Cleaned.Value;
        var now = DateTimeOffset.UtcNow;
        var run = $"{now:yyyyMMdd} {Guid.NewGuid():N}";
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest($"{CaPrefix}Root {run}", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        var root = rootRequest.CreateSelfSigned(now.AddYears(-1), now.AddYears(5)); // valid long enough to issue backdated certificates

        using var intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var intermediateRequest = new CertificateRequest($"{CaPrefix}Intermediate {run}", intermediateKey, HashAlgorithmName.SHA256);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        intermediateRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));

        // Key identifiers, as every real CA sets them: each certificate is linked to its issuer by key, not only by name.
        intermediateRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intermediateRequest.PublicKey, false));
        intermediateRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(root, includeKeyIdentifier: true, includeIssuerAndSerial: false));
        using var intermediatePublic = intermediateRequest.Create(root, now.AddDays(-364), now.AddYears(4), [1, 2, 3, 4]);
        var intermediate = intermediatePublic.CopyWithPrivateKey(intermediateKey);

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = LeafRequest(leafKey, dnsNames);
        leafRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(intermediate, includeKeyIdentifier: true, includeIssuerAndSerial: false));
        using var leafPublic = leafRequest.Create(intermediate, now.AddHours(-1), now.AddDays(90), [5, 6, 7, 8]);
        return (root, intermediate, leafPublic.CopyWithPrivateKey(leafKey));
    }

    public static byte[] Pfx(X509Certificate2 certificate, string? password = null, params X509Certificate2[] chain)
    {
        var collection = new X509Certificate2Collection(certificate);
        collection.AddRange(chain);
        return collection.Export(X509ContentType.Pkcs12, password)!;
    }

    public static string CertificatePem(params X509Certificate2[] certificates) =>
        string.Concat(certificates.Select(c => c.ExportCertificatePem() + "\n"));

    public static string KeyPem(X509Certificate2 certificate) => certificate.GetECDsaPrivateKey()!.ExportPkcs8PrivateKeyPem();

    public static string EncryptedKeyPem(X509Certificate2 certificate, string password) =>
        certificate.GetECDsaPrivateKey()!.ExportEncryptedPkcs8PrivateKeyPem(
            password, new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100_000));

    private static CertificateRequest LeafRequest(ECDsa key, string[] dnsNames)
    {
        var request = new CertificateRequest($"CN={dnsNames[0]}", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        foreach (var name in dnsNames)
        {
            names.AddDnsName(name);
        }

        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false)); // server auth
        return request;
    }
}
