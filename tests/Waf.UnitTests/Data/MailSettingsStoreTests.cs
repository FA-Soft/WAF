using Microsoft.Data.Sqlite;
using FASoft.Waf.Data;
using FASoft.Waf.UnitTests.Engine;

namespace FASoft.Waf.UnitTests.Data;

/// <summary>The e-mail settings: the expiry date of the Microsoft 365 app's client secret.</summary>
public sealed class MailSettingsStoreTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "waf-tests", Guid.NewGuid().ToString("N"));
    private readonly StoragePaths _paths;

    public MailSettingsStoreTests()
    {
        _paths = new StoragePaths(_directory, _directory);
        _paths.EnsureDataDirectory();
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        Directory.Delete(_directory, recursive: true);
    }

    private sealed class Protector : IApiKeyProtector
    {
        public byte[] Protect(byte[] plaintext) => [0xEE, .. plaintext];

        public byte[] Unprotect(byte[] protectedData) => [.. protectedData.Skip(1)];
    }

    private static MailSettingsInput Input(string? secret, bool remove, DateOnly? expires) =>
        new(MailProvider.Microsoft365, "", 587, MailSecurity.StartTls, "", null, false,
            "contoso.onmicrosoft.com", "1b2c3d4e-0000-4f5a-9b8c-123456789abc", secret, remove, "waf@contoso.com", "WAF", "", expires);

    [Fact]
    public async Task The_client_secret_keeps_its_expiry_date_until_it_is_removed()
    {
        var time = new ManualTimeProvider();
        await ConfigurationStore.Create(_paths, time).InitializeAsync(Ct);
        var store = MailSettingsStore.Create(_paths, new Protector(), time);

        await store.SaveAsync(Input("s3cret", false, new DateOnly(2027, 6, 30)), "alice", Ct);
        Assert.Equal(new DateTime(2027, 6, 30, 0, 0, 0, DateTimeKind.Utc), (await store.GetAsync(Ct)).ClientSecretExpiresAtUtc);

        // Saved again without a new secret: the secret and the date entered with the form stay.
        await store.SaveAsync(Input(null, false, new DateOnly(2027, 6, 30)), "alice", Ct);
        Assert.Equal("s3cret", await store.GetClientSecretAsync(Ct));
        Assert.NotNull((await store.GetAsync(Ct)).ClientSecretExpiresAtUtc);

        // No date: none known; no secret: no date either.
        await store.SaveAsync(Input(null, false, null), "alice", Ct);
        Assert.Null((await store.GetAsync(Ct)).ClientSecretExpiresAtUtc);
        await store.SaveAsync(Input(null, true, new DateOnly(2027, 6, 30)), "alice", Ct);
        var removed = await store.GetAsync(Ct);
        Assert.False(removed.HasClientSecret);
        Assert.Null(removed.ClientSecretExpiresAtUtc);
    }
}
