using FASoft.Waf.Web;

namespace FASoft.Waf.UnitTests.Web;

/// <summary>Step 80.2: the warnings before the client secret of an identity provider expires.</summary>
public sealed class SecretExpiryTests
{
    private static readonly DateTime Expires = new(2027, 3, 31, 0, 0, 0, DateTimeKind.Utc);

    private static DateTimeOffset DaysBefore(int days) => new DateTimeOffset(Expires).AddDays(-days).AddHours(9);

    [Theory]
    [InlineData(45, null, null)] // too early
    [InlineData(30, null, 30)]
    [InlineData(20, null, 30)] // the 30-day warning was missed (the gateway was off): sent now
    [InlineData(20, 30, null)] // already sent
    [InlineData(14, 30, 14)]
    [InlineData(3, 30, 7)] // two steps missed: only the latest is sent
    [InlineData(1, 7, 1)]
    [InlineData(0, 1, 0)] // the day itself
    [InlineData(-5, 1, 0)] // expired
    [InlineData(-5, 0, null)] // the expiry warning was sent
    public void Each_warning_is_due_once_when_its_day_is_reached(int daysBefore, int? warned, int? due) =>
        Assert.Equal(due, SecretExpiry.DueWarning(Expires, warned, DaysBefore(daysBefore)));

    [Fact]
    public void The_mail_names_the_provider_the_day_and_what_to_do()
    {
        var mail = SecretExpiry.Mail("admin@contoso.com", "srv01", "entra", Expires, DaysBefore(14), "https://waf.contoso.com/");

        Assert.Equal("admin@contoso.com", mail.To);
        Assert.Equal("[WAF Gateway srv01] The client secret of identity provider 'entra' expires in 14 days, on 2027-03-31", mail.Subject);
        Assert.Contains("https://waf.contoso.com/identity-providers", mail.Body, StringComparison.Ordinal);
        Assert.Contains("Certificates & secrets", mail.Body, StringComparison.Ordinal);

        Assert.Contains("expired on 2027-03-31", SecretExpiry.Mail("a@b.c", "srv01", "entra", Expires, DaysBefore(-1), null).Subject, StringComparison.Ordinal);
        Assert.Contains("expires today", SecretExpiry.Mail("a@b.c", "srv01", "entra", Expires, DaysBefore(0), null).Subject, StringComparison.Ordinal);
    }
}
