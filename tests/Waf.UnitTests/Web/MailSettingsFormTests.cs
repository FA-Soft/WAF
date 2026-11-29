using System.ComponentModel.DataAnnotations;
using FASoft.Waf.Data;
using FASoft.Waf.Web;

namespace FASoft.Waf.UnitTests.Web;

/// <summary>The checks of the E-mail settings form.</summary>
public sealed class MailSettingsFormTests
{
    private static List<string> Errors(MailFormModel model)
    {
        var results = new List<ValidationResult>();
        Validator.TryValidateObject(model, new ValidationContext(model), results, validateAllProperties: true);
        return [.. results.Select(r => r.ErrorMessage!)];
    }

    private static MailFormModel Valid() => new() { Host = "smtp.example.com", Port = 587, FromAddress = "waf@example.com", FromName = "WAF Gateway" };

    [Theory]
    [InlineData("localhost", true)]
    [InlineData("127.0.0.1", true)]
    [InlineData("::1", true)]
    [InlineData("192.168.1.10", true)]
    [InlineData("10.0.0.25", true)]
    [InlineData("smtp.example.com", false)]
    [InlineData("8.8.8.8", false)]
    public void No_encryption_is_only_for_a_relay_on_this_machine_or_the_local_network(string host, bool allowed)
    {
        Assert.Equal(allowed, MailFormModel.IsLocalRelay(host));
        var model = Valid();
        model.Host = host;
        model.Security = MailSecurity.None;
        Assert.Equal(allowed, !Errors(model).Any(e => e.Contains("STARTTLS or TLS", StringComparison.Ordinal)));
    }

    [Fact]
    public void A_complete_form_is_valid_and_the_fields_are_checked()
    {
        Assert.Empty(Errors(Valid()));

        var bad = Valid();
        bad.Host = "smtp.example.com/path";
        bad.FromAddress = "not an address";
        bad.FromName = "two\nlines";
        bad.BaseAddress = "ftp://admin.example.com";
        bad.Password = "a\r\nb";
        var errors = Errors(bad);
        Assert.Contains(errors, e => e.StartsWith("Enter only the server name", StringComparison.Ordinal));
        Assert.Contains("Enter a valid e-mail address.", errors);
        Assert.Contains("Write the name on one line.", errors);
        Assert.Contains(errors, e => e.StartsWith("Enter an address such as https://", StringComparison.Ordinal));
        Assert.Contains("Write the user name and the password on one line.", errors);

        var port = Valid();
        port.Port = 0;
        Assert.Contains(Errors(port), e => e.StartsWith("Use a port between 1 and 65535", StringComparison.Ordinal));
    }

    [Fact]
    public void The_form_shows_the_stored_settings_but_never_the_password()
    {
        var info = new MailSettingsInfo("smtp.example.com", 465, MailSecurity.Tls, "gateway", true, "waf@example.com", "WAF", "https://admin.example.com", null, "admin");
        var model = MailFormModel.From(info);
        Assert.Equal(("smtp.example.com", 465, MailSecurity.Tls, "gateway"), (model.Host, model.Port, model.Security, model.UserName));
        Assert.Null(model.Password);
        Assert.True(info.IsSetUp);
        Assert.False(MailSettingsInfo.NotSetUp.IsSetUp);
    }
}
