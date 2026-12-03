using Microsoft.Playwright;
using FASoft.Waf.IntegrationTests.Proxy;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>
/// The Identity providers page in a real browser: Test and Save go through Blazor's enhanced form posts, which post to
/// the form's <c>action</c>. A field named "action" once hid that (the post went to /[object RadioNodeList]: 404 remotely).
/// </summary>
public sealed class IdentityProviderPageBrowserTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly string[] TwoPosts = ["/identity-providers 200", "/identity-providers 302"];

    private sealed class Gateway : AdminGateway
    {
        protected override IEnumerable<string> ExtraArgs =>
            ["--environment=Development", .. new RouteArgs().Add("website", [("http", A.Port)], hosts: ["www.example.com"]).ToArray()];
    }

    [Fact]
    public async Task Test_and_save_post_the_form_to_the_page_and_show_the_answer()
    {
        var playwright = await Playwright.CreateAsync();
        var browser = await LayoutTests.LaunchAsync(playwright);
        if (browser is null)
        {
            playwright.Dispose();
            Assert.Skip("No browser for Playwright on this machine.");
            return;
        }

        using var _ = playwright;
        await using var __ = browser;
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();

        await using var context = await browser.NewContextAsync(new() { ViewportSize = new() { Width = 1280, Height = 900 } });
        await context.AddCookiesAsync(gateway.AdminCookies.GetAllCookies()
            .Select(c => new Microsoft.Playwright.Cookie { Name = c.Name, Value = c.Value, Domain = "127.0.0.1", Path = "/", HttpOnly = c.HttpOnly }));
        var page = await context.NewPageAsync();
        var posts = new List<string>();
        page.Response += (_, response) =>
        {
            if (response.Request.Method == "POST")
            {
                lock (posts)
                {
                    posts.Add($"{new Uri(response.Url).AbsolutePath} {response.Status}");
                }
            }
        };
        await page.GotoAsync($"http://127.0.0.1:{gateway.AdminPort}/identity-providers", new() { WaitUntil = WaitUntilState.NetworkIdle });

        // Test: the provider does not exist, so the page answers with why (the post itself must reach the page).
        await page.FillAsync("#name", "entra");
        await page.FillAsync("#issuer", "https://login.example.test/tenant-1/v2.0");
        await page.ClickAsync("button[value=test]");
        await page.Locator("text=The provider cannot be used yet.").WaitForAsync(new() { Timeout = 30_000 });

        // Save: refused by the same reading of the keys, but saved as a configuration version, and the page says so.
        await page.RunAndWaitForResponseAsync(() => page.ClickAsync("button[value=save]"), r => r.Request.Method == "POST", new() { Timeout = 30_000 });
        await page.Locator("text=The keys of identity provider 'entra' could not be read").WaitForAsync(new() { Timeout = 30_000 });

        lock (posts)
        {
            Assert.True(posts.Take(2).SequenceEqual(TwoPosts), string.Join(" | ", posts));
        }

        Assert.DoesNotContain("Error:", await page.ContentAsync(), StringComparison.Ordinal);
        Assert.Contains((await gateway.Store.GetLatestAsync(Ct))!.Configuration.IdentityProviders, p => p.Name == "entra");
    }
}
