using Microsoft.Playwright;
using FASoft.Waf.IntegrationTests.Proxy;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>A pressed button shows that its form is on its way, and a second click while it is sends nothing (busy.js).</summary>
public sealed class BusyFeedbackTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Development: the scripts are served from the source folder.</summary>
    private sealed class Gateway : AdminGateway
    {
        protected override IEnumerable<string> ExtraArgs =>
            ["--environment=Development", .. new RouteArgs().Add("website", [("http", A.Port)], hosts: ["www.example.com"]).ToArray()];
    }

    [Fact]
    public async Task A_slow_answer_shows_the_button_busy_and_a_second_click_sends_nothing()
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
        var versionBefore = (await gateway.Store.GetLatestAsync(Ct))!.Version;

        await using var context = await browser.NewContextAsync(new() { ViewportSize = new() { Width = 1280, Height = 800 } });
        await context.AddCookiesAsync(gateway.AdminCookies.GetAllCookies()
            .Select(c => new Microsoft.Playwright.Cookie { Name = c.Name, Value = c.Value, Domain = "127.0.0.1", Path = "/", HttpOnly = c.HttpOnly }));
        var page = await context.NewPageAsync();
        var errors = new List<string>();
        page.PageError += (_, error) => errors.Add(error);
        await page.GotoAsync($"http://127.0.0.1:{gateway.AdminPort}/routes", new() { WaitUntil = WaitUntilState.NetworkIdle });

        // The answer to the switch's post is held back until the test lets it go, as on a slow connection.
        var release = new TaskCompletionSource();
        var posts = 0;
        await page.RouteAsync("**/routes", async route =>
        {
            if (route.Request.Method == "POST")
            {
                Interlocked.Increment(ref posts);
                await release.Task;
            }

            await route.ContinueAsync();
        });

        var toggle = page.Locator("button.switch").First;
        await toggle.ClickAsync();
        Assert.Equal("true", await toggle.GetAttributeAsync("aria-busy"));
        Assert.Contains("is-busy", await toggle.GetAttributeAsync("class") ?? string.Empty, StringComparison.Ordinal);

        // Clicked again while it is on its way: nothing more is sent (forced: the busy button takes no pointer events).
        await toggle.ClickAsync(new() { Force = true });
        await toggle.PressAsync("Enter");
        await page.WaitForTimeoutAsync(300);
        Assert.Equal(1, Volatile.Read(ref posts));

        // The answer comes: the page is updated, the button is usable again, and there is exactly one new version.
        release.SetResult();
        var deadline = DateTime.UtcNow.AddSeconds(15);
        while (await page.Locator(".is-busy").CountAsync() > 0)
        {
            Assert.True(DateTime.UtcNow < deadline, "The busy mark was not taken off after the answer.");
            await Task.Delay(100, Ct);
        }

        Assert.Equal(versionBefore + 1, (await gateway.Store.GetLatestAsync(Ct))!.Version);
        Assert.Equal("false", await page.Locator("button.switch").First.GetAttributeAsync("aria-checked")); // disabled now
        Assert.Empty(errors);
    }
}
