using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.UnitTests.Engine;

namespace FASoft.Waf.UnitTests.Detection;

/// <summary>Step 65: server-side request forgery (SSRF) and remote file inclusion (RFI).</summary>
public class RemoteRequestTests
{
    private static readonly AttackDetector Detector = new(new AttackDetectionSettings(), ["10.20.30.40", "app-backend", "shop.internal", "www.example.com"]);

    private static AttackFinding? Query(string name, string value) =>
        Detector.Inspect(new FakeRequest { QueryString = name + "=" + Uri.EscapeDataString(value) });

    // ---- SSRF: addresses in every encoding ----

    [Theory]
    [InlineData("http://169.254.169.254/latest/meta-data/iam/security-credentials/")]
    [InlineData("http://169.254.170.2/v2/credentials")]
    [InlineData("http://100.100.100.200/latest/meta-data/")]
    [InlineData("http://[fd00:ec2::254]/latest/meta-data/")]
    [InlineData("http://metadata.google.internal/computeMetadata/v1/")]
    [InlineData("http://2852039166/latest/meta-data/")]                 // decimal
    [InlineData("http://0xA9FEA9FE/latest/meta-data/")]                 // hexadecimal
    [InlineData("http://0251.0376.0251.0376/latest/meta-data/")]        // octal
    [InlineData("http://169.254.43518/latest/meta-data/")]              // two parts
    [InlineData("http://[::ffff:169.254.169.254]/latest/meta-data/")]   // IPv4-mapped IPv6
    [InlineData("http://user:pass@169.254.169.254/")]                   // userinfo
    [InlineData("http://169。254。169。254/")]                            // ideographic dots
    public void Cloud_metadata_addresses_are_detected(string url)
    {
        var finding = Query("url", url);

        Assert.Equal((AttackCategory.ServerSideRequestForgery, "ssrf-cloud-metadata"), (finding?.Category, finding?.SignatureId));
    }

    [Theory]
    [InlineData("http://127.0.0.1:8080/admin")]
    [InlineData("http://localhost/server-status")]
    [InlineData("http://LOCALHOST./admin")]
    [InlineData("http://[::1]/admin")]
    [InlineData("http://0/admin")]
    [InlineData("http://0.0.0.0:6379/")]
    [InlineData("http://2130706433/")]                 // 127.0.0.1 in decimal
    [InlineData("http://0x7f000001/")]
    [InlineData("http://017700000001/")]
    [InlineData("http://127.1/")]
    [InlineData("http://10.0.0.5/")]
    [InlineData("http://172.16.4.1/")]
    [InlineData("http://192.168.1.1/router")]
    [InlineData("http://[fe80::1]/")]
    [InlineData("http://[fc00::5]/")]
    [InlineData("https://127.0.0.1.nip.io/")]
    [InlineData("http://admin.localhost/")]
    [InlineData("//127.0.0.1/admin")]
    [InlineData("http://evil.example@127.0.0.1/")]
    public void Internal_addresses_are_detected(string url)
    {
        var finding = Query("url", url);

        Assert.Equal((AttackCategory.ServerSideRequestForgery, "ssrf-internal-address"), (finding?.Category, finding?.SignatureId));
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("localhost:8080")]
    [InlineData("169.254.169.254")]
    public void Bare_hosts_in_url_parameters_are_detected(string value) =>
        Assert.Equal(AttackCategory.ServerSideRequestForgery, Query("host", value)?.Category);

    [Theory]
    [InlineData("http://app-backend:8080/internal")]
    [InlineData("http://shop.internal/admin")]
    public void Backend_hosts_of_the_routes_are_detected(string url)
    {
        var finding = Query("callback", url);

        Assert.Equal((AttackCategory.ServerSideRequestForgery, "ssrf-backend-address"), (finding?.Category, finding?.SignatureId));
    }

    [Theory]
    [InlineData("gopher://evil.example:6379/_SET%20x")]
    [InlineData("dict://evil.example:11211/stat")]
    [InlineData("file:///srv/app/settings.json")]
    [InlineData("ldap://evil.example/o=x")]
    [InlineData("tftp://evil.example/file")]
    [InlineData("jar:http://evil.example/a.jar!/")]
    public void Dangerous_schemes_are_detected(string url)
    {
        var finding = Query("q", url);

        Assert.Equal((AttackCategory.ServerSideRequestForgery, "ssrf-dangerous-scheme"), (finding?.Category, finding?.SignatureId));
    }

    // ---- RFI ----

    [Theory]
    [InlineData("php://filter/convert.base64-encode/resource=index.php")]
    [InlineData("php://input")]
    [InlineData("phar://uploads/avatar.jpg/shell.php")]
    [InlineData("zip://uploads/file.zip#shell.php")]
    [InlineData("expect://id")]
    [InlineData("data://text/plain;base64,PD9waHAgc3lzdGVtKCdpZCcpOyA/Pg==")]
    [InlineData("compress.zlib://file.gz")]
    public void Stream_wrappers_are_detected(string value)
    {
        var finding = Query("q", value);

        Assert.Equal((AttackCategory.RemoteFileInclusion, "rfi-stream-wrapper"), (finding?.Category, finding?.SignatureId));
    }

    [Theory]
    [InlineData("page", "http://evil.example/shell.txt")]
    [InlineData("include", "https://evil.example/c99.php")]
    [InlineData("q", "http://evil.example/shell.txt?")]
    public void Remote_scripts_are_detected(string name, string value)
    {
        var finding = Query(name, value);

        Assert.Equal((AttackCategory.RemoteFileInclusion, "rfi-remote-script"), (finding?.Category, finding?.SignatureId));
    }

    // ---- benign ----

    [Theory]
    [InlineData("returnUrl", "https://www.example.com/basket")]
    [InlineData("next", "5")]
    [InlineData("next", "/account/orders")]
    [InlineData("url", "https://www.example.org/docs/page.php")]
    [InlineData("callback", "https://hooks.example.net/notify")]
    [InlineData("q", "see https://example.org/readme.txt for details")]
    [InlineData("host", "example.org")]
    [InlineData("version", "1.0.0.1")]
    [InlineData("ip", "8.8.8.8")]
    [InlineData("q", "data science")]
    [InlineData("page", "2")]
    [InlineData("file", "report.txt")]
    [InlineData("image", "https://cdn.example.net/img/logo.png")]
    public void Ordinary_urls_are_not_flagged(string name, string value) => Assert.Null(Query(name, value));

    [Fact]
    public void Referer_and_origin_headers_are_not_checked()
    {
        var request = new FakeRequest();
        request.Headers["Referer"] = "http://localhost:3000/dev";
        request.Headers["Origin"] = "http://127.0.0.1:3000";

        Assert.Null(Detector.Inspect(request));
    }

    [Fact]
    public void Other_headers_are_checked()
    {
        var request = new FakeRequest();
        request.Headers["X-Callback-Url"] = "http://169.254.169.254/latest/meta-data/";

        Assert.Equal(AttackCategory.ServerSideRequestForgery, Detector.Inspect(request)?.Category);
    }

    [Fact]
    public void Off_and_log_only_modes_are_respected()
    {
        var off = new AttackDetector(new AttackDetectionSettings { ServerSideRequestForgery = DetectionMode.Off });
        var logOnly = new AttackDetector(new AttackDetectionSettings { RemoteFileInclusion = DetectionMode.LogOnly });

        Assert.Null(off.Inspect(new FakeRequest { QueryString = "url=http://127.0.0.1/" }));
        var finding = logOnly.Inspect(new FakeRequest { QueryString = "q=php://input" });
        Assert.Equal((AttackCategory.RemoteFileInclusion, true), (finding?.Category, finding?.LogOnly));
    }

    // ---- address parsing ----

    [Theory]
    [InlineData("127.0.0.1", "127.0.0.1")]
    [InlineData("2130706433", "127.0.0.1")]
    [InlineData("0x7f.1", "127.0.0.1")]
    [InlineData("0177.0.0.01", "127.0.0.1")]
    [InlineData("127.1", "127.0.0.1")]
    [InlineData("10.1.65535", "10.1.255.255")]
    [InlineData("::ffff:10.0.0.1", "10.0.0.1")]
    [InlineData("::1", "::1")]
    public void Addresses_are_parsed_like_inet_aton(string host, string expected) =>
        Assert.Equal(expected, RemoteRequestInspector.ParseAddress(host)?.ToString());

    [Theory]
    [InlineData("example.org")]
    [InlineData("1.2.3.4.5")]
    [InlineData("256.1.1.1")]
    [InlineData("0x1g")]
    [InlineData("4294967296")]
    public void Names_are_not_addresses(string host) => Assert.Null(RemoteRequestInspector.ParseAddress(host));
}
