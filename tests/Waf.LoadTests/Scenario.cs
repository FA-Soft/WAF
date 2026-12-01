using System.Net;
using System.Text;

namespace FASoft.Waf.LoadTests;

/// <summary>One kind of request, sent over and over: what it is, and the answer it must get.</summary>
internal sealed record Scenario(
    string Name, string Description, HttpMethod Method, string PathAndQuery, byte[]? JsonBody, HttpStatusCode Expected, string ContentType = "application/json")
{
    /// <summary>A normal page request: forwarded to the backend after the rules and detectors found nothing.</summary>
    public static readonly Scenario Clean = new(
        "clean", "GET, clean", HttpMethod.Get, "/api/items/42?sort=name&page=2&q=blue+shoes", null, HttpStatusCode.OK);

    /// <summary>An API call with a 2 KB JSON body (inspected when the gateway inspects bodies).</summary>
    public static readonly Scenario Post = new(
        "post", "POST, 2 KB JSON", HttpMethod.Post, "/api/items", JsonPayload(), HttpStatusCode.OK);

    /// <summary>SQL injection in the query string: blocked by the gateway (403), never reaches the backend.</summary>
    public static readonly Scenario Attack = new(
        "attack", "GET, SQL injection (blocked)", HttpMethod.Get, "/api/items?id=1%27%20OR%20%271%27%3D%271", null, HttpStatusCode.Forbidden);

    /// <summary>
    /// A 1 MB upload: the gateway inspects only the first 64 KB and spills the rest to a temporary file while it forwards
    /// the body, so its memory must stay bounded with many uploads at once.
    /// </summary>
    public static readonly Scenario Upload = UploadOf(1);

    /// <summary>The upload scenario with a body of <paramref name="megabytes"/> MB.</summary>
    public static Scenario UploadOf(int megabytes) => new(
        "upload", $"POST, {megabytes} MB upload", HttpMethod.Post, "/api/upload", UploadPayload(megabytes * 1024 * 1024), HttpStatusCode.OK, "application/octet-stream");

    public static readonly IReadOnlyList<Scenario> All = [Clean, Post, Attack, Upload];

    public static Scenario Find(string name) =>
        All.FirstOrDefault(s => string.Equals(s.Name, name, StringComparison.OrdinalIgnoreCase))
        ?? throw new ArgumentException($"Unknown scenario '{name}'. Known: {string.Join(", ", All.Select(s => s.Name))}.");

    /// <summary>The same request with the answer a backend gives (it blocks nothing).</summary>
    public Scenario Direct() => this with { Expected = HttpStatusCode.OK };

    /// <summary>
    /// The headers Chrome sends with a page request (with a session cookie, analytics cookies and a referer): attack
    /// detection inspects every header, so a realistic set matters for the numbers.
    /// </summary>
    private static readonly (string Name, string Value)[] BrowserHeaders =
    [
        ("Cache-Control", "max-age=0"),
        ("Sec-CH-UA", "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\""),
        ("Sec-CH-UA-Mobile", "?0"),
        ("Sec-CH-UA-Platform", "\"Linux\""),
        ("Upgrade-Insecure-Requests", "1"),
        ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 waf-loadtest"),
        ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"),
        ("Sec-Fetch-Site", "same-origin"),
        ("Sec-Fetch-Mode", "navigate"),
        ("Sec-Fetch-User", "?1"),
        ("Sec-Fetch-Dest", "document"),
        ("Referer", "https://www.example.com/api/items?page=1"),
        ("Accept-Language", "en-GB,en;q=0.9,nl;q=0.8"),
        ("Cookie", "session=6f1c2b8e9a4d4e0f8c1b2a3d4e5f6a7b; theme=dark; consent=1; _ga=GA1.1.1234567890.1700000000; _ga_ABC123DEF4=GS1.1.1700000000.1.1.1700000100.0.0.0"),
        ("If-None-Match", "W/\"5e15153d-120f\""),
        ("Priority", "u=0, i"),
    ];

    public HttpRequestMessage CreateRequest(Uri baseUrl, string? host)
    {
        var request = new HttpRequestMessage(Method, new Uri(baseUrl, PathAndQuery));
        foreach (var (name, value) in BrowserHeaders)
        {
            request.Headers.TryAddWithoutValidation(name, value);
        }

        if (host is not null)
        {
            request.Headers.Host = host;
        }

        if (JsonBody is not null)
        {
            request.Content = new ByteArrayContent(JsonBody);
            request.Content.Headers.TryAddWithoutValidation("Content-Type", ContentType);
        }

        return request;
    }

    /// <summary>Text (log lines) of <paramref name="size"/> bytes, so the inspected first part is read as text, not skipped as binary.</summary>
    private static byte[] UploadPayload(int size)
    {
        var text = new StringBuilder(size + 100);
        for (var i = 0; text.Length < size; i++)
        {
            text.Append("2026-12-01T10:00:00Z INFO request ").Append(i).AppendLine(" served in 12 ms by node-3");
        }

        return Encoding.UTF8.GetBytes(text.ToString(0, size));
    }

    private static byte[] JsonPayload()
    {
        var json = new StringBuilder("{\"order\":\"A-10042\",\"customer\":{\"name\":\"Jane Example\",\"email\":\"jane@example.com\"},\"lines\":[");
        for (var i = 0; json.Length < 2000; i++)
        {
            json.Append(i == 0 ? string.Empty : ",")
                .Append("{\"sku\":\"SKU-").Append(1000 + i).Append("\",\"quantity\":").Append(i % 5 + 1)
                .Append(",\"note\":\"Please deliver to the back door, thank you.\"}");
        }

        return Encoding.UTF8.GetBytes(json.Append("]}").ToString());
    }
}
