using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using FASoft.Waf.Core.Net;

namespace FASoft.Waf.Proxy;

/// <summary>What became of an answer to the browser check.</summary>
public enum ChallengeCheck
{
    /// <summary>A correct answer to a valid token of this client: the visitor gets a pass.</summary>
    Passed,

    /// <summary>No token, or one that was not issued by this gateway (changed, garbled, or from another key).</summary>
    Invalid,

    /// <summary>The token was older than <see cref="FASoft.Waf.Core.Configuration.ChallengeSettings.TokenSeconds"/>.</summary>
    Expired,

    /// <summary>The token was issued to another network, browser or site.</summary>
    OtherClient,

    /// <summary>The token was already used for a pass.</summary>
    Reused,

    /// <summary>The answer does not solve the proof-of-work.</summary>
    WrongAnswer,
}

/// <summary>A challenge handed to a browser: the signed token and the nonce its proof-of-work starts from.</summary>
/// <param name="Token">The signed, encrypted token the page posts back.</param>
/// <param name="Nonce">The nonce (hex); the browser looks for a number so that SHA-256("nonce:number") starts with enough zero bits.</param>
public sealed record ChallengeToken(string Token, string Nonce);

/// <summary>
/// The browser check's tokens and passes (step 71). Both are signed and encrypted with a Data Protection key of the
/// gateway, carry their own expiry and are bound to the client's network (IPv4 /24, IPv6 /64), a hash of its User-Agent
/// and the site's host name, so a copied cookie does not work from another network, browser or site. Nothing is read
/// from or written to a database: a pass is checked in memory.
/// </summary>
public sealed class ChallengePasses
{
    /// <summary>The pass cookie; never forwarded to a backend.</summary>
    public const string CookieName = "__waf_pass";

    /// <summary>The Data Protection purpose of tokens and passes.</summary>
    public const string Purpose = "FASoft.Waf.Challenge.v1";

    /// <summary>Most valid passes remembered (to skip decrypting the same cookie on every request).</summary>
    public const int MaxCachedPasses = 50_000;

    /// <summary>Most used tokens remembered until they expire; past that, no new passes are given until some expire.</summary>
    public const int MaxUsedTokens = 200_000;

    private const byte TokenKind = 1;
    private const byte PassKind = 2;
    private const byte Version = 1;

    private readonly IDataProtector _protector;
    private readonly TimeProvider _time;
    private readonly ConcurrentDictionary<string, long> _usedNonces = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Claims> _validPasses = new(StringComparer.Ordinal);

    public ChallengePasses(IDataProtectionProvider protection, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(protection);
        _protector = protection.CreateProtector(Purpose);
        _time = time ?? throw new ArgumentNullException(nameof(time));
    }

    /// <summary>A new challenge for the client of <paramref name="context"/>, valid for a few minutes.</summary>
    public ChallengeToken Issue(HttpContext context, int difficulty, string returnPath)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(returnPath);
        var nonce = RandomNumberGenerator.GetBytes(16);
        var claims = ClaimsOf(context, _time.GetUtcNow().AddSeconds(Core.Configuration.ChallengeSettings.TokenSeconds));
        var token = Protect(TokenKind, claims, writer =>
        {
            writer.Write(nonce);
            writer.Write((byte)difficulty);
            writer.Write(returnPath);
        });
        return new ChallengeToken(token, Convert.ToHexStringLower(nonce));
    }

    /// <summary>
    /// Checks the answer <paramref name="answer"/> to <paramref name="token"/>; <paramref name="returnPath"/> is where the
    /// visitor wanted to go (when the token could be read). A token gives at most one pass.
    /// </summary>
    public ChallengeCheck Verify(HttpContext context, string? token, string? answer, out string? returnPath)
    {
        ArgumentNullException.ThrowIfNull(context);
        returnPath = null;
        if (!TryUnprotect(token, TokenKind, out var claims, out var rest))
        {
            return ChallengeCheck.Invalid;
        }

        byte[] nonce;
        int difficulty;
        try
        {
            nonce = rest.ReadBytes(16);
            difficulty = rest.ReadByte();
            returnPath = rest.ReadString();
        }
        catch (EndOfStreamException)
        {
            return ChallengeCheck.Invalid;
        }

        var now = _time.GetUtcNow();
        if (now.UtcTicks > claims.ExpiresTicks)
        {
            return ChallengeCheck.Expired;
        }

        if (!claims.SameClient(ClaimsOf(context, now)))
        {
            return ChallengeCheck.OtherClient;
        }

        var nonceText = Convert.ToHexStringLower(nonce);
        if (!IsSolution(nonceText, answer, difficulty))
        {
            return ChallengeCheck.WrongAnswer;
        }

        PruneUsed(now.UtcTicks);
        if (_usedNonces.Count >= MaxUsedTokens || !_usedNonces.TryAdd(nonceText, claims.ExpiresTicks))
        {
            return ChallengeCheck.Reused;
        }

        return ChallengeCheck.Passed;
    }

    /// <summary>A pass for the client of <paramref name="context"/>, valid for <paramref name="validFor"/>.</summary>
    public string CreatePass(HttpContext context, TimeSpan validFor)
    {
        ArgumentNullException.ThrowIfNull(context);
        return Protect(PassKind, ClaimsOf(context, _time.GetUtcNow().Add(validFor)), _ => { });
    }

    /// <summary>True when the request carries a pass of this client that has not expired.</summary>
    public bool HasValidPass(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!context.Request.Cookies.TryGetValue(CookieName, out var cookie) || string.IsNullOrEmpty(cookie) || cookie.Length > 1024)
        {
            return false;
        }

        var now = _time.GetUtcNow();
        if (!_validPasses.TryGetValue(cookie, out var claims))
        {
            if (!TryUnprotect(cookie, PassKind, out claims, out _))
            {
                return false;
            }

            if (_validPasses.Count >= MaxCachedPasses)
            {
                _validPasses.Clear();
            }

            _validPasses[cookie] = claims;
        }

        if (now.UtcTicks > claims.ExpiresTicks)
        {
            _validPasses.TryRemove(cookie, out _);
            return false;
        }

        return claims.SameClient(ClaimsOf(context, now));
    }

    /// <summary>
    /// True when SHA-256 of "<paramref name="nonce"/>:<paramref name="answer"/>" starts with <paramref name="difficulty"/>
    /// zero bits; the answer is a decimal number of at most 10 digits.
    /// </summary>
    public static bool IsSolution(string nonce, string? answer, int difficulty)
    {
        ArgumentNullException.ThrowIfNull(nonce);
        if (string.IsNullOrEmpty(answer) || answer.Length > 10 || !answer.All(char.IsAsciiDigit) || difficulty is < 1 or > 32)
        {
            return false;
        }

        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(Encoding.ASCII.GetBytes(nonce + ":" + answer), hash);
        var first = BinaryPrimitives.ReadUInt32BigEndian(hash);
        return difficulty == 32 ? first == 0 : first >> (32 - difficulty) == 0;
    }

    /// <summary>The network of <paramref name="address"/>: its IPv4 /24 or IPv6 /64, as 16 bytes.</summary>
    internal static byte[] NetworkOf(IPAddress address)
    {
        var normalized = ClientIpResolver.Normalize(address);
        var bytes = new byte[16];
        if (normalized.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            normalized.GetAddressBytes().AsSpan(0, 3).CopyTo(bytes.AsSpan(12)); // /24
            bytes[10] = bytes[11] = 0xff;
        }
        else
        {
            normalized.GetAddressBytes().AsSpan(0, 8).CopyTo(bytes); // /64
        }

        return bytes;
    }

    private static Claims ClaimsOf(HttpContext context, DateTimeOffset expires)
    {
        var agent = SHA256.HashData(Encoding.UTF8.GetBytes(context.Request.Headers.UserAgent.ToString()));
        return new Claims(
            expires.UtcTicks,
            NetworkOf(context.Connection.RemoteIpAddress ?? IPAddress.None),
            agent[..16],
            context.Request.Host.Host.ToLowerInvariant());
    }

    private string Protect(byte kind, Claims claims, Action<BinaryWriter> writeRest)
    {
        using var stream = new MemoryStream();
        using (var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true))
        {
            writer.Write(Version);
            writer.Write(kind);
            writer.Write(claims.ExpiresTicks);
            writer.Write(claims.Network);
            writer.Write(claims.Agent);
            writer.Write(claims.Host);
            writeRest(writer);
        }

        return WebEncoders.Base64UrlEncode(_protector.Protect(stream.ToArray()));
    }

    private bool TryUnprotect(string? text, byte kind, out Claims claims, out BinaryReader rest)
    {
        claims = default;
        rest = null!;
        if (string.IsNullOrEmpty(text) || text.Length > 4096)
        {
            return false;
        }

        try
        {
            var payload = _protector.Unprotect(WebEncoders.Base64UrlDecode(text));
            var reader = new BinaryReader(new MemoryStream(payload), Encoding.UTF8);
            if (reader.ReadByte() != Version || reader.ReadByte() != kind)
            {
                return false;
            }

            claims = new Claims(reader.ReadInt64(), reader.ReadBytes(16), reader.ReadBytes(16), reader.ReadString());
            rest = reader;
            return claims.Network.Length == 16 && claims.Agent.Length == 16;
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or EndOfStreamException or IOException)
        {
            return false;
        }
    }

    private void PruneUsed(long now)
    {
        if (_usedNonces.Count < MaxUsedTokens / 2)
        {
            return;
        }

        foreach (var (nonce, expires) in _usedNonces)
        {
            if (expires < now)
            {
                _usedNonces.TryRemove(nonce, out _);
            }
        }
    }

    /// <summary>What a token or pass is bound to.</summary>
    private readonly record struct Claims(long ExpiresTicks, byte[] Network, byte[] Agent, string Host)
    {
        public bool SameClient(Claims other) =>
            CryptographicOperations.FixedTimeEquals(Network, other.Network)
            && CryptographicOperations.FixedTimeEquals(Agent, other.Agent)
            && string.Equals(Host, other.Host, StringComparison.Ordinal);
    }
}
