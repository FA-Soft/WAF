using System.Text.Json;
using System.Text.Json.Serialization;

namespace FASoft.Waf.Data;

/// <summary>The role of a gateway in a high-availability pair (step 74).</summary>
[JsonConverter(typeof(JsonStringEnumConverter<HaRole>))]
public enum HaRole
{
    /// <summary>Not paired: a gateway on its own.</summary>
    Alone,

    /// <summary>The primary: configuration changes are made here and sent to the standby.</summary>
    Primary,

    /// <summary>The standby: follows the primary's configuration; its own configuration is read-only.</summary>
    Standby,
}

/// <summary>The other gateway of the pair.</summary>
/// <param name="Name">Its name (its machine name, as it reported it).</param>
/// <param name="Url">Its replication address, e.g. <c>https://10.0.0.6:8901</c>.</param>
/// <param name="Thumbprint">SHA-256 of its certificate (hex): the only certificate accepted from it.</param>
public sealed record HaPeer(string Name, string Url, string Thumbprint);

/// <summary>
/// The high-availability state of this gateway (step 74), in <c>ha.json</c> in the data folder: machine-local, never part
/// of configuration versions, exports or backups. Written by the gateway and by <c>wafctl ha promote</c>; the gateway
/// reads it again when it changes.
/// </summary>
public sealed record HaState
{
    public const string FileName = "ha.json";

    public HaRole Role { get; init; } = HaRole.Alone;

    /// <summary>This gateway's own certificate for the replication channel: a PKCS#12 file protected with its Data Protection keys (base64).</summary>
    public string? ProtectedCertificate { get; init; }

    /// <summary>The paired gateway; null when not paired.</summary>
    public HaPeer? Peer { get; init; }

    /// <summary>When this gateway became the primary (pairing or promotion): the later one wins when both act as primary.</summary>
    public DateTimeOffset? PrimarySince { get; init; }

    /// <summary>Standby: the primary's configuration version that runs here.</summary>
    public long? PrimaryVersion { get; init; }

    /// <summary>Standby: the last audit entry of the primary that was copied here.</summary>
    public long AuditCursor { get; init; }

    /// <summary>Standby: the hash of the certificates, accounts and settings last copied from the primary (step 74, part 2).</summary>
    public string? SecretsHash { get; init; }

    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    /// <summary>The state in <paramref name="dataDirectory"/>; the default (not paired) when there is none.</summary>
    /// <exception cref="InvalidDataException">The file exists but cannot be read.</exception>
    public static HaState Read(string dataDirectory)
    {
        var path = Path.Combine(dataDirectory, FileName);
        if (!File.Exists(path))
        {
            return new HaState();
        }

        try
        {
            return JsonSerializer.Deserialize<HaState>(File.ReadAllText(path), Options) ?? new HaState();
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"{path} cannot be read: {ex.Message}", ex);
        }
    }

    /// <summary>When the file was last written; null when there is none.</summary>
    public static DateTime? LastWritten(string dataDirectory)
    {
        var path = Path.Combine(dataDirectory, FileName);
        return File.Exists(path) ? File.GetLastWriteTimeUtc(path) : null;
    }

    /// <summary>Writes the state whole (a new file moved over the old one), readable only by the service account on Linux.</summary>
    public void Write(string dataDirectory)
    {
        Directory.CreateDirectory(dataDirectory);
        var path = Path.Combine(dataDirectory, FileName);
        var temporary = path + ".new";
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using (var file = new FileStream(temporary, options))
        {
            JsonSerializer.Serialize(file, this, Options);
        }

        if (!OperatingSystem.IsWindows() && File.Exists(path))
        {
            // Run as root (sudo wafctl ha promote), a moved file would belong to root and the service could not read it:
            // copied over the existing file, it keeps that file's owner and mode.
            File.Copy(temporary, path, overwrite: true);
            File.Delete(temporary);
        }
        else
        {
            File.Move(temporary, path, overwrite: true);
        }
    }
}
