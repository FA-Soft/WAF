using System.Net;

namespace FASoft.Waf.Engine;

/// <summary>
/// Where a client address is: from a location service (ip2location.io) or, for the country only, from the offline
/// country file. Every part can be unknown (null).
/// </summary>
/// <param name="CountryCode">ISO 3166-1 alpha-2 code, upper case (for example <c>BE</c>).</param>
/// <param name="CountryName">The country's name as the service gives it (English).</param>
/// <param name="Region">Region or province, for example <c>Flanders</c>.</param>
/// <param name="City">City.</param>
/// <param name="Latitude">Latitude in degrees.</param>
/// <param name="Longitude">Longitude in degrees.</param>
/// <param name="ZipCode">Postal code.</param>
/// <param name="TimeZone">Offset from UTC as the service gives it, for example <c>+01:00</c>.</param>
/// <param name="Asn">Autonomous system number of the network.</param>
/// <param name="AsName">Name of that network, for example a provider.</param>
/// <param name="IsProxy">True when the address is known as a proxy, VPN or anonymizer.</param>
/// <param name="IsLocal">True for a local or special network address (never looked up; see <c>LocalAddress</c>).</param>
/// <param name="LookedUpAt">When the location service answered; null when it comes from the country file or is local.</param>
public sealed record ClientLocation(
    string? CountryCode,
    string? CountryName = null,
    string? Region = null,
    string? City = null,
    double? Latitude = null,
    double? Longitude = null,
    string? ZipCode = null,
    string? TimeZone = null,
    long? Asn = null,
    string? AsName = null,
    bool IsProxy = false,
    bool IsLocal = false,
    DateTimeOffset? LookedUpAt = null)
{
    /// <summary>A local or special network address: no country, region or network.</summary>
    public static ClientLocation Local { get; } = new(null, IsLocal: true);
}

/// <summary>
/// The locations of client addresses for the request path: answered from memory, never waiting for a lookup.
/// </summary>
public interface IClientLocations
{
    /// <summary>
    /// The location of <paramref name="address"/> when known: <see cref="ClientLocation.Local"/> for a local address,
    /// a looked-up location, or a country from the offline file; null when nothing is known (yet).
    /// </summary>
    ClientLocation? Find(IPAddress address);

    /// <summary>
    /// A request came from <paramref name="address"/>: queues it for a lookup when its location is not known or
    /// older than a month. Returns at once; never throws.
    /// </summary>
    void Observe(IPAddress address);
}

/// <summary>No locations (tests, or before the gateway starts its location service).</summary>
public sealed class NoClientLocations : IClientLocations
{
    public static NoClientLocations Instance { get; } = new();

    public ClientLocation? Find(IPAddress address) => null;

    public void Observe(IPAddress address)
    {
    }
}
