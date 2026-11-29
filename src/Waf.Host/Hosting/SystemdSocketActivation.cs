using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// The listening sockets systemd hands over with socket activation (<c>wafgateway.socket</c>): systemd opens the
/// public ports and keeps them open while the service restarts, so during an upgrade connections wait in the kernel's
/// queue instead of being refused. Without socket activation (Windows, tests, a manual start) there are none and the
/// gateway opens its ports itself.
/// </summary>
/// <remarks>
/// The protocol (sd_listen_fds): <c>LISTEN_PID</c> is this process, <c>LISTEN_FDS</c> the number of sockets, which are
/// the file descriptors from 3 on. The variables are removed after reading, so a child process does not take them
/// for its own.
/// </remarks>
internal static class SystemdSocketActivation
{
    /// <summary>The first file descriptor systemd passes (SD_LISTEN_FDS_START).</summary>
    public const int FirstDescriptor = 3;

    /// <summary>
    /// The listening TCP sockets passed to this process, by local port; empty without socket activation. Call once,
    /// before Kestrel starts.
    /// </summary>
    public static IReadOnlyDictionary<int, ulong> TakeListeners()
    {
        if (OperatingSystem.IsWindows())
        {
            return new Dictionary<int, ulong>();
        }

        var descriptors = Descriptors(
            Environment.GetEnvironmentVariable("LISTEN_PID"), Environment.GetEnvironmentVariable("LISTEN_FDS"), Environment.ProcessId);
        Environment.SetEnvironmentVariable("LISTEN_PID", null);
        Environment.SetEnvironmentVariable("LISTEN_FDS", null);
        Environment.SetEnvironmentVariable("LISTEN_FDNAMES", null);
        return ByPort(descriptors, ListeningPort);
    }

    /// <summary>
    /// The passed file descriptors, from the environment: none unless <paramref name="listenPid"/> is this process
    /// and <paramref name="listenFds"/> a positive count.
    /// </summary>
    public static IReadOnlyList<int> Descriptors(string? listenPid, string? listenFds, int processId)
    {
        if (!int.TryParse(listenPid, NumberStyles.None, CultureInfo.InvariantCulture, out var pid) || pid != processId
            || !int.TryParse(listenFds, NumberStyles.None, CultureInfo.InvariantCulture, out var count) || count <= 0)
        {
            return [];
        }

        return [.. Enumerable.Range(FirstDescriptor, count)];
    }

    /// <summary>
    /// The descriptors by the port they listen on (<paramref name="portOf"/>: null for anything that is not a
    /// listening TCP socket, which is skipped). Of two sockets on one port (IPv4 and IPv6 separately) the first counts.
    /// </summary>
    public static IReadOnlyDictionary<int, ulong> ByPort(IEnumerable<int> descriptors, Func<int, int?> portOf)
    {
        ArgumentNullException.ThrowIfNull(descriptors);
        ArgumentNullException.ThrowIfNull(portOf);
        var byPort = new Dictionary<int, ulong>();
        foreach (var descriptor in descriptors)
        {
            if (portOf(descriptor) is { } port)
            {
                byPort.TryAdd(port, (ulong)descriptor);
            }
        }

        return byPort;
    }

    /// <summary>The local port of a listening TCP socket; null for another kind of descriptor.</summary>
    private static int? ListeningPort(int descriptor)
    {
        try
        {
            // Not owned: only looked at here; Kestrel takes it over with ListenHandle.
            using var socket = new Socket(new SafeSocketHandle(descriptor, ownsHandle: false));
            return socket.SocketType == SocketType.Stream && socket.LocalEndPoint is IPEndPoint endpoint ? endpoint.Port : null;
        }
        catch (SocketException)
        {
            return null;
        }
    }
}
