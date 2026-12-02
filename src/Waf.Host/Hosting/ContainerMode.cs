using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// Container mode (step 77): in a Docker container the loopback admin listener cannot be reached from the host, so with
/// <c>Gateway:Admin:ContainerMode</c> the admin listener binds to all interfaces of the container, to be published as
/// <c>-p 127.0.0.1:8900:8900</c> on the host. Only accepted as the environment variable
/// <c>Gateway__Admin__ContainerMode</c> (the Docker image sets it), never from <c>appsettings.json</c> or the command
/// line, so it cannot be switched on by accident on a normal installation. The Host-header check of the admin listener
/// stays, and first-run setup asks for the token from the log, because the connection is no longer from the machine itself.
/// </summary>
/// <param name="Enabled">The admin listener binds to all interfaces of the container.</param>
internal sealed record ContainerMode(bool Enabled)
{
    public const string Setting = "Gateway:Admin:ContainerMode";

    /// <summary>The only place the setting is taken from.</summary>
    public const string Variable = "Gateway__Admin__ContainerMode";

    /// <summary>
    /// The setting as configured; off when it is not set.
    /// </summary>
    /// <exception cref="OptionsValidationException">Set somewhere other than the environment variable, or not true/false.</exception>
    public static ContainerMode Resolve(IConfiguration configuration, Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(environment);
        var configured = configuration[Setting];
        if (string.IsNullOrWhiteSpace(configured))
        {
            return new(false); // not set, or cleared with an empty environment variable
        }

        var variable = environment(Variable);
        if (variable is null || !string.Equals(variable.Trim(), configured.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            throw Invalid($"{Setting} can only be set as the environment variable {Variable} (the Docker image does), not in appsettings.json or on the command line.");
        }

        return bool.TryParse(variable.Trim(), out var enabled)
            ? new(enabled)
            : throw Invalid($"{Variable} must be true or false, not '{variable}'.");
    }

    private static OptionsValidationException Invalid(string message) =>
        new("Gateway:Admin", typeof(ContainerMode), [message]);
}
