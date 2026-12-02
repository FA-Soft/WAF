using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using FASoft.Waf.Host.Hosting;

namespace FASoft.Waf.UnitTests.Hosting;

/// <summary>Step 77: container mode is only taken from the environment variable the Docker image sets.</summary>
public sealed class ContainerModeTests
{
    private static IConfiguration Configuration(string? value) =>
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { [ContainerMode.Setting] = value }).Build();

    private static Func<string, string?> Environment(string? value) =>
        name => name == ContainerMode.Variable ? value : null;

    [Fact]
    public void Off_when_not_set_or_cleared()
    {
        Assert.False(ContainerMode.Resolve(new ConfigurationBuilder().Build(), Environment(null)).Enabled);
        Assert.False(ContainerMode.Resolve(Configuration(""), Environment("")).Enabled);
    }

    [Theory]
    [InlineData("true", true)]
    [InlineData("True", true)]
    [InlineData("false", false)]
    public void Taken_from_the_environment_variable(string value, bool enabled) =>
        Assert.Equal(enabled, ContainerMode.Resolve(Configuration(value), Environment(value)).Enabled);

    [Fact]
    public void Refused_from_appsettings_or_the_command_line()
    {
        var problem = Assert.Throws<OptionsValidationException>(() => ContainerMode.Resolve(Configuration("true"), Environment(null)));
        Assert.Contains("can only be set as the environment variable Gateway__Admin__ContainerMode", problem.Message, StringComparison.Ordinal);

        // The environment variable says off, the command line on: the variable decides, so this is refused too.
        Assert.Throws<OptionsValidationException>(() => ContainerMode.Resolve(Configuration("true"), Environment("false")));
    }

    [Fact]
    public void Only_true_or_false()
    {
        var problem = Assert.Throws<OptionsValidationException>(() => ContainerMode.Resolve(Configuration("yes"), Environment("yes")));
        Assert.Contains("must be true or false", problem.Message, StringComparison.Ordinal);
    }
}
