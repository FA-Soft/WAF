using Microsoft.Extensions.Options;
using FASoft.Waf.Host.Hosting;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>
/// Step 77: container mode cannot be switched on by appsettings or the command line, only by the environment variable
/// the Docker image sets. (The image itself is tested by deploy/docker/smoke-test.sh: the admin UI on 127.0.0.1 of the
/// host, and closed from outside without container mode.)
/// </summary>
public sealed class ContainerModeTests
{
    [Fact]
    public void The_gateway_refuses_to_start_with_container_mode_on_the_command_line()
    {
        var data = Path.Combine(Path.GetTempPath(), "waf-tests", Guid.NewGuid().ToString("N"));
        try
        {
            var problem = Assert.Throws<OptionsValidationException>(() => GatewayApplication.Build(
            [
                $"--Gateway:Storage:DataDirectory={data}",
                "--Gateway:Endpoints:PublicBindAddress=127.0.0.1",
                "--Gateway:Admin:ContainerMode=true",
            ]));

            Assert.Contains("Gateway__Admin__ContainerMode", problem.Message, StringComparison.Ordinal);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); // the configuration was stored before the check
            try
            {
                Directory.Delete(data, recursive: true);
            }
            catch (IOException)
            {
                // a temporary folder; left for the OS to clean up
            }
        }
    }
}
