using FASoft.Waf.Host.Hosting;

namespace FASoft.Waf.UnitTests.Hosting;

public class SystemdSocketActivationTests
{
    [Fact]
    public void The_sockets_are_the_descriptors_from_3_on_when_they_are_meant_for_this_process()
    {
        Assert.Equal([3, 4], SystemdSocketActivation.Descriptors("4242", "2", processId: 4242));
    }

    [Theory]
    [InlineData(null, null)]          // not socket activated
    [InlineData("4241", "2")]         // meant for another process (the parent, a wrapper)
    [InlineData("4242", "0")]
    [InlineData("4242", "-1")]
    [InlineData("4242", "two")]
    [InlineData(" 4242", "2")]
    public void Without_valid_variables_for_this_process_there_are_none(string? listenPid, string? listenFds)
    {
        Assert.Empty(SystemdSocketActivation.Descriptors(listenPid, listenFds, processId: 4242));
    }

    [Fact]
    public void Sockets_are_found_by_port_and_other_descriptors_are_skipped()
    {
        var ports = new Dictionary<int, int?> { [3] = 80, [4] = null, [5] = 443, [6] = 443 };

        var byPort = SystemdSocketActivation.ByPort([3, 4, 5, 6], descriptor => ports[descriptor]);

        Assert.Equal(2, byPort.Count);
        Assert.Equal(3UL, byPort[80]);
        Assert.Equal(5UL, byPort[443]); // the first of two on one port
    }
}
