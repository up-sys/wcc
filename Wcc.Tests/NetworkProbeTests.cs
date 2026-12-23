using System.Net;
using Wcc.Checks;
using Xunit;

namespace Wcc.Tests;

public class NetworkProbeTests
{
    [Theory]
    [InlineData("2a02:830a::1", true)]
    [InlineData("fd00::1", false)]
    [InlineData("fc00::1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("::1", false)]
    [InlineData("::", false)]
    [InlineData("192.168.1.10", true)]
    [InlineData("203.0.113.5", true)]
    [InlineData("169.254.1.1", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("0.0.0.0", false)]
    public void AcceptsOnlySourceAddressesThatCanReachTheInternet(string address, bool usable)
    {
        Assert.Equal(usable, NetworkProbe.IsUsableSource(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public void RejectsARouteThatStaysOnTheLocalMachine(string destination)
    {
        Assert.False(NetworkProbe.HasUsableRoute(IPAddress.Parse(destination)));
    }
}
