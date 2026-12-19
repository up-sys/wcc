using System.Net;
using Xunit;

namespace WebsiteCertificateChecker.Tests;

public class DnssecTests
{
    [Theory]
    [InlineData(DnssecStatus.Valid,
        """{"Status":0,"AD":true,"CD":false,"TC":false}""",
        """{"Status":0,"AD":true,"CD":false,"TC":false,"Authority":[]}""")]
    [InlineData(DnssecStatus.Unsigned,
        """{"Status":0,"AD":false,"CD":false,"TC":false}""",
        """{"Status":0,"AD":true,"CD":false,"TC":false}""")]
    [InlineData(DnssecStatus.Unknown,
        """{"Status":2,"AD":false,"CD":false,"TC":false}""",
        """{"Status":0,"AD":true,"CD":false,"TC":false}""")]
    [InlineData(DnssecStatus.Invalid,
        """{"Status":2,"AD":false,"CD":false,"TC":false,"extended_dns_errors":[{"info_code":7}]}""",
        """{"Status":2,"AD":false,"CD":false,"TC":false}""")]
    [InlineData(DnssecStatus.Unknown,
        """{"Status":0,"AD":true,"CD":false,"TC":true}""",
        """{"Status":0,"AD":true,"CD":false,"TC":false}""")]
    [InlineData(DnssecStatus.Unknown,
        """{"Status":2,"AD":false,"CD":false,"TC":false,"extended_dns_errors":[{"info_code":1}]}""",
        "invalid JSON")]
    internal async Task CombinesResolverResponses(DnssecStatus expected, string ipv4Response, string ipv6Response)
    {
        using var client = new HttpClient(new StubResolver(ipv4Response, ipv6Response));
        var status = await DnssecChecker.GetStatusAsync("example.com", client, TestContext.Current.CancellationToken);
        Assert.Equal(expected, status);
    }
    private sealed class StubResolver(string ipv4Response, string ipv6Response) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            var query = request.RequestUri!.Query;
            var payload = query.Contains("&type=AAAA&", StringComparison.Ordinal) ? ipv6Response : ipv4Response;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(payload) });
        }
    }
}
