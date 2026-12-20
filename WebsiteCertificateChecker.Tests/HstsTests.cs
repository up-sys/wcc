using System.Net;
using Xunit;

namespace WebsiteCertificateChecker.Tests;

public class HstsTests
{
    private static readonly Uri Url = new("https://example.com:8443/path?q=1");

    [Theory]
    [InlineData(null, "Off")]
    [InlineData("max-age=0; preload", "Off")]
    [InlineData("max-age=-1; preload", "Off")]
    [InlineData("max-age=1; max-age=2", "Off")]
    [InlineData("preload; includeSubDomains", "Off")]
    [InlineData("max-age=31536000; includeSubDomains=1", "Off")]
    [InlineData("max-age=31536000; includeSubDomains", "On")]
    [InlineData("max-age=31536000; preload=no", "On")]
    [InlineData("PRELOAD; MAX-AGE = \"31536000\"; custom=\"a;b\"", "Preload")]
    [InlineData("""max-age="3\1"; preload""", "Preload")]
    [InlineData("""max-age="3\a"; preload""", "Off")]
    public async Task ReportsHstsFromTheRequestedUrlsRedirectResponse(string? header, string expected)
    {
        using var client = new HttpClient(new StubHandler(request =>
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal(Url, request.RequestUri);
            var response = new HttpResponseMessage(HttpStatusCode.Redirect);
            response.Headers.Location = new Uri("https://other.example.com");
            if (header != null) response.Headers.TryAddWithoutValidation("Strict-Transport-Security", header);
            return response;
        }));

        var status = await HstsChecker.GetStatusAsync(Url, TestContext.Current.CancellationToken, client);

        Assert.Equal(expected, status.ToString());
    }

    [Fact]
    public async Task ReportsUnknownWhenNoHttpsResponseIsAvailable()
    {
        using var client = new HttpClient(new StubHandler(_ => throw new HttpRequestException()));

        var status = await HstsChecker.GetStatusAsync(Url, TestContext.Current.CancellationToken, client);

        Assert.Equal(HstsStatus.Unknown, status);
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken) => Task.FromResult(respond(request));
    }
}
