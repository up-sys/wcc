using Wcc.Cli;
using Xunit;

namespace Wcc.Tests;

public class CliTests
{
    private static readonly string[] ExpectedHosts = ["example.net", "example.com"];

    [Theory]
    [InlineData(" Example.COM:8443/KeepCase ", "example.com", 8443, "/KeepCase")]
    [InlineData("HTTP://Example.COM:80/KeepCase", "example.com", 80, "/KeepCase")]
    [InlineData("http://example.com", "example.com", 443, "/")]
    [InlineData("https://münich.example", "xn--mnich-kva.example", 443, "/")]
    [InlineData("[::1]:8443", "::1", 8443, "/")]
    [InlineData("localhost", "localhost", 443, "/")]
    [InlineData("example.com/redirect?next=https://example.net", "example.com", 443, "/redirect")]
    public void NormalizesTlsUrls(string input, string host, int port, string path)
    {
        Assert.True(UrlHelper.TryParse(input, out var url));
        Assert.Equal(Uri.UriSchemeHttps, url.Scheme);
        Assert.Equal(host, url.IdnHost);
        Assert.Equal(port, url.Port);
        Assert.Equal(path, url.AbsolutePath);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("file:///tmp/test")]
    [InlineData("ftp://example.com")]
    [InlineData("https:///example.com")]
    [InlineData("https://my host")]
    [InlineData("https://user@example.com")]
    [InlineData("https://example.com:")]
    [InlineData("https://example.com:0")]
    [InlineData("https://example.com:65536")]
    [InlineData(@"example.com\admin")]
    [InlineData("https://exa\tmple.com")]
    [InlineData("https://exa\nmple.com")]
    [InlineData("0.0.0.0")]
    [InlineData("[::]:8443")]
    public void RejectsInvalidTargets(string input)
    {
        Assert.False(UrlHelper.TryParse(input, out _));
    }

    [Theory]
    [InlineData(253, true)]
    [InlineData(254, false)]
    public void LimitsHostNameLength(int length, bool accepted)
    {
        var labels = string.Concat(Enumerable.Repeat(new string('a', 49) + ".", 5));
        var host = labels + new string('b', length - labels.Length);

        Assert.Equal(accepted, UrlHelper.TryParse(host, out _));
        Assert.Equal(accepted, UrlHelper.TryParse(host + ".", out _));
    }

    [Fact]
    public void AcceptsLeadingIPv6TargetsInBrackets()
    {
        using var error = new StringWriter();

        var exitCode = AppConfig.Parse(["[2001:db8::1]", "[2001:db8::2]", "example.com"], error, out var config);

        Assert.Equal(0, exitCode);
        Assert.Empty(error.ToString());
        Assert.Equal(["2001:db8::1", "2001:db8::2", "example.com"], config!.Urls.Select(url => url.IdnHost));
    }

    [Fact]
    public void FileTargetsUseTheSameParserAndKeepPathCase()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllLines(path, [" ", " HTTP://Example.com:8443/KeepCase "]);
            using var error = new StringWriter();
            Assert.Equal(0, AppConfig.Parse(["--file", path], error, out var config));
            var url = Assert.Single(config!.Urls);
            Assert.False(config.FailOnError);
            Assert.Equal("/KeepCase", url.AbsolutePath);
            Assert.Equal(8443, url.Port);

            Assert.Equal(0, AppConfig.Parse(["example.net", "--file", path, "--fail-on-error"], error, out config));
            Assert.True(config!.FailOnError);
            Assert.Equal(ExpectedHosts, config.Urls.Select(target => target.IdnHost));

            Assert.Equal(1, AppConfig.Parse(["file:///tmp/invalid", "--file", path], error, out config));
            Assert.Null(config);
            Assert.Contains("Invalid URL in argument 1", error.ToString());

            File.AppendAllLines(path, ["ftp://invalid.example"]);
            Assert.Equal(1, AppConfig.Parse(["--file", path], error, out config));
            Assert.Null(config);
            Assert.Contains("line 3", error.ToString());
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void RangeOfInt32IsAcceptedButLargerValuesFailParsing()
    {
        using var error = new StringWriter();
        Assert.Equal(0, AppConfig.Parse(["localhost", "-d", "2147483647"], error, out var config));
        Assert.Equal(int.MaxValue, config!.ShowRemainingDays);
        Assert.NotEqual(0, AppConfig.Parse(["localhost", "-d", "2147483648"], error, out config));
        Assert.Null(config);
        Assert.NotEmpty(error.ToString());
    }

    [Theory]
    [InlineData(false, "Nothing to do.")]
    [InlineData(true, "No valid URL found.")]
    public void ReportsWhyNoTargetsWereProvided(bool hasOptions, string expectedMessage)
    {
        using var error = new StringWriter();

        Assert.Equal(1, AppConfig.Parse(hasOptions ? ["--elapsed-time"] : [], error, out var config));

        Assert.Null(config);
        Assert.Contains(expectedMessage, error.ToString());
    }

    [Fact]
    public void ParsesTimeoutAndParallelism()
    {
        using var error = new StringWriter();

        Assert.Equal(0, AppConfig.Parse(
            ["example.com", "--timeout", "30", "--parallelism", "5"], error, out var config));

        Assert.Equal(30, config!.TimeoutSeconds);
        Assert.Equal(5, config.Parallelism);

        Assert.Equal(1, AppConfig.Parse(["example.com", "--timeout", "0"], error, out config));
        Assert.Null(config);
        Assert.Equal(1, AppConfig.Parse(["example.com", "--parallelism", "0"], error, out config));
        Assert.Null(config);
        Assert.NotEmpty(error.ToString());
    }

    [Fact]
    public void RejectsNegativeRemainingDays()
    {
        using var error = new StringWriter();

        Assert.Equal(1, AppConfig.Parse(["example.com", "-d", "-5"], error, out var config));

        Assert.Null(config);
        Assert.Contains("zero or more", error.ToString());
    }

    [Fact]
    public void ParsesFailOnExpiring()
    {
        using var error = new StringWriter();

        Assert.Equal(0, AppConfig.Parse(["example.com"], error, out var config));
        Assert.Null(config!.FailOnExpiringDays);
        Assert.Equal(0, AppConfig.Parse(["example.com", "--fail-on-expiring", "14"], error, out config));
        Assert.Equal(14, config!.FailOnExpiringDays);
        Assert.Null(config.ShowRemainingDays);

        Assert.Equal(1, AppConfig.Parse(["example.com", "--fail-on-expiring", "-1"], error, out config));
        Assert.Null(config);
        Assert.Contains("--fail-on-expiring must be zero or more", error.ToString());
    }

    [Fact]
    public void DuplicateTargetsAreCheckedOnce()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllLines(path, ["EXAMPLE.com"]);
            using var error = new StringWriter();

            Assert.Equal(0, AppConfig.Parse(
                ["example.com", "--file", path, "https://example.com:443/", "example.com/other"], error, out var config));

            Assert.Equal(["https://example.com", "https://example.com/other"],
                config!.Urls.Select(url => url.OriginalString));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ReportsMissingUrlFile()
    {
        var path = Path.Combine(Path.GetTempPath(), $"wcc-{Guid.NewGuid():N}.txt");
        using var error = new StringWriter();

        Assert.Equal(1, AppConfig.Parse(["--file", path], error, out var config));

        Assert.Null(config);
        Assert.Contains("URL file not found", error.ToString());
        Assert.Contains(path, error.ToString());
    }
}
