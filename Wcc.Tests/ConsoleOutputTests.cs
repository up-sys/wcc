using System.Security.Authentication;
using Wcc.Checks;
using Wcc.Output;
using Xunit;

namespace Wcc.Tests;

[CollectionDefinition(nameof(ConsoleOutputTests), DisableParallelization = true)]
public class ConsoleOutputTestGroup;

[Collection(nameof(ConsoleOutputTests))]
public class ConsoleOutputTests
{
    private static readonly DateOnly Today = new(2026, 12, 20);
    private static readonly Uri Url = new("https://example.com");

    [Theory]
    [InlineData("Ssl2", "SSL 2.0")]
    [InlineData("Ssl3", "SSL 3.0")]
    [InlineData("Tls", "TLS 1.0")]
    [InlineData("Tls11", "TLS 1.1")]
    [InlineData("Tls12", "TLS 1.2")]
    [InlineData("Tls13", "TLS 1.3")]
    [InlineData("None", "None")]
    public void ShowsNegotiatedProtocolForSingleAddress(string protocol, string expected)
    {
        var check = new TlsCheck(Protocol: Enum.Parse<SslProtocols>(protocol));
        var info = new CertificateInfo(Url, check, null, DnssecStatus.Valid, HstsStatus.On);

        var output = Render(info);

        Assert.Contains("Expiration date: N/A", output);
        Assert.Contains($"  {expected}  DNSSEC valid  HSTS on", output);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ComparesCertificatesAndDisplaysTheEarlierExpiration(bool differentCertificates)
    {
        var ipv4 = new CertificateDetails("IPv4 CA", Today.AddDays(20).ToDateTime(TimeOnly.MinValue).ToUniversalTime(),
            "fingerprint", false);
        var ipv6 = differentCertificates
            ? new CertificateDetails("IPv6 CA", Today.AddDays(7).ToDateTime(TimeOnly.MinValue).ToUniversalTime(),
                "other fingerprint", false)
            : ipv4;
        var info = new CertificateInfo(Url, new TlsCheck(ipv4, SslProtocols.Tls12), new TlsCheck(ipv6, SslProtocols.Tls13),
            DnssecStatus.Unsigned, HstsStatus.Preload);

        var output = Render(info);

        Assert.Contains(differentCertificates ? "Expiration date: 2026-12-27" : "Expiration date: 2027-01-09", output);
        Assert.Contains(differentCertificates ? "Remaining days: 7  Issuer: IPv6 CA" : "Remaining days: 20  Issuer: IPv4 CA",
            output);
        Assert.Contains("IPv4 TLS 1.2  IPv6 TLS 1.3", output);
        Assert.Equal(differentCertificates, output.Contains("Certificates differ", StringComparison.Ordinal));
        Assert.Contains("DNSSEC unsigned  HSTS preload", output);
    }

    [Theory]
    [InlineData(0, 547, "0s 547ms")]
    [InlineData(65, 0, "65s 0ms")]
    [InlineData(3600, 0, "1h 0m 0s")]
    [InlineData(7325, 250, "2h 2m 5s")]
    public void FormatsElapsedTime(int seconds, int milliseconds, string expected)
    {
        var elapsed = TimeSpan.FromSeconds(seconds).Add(TimeSpan.FromMilliseconds(milliseconds));
        Assert.Equal(expected, ElapsedTime.Format(elapsed));
    }

    [Fact]
    public void AlignsColumnsAcrossWideCharacters()
    {
        var narrow = new CertificateInfo(new Uri("https://narrow.example"),
            new TlsCheck(new CertificateDetails("CA", DateTime.UtcNow.AddDays(30), "f", false)),
            null, DnssecStatus.Valid, HstsStatus.On);
        var wide = new CertificateInfo(new Uri("https://wide.example"),
            new TlsCheck(new CertificateDetails("測試機構", DateTime.UtcNow.AddDays(30), "f", false)),
            null, DnssecStatus.Valid, HstsStatus.On);

        var table = new Table();
        table.AddRow(CertificateConsoleFormatter.ToRow(narrow, Today));
        table.AddRow(CertificateConsoleFormatter.ToRow(wide, Today));
        using var output = new StringWriter();
        var originalOutput = Console.Out;
        string rendered;
        try
        {
            Console.SetOut(output);
            table.Write();
            rendered = output.ToString();
        }
        finally
        {
            Console.SetOut(originalOutput);
        }

        var lines = rendered.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(2, lines.Length);
        // The DNSSEC column must start at the same display column in both rows.
        Assert.Equal(
            DisplayWidth.Of(lines[0][..lines[0].IndexOf("DNSSEC", StringComparison.Ordinal)]),
            DisplayWidth.Of(lines[1][..lines[1].IndexOf("DNSSEC", StringComparison.Ordinal)]));
    }

    private static string Render(CertificateInfo info)
    {
        var table = new Table();
        table.AddRow(CertificateConsoleFormatter.ToRow(info, Today));
        using var output = new StringWriter();
        var originalOutput = Console.Out;
        try
        {
            Console.SetOut(output);
            table.Write();
            return output.ToString();
        }
        finally
        {
            Console.SetOut(originalOutput);
        }
    }
}
