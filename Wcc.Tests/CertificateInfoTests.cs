using System.Security.Authentication;
using Wcc.Checks;
using Xunit;

namespace Wcc.Tests;

public class CertificateInfoTests
{
    private static readonly DateOnly Today = new(2026, 12, 17);
    private static readonly Uri Url = new("https://example.com");

    [Theory]
    [InlineData(-1, 0, true)]
    [InlineData(0, 0, true)]
    [InlineData(1, 0, false)]
    [InlineData(1, 1, true)]
    [InlineData(2, 1, false)]
    [InlineData(2, int.MaxValue, true)]
    [InlineData(-1, int.MinValue, false)]
    public void FiltersByTheSameCalendarDaysThatAreDisplayed(int days, int limit, bool included)
    {
        var info = new CertificateInfo(Url, new TlsCheck(Certificate(days, "Issuer")), null, DnssecStatus.Unknown);

        Assert.Equal(days, info.RemainingDays(Today));
        Assert.Equal(included, info.MatchesExpirationFilter(Today, limit));
    }

    [Theory]
    [InlineData(-1, 0, true)]
    [InlineData(0, 0, true)]
    [InlineData(14, 14, true)]
    [InlineData(15, 14, false)]
    [InlineData(-1, null, false)]
    [InlineData(null, 14, false)]
    public void ExpiresWithinNeedsBothALimitAndAnExpirationDate(int? days, int? limit, bool expected)
    {
        var check = days is { } offset
            ? new TlsCheck(Certificate(offset, "Issuer"))
            : new TlsCheck(Failure: "Connection refused");
        var info = new CertificateInfo(Url, check, null, DnssecStatus.Unknown);

        Assert.Equal(expected, info.ExpiresWithin(Today, limit));
    }

    [Fact]
    public void FailedCheckWithoutCertificateStaysVisible()
    {
        var info = new CertificateInfo(Url, new TlsCheck(Failure: "Connection refused"), null, DnssecStatus.Unknown);

        Assert.Null(info.RemainingDays(Today));
        Assert.True(info.MatchesExpirationFilter(Today, 0));
    }

    [Fact]
    public void ExpirationAndIssuerComeFromTheSameCertificate()
    {
        var earlier = Certificate(1, "IPv6 issuer");
        var later = Certificate(30, "IPv4 issuer") with { UntrustedIssuer = true };
        var info = new CertificateInfo(Url, new TlsCheck(later, Failure: "Untrusted issuer"),
            new TlsCheck(earlier), DnssecStatus.Unknown);

        Assert.Same(earlier, info.EarliestCertificate);
        Assert.Equal(1, info.RemainingDays(Today));
    }

    [Fact]
    public void ReportsFailuresForAutomation()
    {
        var tls = new TlsCheck(Certificate(30, "Issuer"), SslProtocols.Tls12);
        var missing = new TlsCheck(Failure: "No address", AddressUnavailable: true);
        var blocked = new TlsCheck(Failure: "Connection refused");
        var info = new CertificateInfo(Url, tls, missing, DnssecStatus.Unknown);

        Assert.False(info.HasFailure);
        Assert.False((info with { Primary = missing, IPv6 = tls, Dnssec = DnssecStatus.Unsigned }).HasFailure);
        Assert.True((info with { Primary = missing }).HasFailure);
        Assert.True((info with { IPv6 = blocked }).HasFailure);
        Assert.True((info with { Dnssec = DnssecStatus.Invalid }).HasFailure);
    }

    private static CertificateDetails Certificate(int offset, string issuer)
    {
        var expires = Today.AddDays(offset).ToDateTime(new TimeOnly(23, 59), DateTimeKind.Local).ToUniversalTime();
        return new CertificateDetails(issuer, expires, issuer, false);
    }
}
