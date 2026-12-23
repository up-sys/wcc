using System.Security.Authentication;

namespace Wcc.Checks;

internal sealed record CertificateDetails(
    string Issuer, DateTime ExpirationUtc, string Fingerprint, bool UntrustedIssuer);

internal sealed record TlsCheck(
    CertificateDetails? Certificate = null, SslProtocols? Protocol = null, string? Failure = null,
    bool AddressUnavailable = false);

internal sealed record CertificateInfo(Uri Url, TlsCheck Primary, TlsCheck? IPv6, DnssecStatus Dnssec,
    HstsStatus Hsts = HstsStatus.Unknown)
{
    internal CertificateDetails? EarliestCertificate
    {
        get
        {
            var first = Primary.Certificate;
            var second = IPv6?.Certificate;
            return first == null || second?.ExpirationUtc < first.ExpirationUtc ? second : first;
        }
    }

    internal DateTime? ExpirationDate => EarliestCertificate?.ExpirationUtc.ToLocalTime();

    internal bool HasFailure =>
        Dnssec == DnssecStatus.Invalid ||
        (Primary.Protocol == null && IPv6?.Protocol == null) ||
        Primary is { Failure: not null, AddressUnavailable: false } ||
        IPv6 is { Failure: not null, AddressUnavailable: false };

    internal int? RemainingDays(DateOnly today) => ExpirationDate is { } date
        ? DateOnly.FromDateTime(date).DayNumber - today.DayNumber
        : null;

    /// <summary>
    /// Unlike the display filter, a missing limit or expiration date never matches.
    /// </summary>
    internal bool ExpiresWithin(DateOnly today, int? limit) => RemainingDays(today) <= limit;

    internal bool MatchesExpirationFilter(DateOnly today, int? limit) =>
        limit == null || RemainingDays(today) is not { } days || days <= limit.Value;
}
