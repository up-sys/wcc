using System.Globalization;
using System.Security.Authentication;

namespace WebsiteCertificateChecker;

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

    internal bool MatchesExpirationFilter(DateOnly today, int? limit) =>
        limit == null || RemainingDays(today) is not { } days || days <= limit.Value;

    private static Text FormatProtocolText(SslProtocols protocol)
    {
        var (version, color) = protocol.ToString() switch
        {
            "Ssl2" => ("SSL 2.0", ConsoleColor.Red),
            "Ssl3" => ("SSL 3.0", ConsoleColor.Red),
            "Tls" => ("TLS 1.0", ConsoleColor.Red),
            "Tls11" => ("TLS 1.1", ConsoleColor.Red),
            "Tls12" => ("TLS 1.2", ConsoleColor.Yellow),
            "Tls13" => ("TLS 1.3", ConsoleColor.Green),
            var other => (other, (ConsoleColor?)null)
        };

        return new Text(version, color);
    }

    private static Text FormatCheck(string label, TlsCheck check)
    {
        if (check.Failure is { } reason) return new Text($"{label} {reason}", ConsoleColor.Red);

        return new Text(label, ConsoleColor.Green) + " " + FormatProtocolText(check.Protocol.GetValueOrDefault());
    }

    internal Row ToRow(DateOnly today)
    {
        var row = new Row();
        row.AddCell(Url.OriginalString);

        var remainingDays = RemainingDays(today);
        var color = remainingDays switch
        {
            null or < 14 => ConsoleColor.Red,
            < 30 => ConsoleColor.Yellow,
            _ => ConsoleColor.Green
        };
        var expiration = ExpirationDate?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "N/A";
        row.AddCell("Expiration date: " + new Text(expiration, color));
        if (remainingDays is { } days)
        {
            row.AddCell("Remaining days: " + new Text(days.ToString(CultureInfo.InvariantCulture), color));
        }
        else
        {
            row.AddEmpty();
        }

        if (EarliestCertificate is { } certificate)
        {
            row.AddCell(certificate.UntrustedIssuer
                ? "Issuer: " + new Text($"NOT TRUSTED {certificate.Issuer}", ConsoleColor.Red)
                : $"Issuer: {certificate.Issuer}");
        }
        else
        {
            row.AddEmpty();
        }

        if (IPv6 == null)
        {
            // The negotiated TLS version already includes the protocol name.
            row.AddCell(Primary.Protocol is { } protocol
                ? FormatProtocolText(protocol)
                : FormatCheck("TLS", Primary));
        }
        else
        {
            row.AddCell(FormatCheck("IPv4", Primary));
            var ipv6 = FormatCheck("IPv6", IPv6);
            if (Primary.Certificate is { } ipv4Certificate && IPv6.Certificate is { } ipv6Certificate &&
                ipv4Certificate.Fingerprint != ipv6Certificate.Fingerprint)
            {
                ipv6 += " " + new Text("Certificates differ", ConsoleColor.Red);
            }

            row.AddCell(ipv6);
        }

        row.AddCell(Dnssec switch
        {
            DnssecStatus.Valid => new Text("DNSSEC valid", ConsoleColor.Green),
            DnssecStatus.Unsigned => new Text("DNSSEC unsigned", ConsoleColor.Gray),
            DnssecStatus.Invalid => new Text("DNSSEC invalid", ConsoleColor.Red),
            _ => new Text("DNSSEC unknown", ConsoleColor.Yellow)
        });

        row.AddCell(Hsts switch
        {
            HstsStatus.On => new Text("HSTS on", ConsoleColor.Green),
            HstsStatus.Off => new Text("HSTS off", ConsoleColor.Red),
            HstsStatus.Preload => new Text("HSTS preload", ConsoleColor.Green),
            _ => new Text("HSTS unknown", ConsoleColor.Yellow)
        });

        return row;
    }
}
