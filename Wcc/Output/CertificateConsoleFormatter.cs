using System.Globalization;
using System.Security.Authentication;
using Wcc.Checks;

namespace Wcc.Output;

internal static class CertificateConsoleFormatter
{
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

    internal static Row ToRow(CertificateInfo info, DateOnly today)
    {
        var row = new Row();
        row.AddCell(info.Url.OriginalString);

        var remainingDays = info.RemainingDays(today);
        var color = remainingDays switch
        {
            null or < 7 => ConsoleColor.Red,
            < 14 => ConsoleColor.Yellow,
            _ => ConsoleColor.Green
        };
        var expiration = info.ExpirationDate?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "N/A";
        row.AddCell("Expiration date: " + new Text(expiration, color));
        if (remainingDays is { } days)
        {
            row.AddCell("Remaining days: " + new Text(days.ToString(CultureInfo.InvariantCulture), color));
        }
        else
        {
            row.AddEmpty();
        }

        if (info.EarliestCertificate is { } certificate)
        {
            row.AddCell(certificate.UntrustedIssuer
                ? "Issuer: " + new Text($"NOT TRUSTED {certificate.Issuer}", ConsoleColor.Red)
                : $"Issuer: {certificate.Issuer}");
        }
        else
        {
            row.AddEmpty();
        }

        AddTlsCells(row, info.Primary, info.IPv6);

        row.AddCell(info.Dnssec switch
        {
            DnssecStatus.Valid => new Text("DNSSEC valid", ConsoleColor.Green),
            DnssecStatus.Unsigned => new Text("DNSSEC unsigned", ConsoleColor.Gray),
            DnssecStatus.Invalid => new Text("DNSSEC invalid", ConsoleColor.Red),
            _ => new Text("DNSSEC unknown", ConsoleColor.Yellow)
        });

        row.AddCell(info.Hsts switch
        {
            HstsStatus.On => new Text("HSTS on", ConsoleColor.Green),
            HstsStatus.Off => new Text("HSTS off", ConsoleColor.Red),
            HstsStatus.Preload => new Text("HSTS preload", ConsoleColor.Green),
            _ => new Text("HSTS unknown", ConsoleColor.Yellow)
        });

        return row;
    }

    private static void AddTlsCells(Row row, TlsCheck primary, TlsCheck? ipv6)
    {
        if (ipv6 == null)
        {
            // The negotiated TLS version already includes the protocol name.
            row.AddCell(primary.Protocol is { } protocol
                ? FormatProtocolText(protocol)
                : FormatCheck("TLS", primary));
            return;
        }

        row.AddCell(FormatCheck("IPv4", primary));
        var ipv6Text = FormatCheck("IPv6", ipv6);
        if (primary.Certificate is { } ipv4Certificate && ipv6.Certificate is { } ipv6Certificate &&
            ipv4Certificate.Fingerprint != ipv6Certificate.Fingerprint)
        {
            ipv6Text += " " + new Text("Certificates differ", ConsoleColor.Red);
        }

        row.AddCell(ipv6Text);
    }
}
