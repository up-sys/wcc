# Web Check CLI (wcc)

`wcc` is a command-line tool that shows when a website's HTTPS certificate
expires, how many days are left, and who issued it. It also shows the TLS
version, DNSSEC status, and whether the website tells browsers to use HTTPS
through HTTP Strict Transport Security (HSTS). You can check one site or a
list of sites in a single run.

## Examples

```sh
# Check one website
wcc upsys.cz

# Read targets from a file and show certificates expiring within 14 days
wcc -f sites.txt -d 14

# Return an error code on connection problems or invalid DNSSEC
wcc -f sites.txt --fail-on-error

# Monitoring: also return an error code when a certificate expires within 14 days
wcc -f sites.txt --fail-on-error --fail-on-expiring 14
```

You can enter a hostname, an IP address, or a full URL, with an optional port
such as `https://example.com:8443`. Checks use HTTPS even if you enter
`http://` or leave out the scheme.

Press Ctrl+C during a run to cancel ongoing checks and exit with code 130.

## Options

| Option | What it does |
| --- | --- |
| `-f`, `--file <file>` | Adds targets from a file to any you enter on the command line. Use one target per line. Blank lines are ignored. |
| `-t`, `--elapsed-time` | Shows how long the checks took. |
| `-d`, `--remaining-days <days>` | Shows certificates with that many calendar days left or fewer. Use `-d 0` for certificates expiring today or already expired. Results with no expiration date stay visible. |
| `--fail-on-error` | Exits with code 1 on a DNS lookup, connection, or TLS check failure, or if DNSSEC is invalid. Only a missing address for one IP version is tolerated, and then the other version must pass its TLS check. A connection failure on one IP version, such as an IPv6 timeout while IPv4 succeeds, still fails the run. Failed checks stay visible when filtering by expiration. |
| `--fail-on-expiring <days>` | Exits with code 1 if a certificate has that many calendar days left or fewer, or has already expired. Such certificates stay visible when filtering by expiration. A result with no expiration date does not count, so add `--fail-on-error` to catch sites that could not be checked. |
| `--timeout <seconds>` | Seconds to wait for each DNS, TLS and HTTPS check. Defaults to 10. |
| `--parallelism <count>` | Maximum number of targets checked at the same time. Defaults to 20. |
| `-?`, `-h`, `--help` | Shows command help. |
| `--version` | Shows the installed version of `wcc`. |

## Reading the results

This example checks seven domains and shows how long the checks took.

```cli
$ wcc google.com apple.com amazon.com cloudflare.com upsys.cz facebook.com x.com -t
https://amazon.com      Expiration date: 2027-04-06  Remaining days: 109  Issuer: DigiCert Inc           IPv4 TLS 1.3  IPv6 No address  DNSSEC unsigned  HSTS off
https://google.com      Expiration date: 2027-02-22  Remaining days: 66   Issuer: Google Trust Services  IPv4 TLS 1.3  IPv6 TLS 1.3     DNSSEC unsigned  HSTS off
https://x.com           Expiration date: 2027-02-11  Remaining days: 55   Issuer: Let's Encrypt          IPv4 TLS 1.3  IPv6 No address  DNSSEC unsigned  HSTS on
https://apple.com       Expiration date: 2027-02-09  Remaining days: 53   Issuer: Apple Inc.             IPv4 TLS 1.3  IPv6 TLS 1.3     DNSSEC unsigned  HSTS off
https://cloudflare.com  Expiration date: 2027-02-02  Remaining days: 46   Issuer: Google Trust Services  IPv4 TLS 1.3  IPv6 TLS 1.3     DNSSEC valid     HSTS on
https://upsys.cz        Expiration date: 2027-01-28  Remaining days: 41   Issuer: Let's Encrypt          IPv4 TLS 1.3  IPv6 TLS 1.3     DNSSEC valid     HSTS off
https://facebook.com    Expiration date: 2026-12-26  Remaining days: 8    Issuer: DigiCert Inc           IPv4 TLS 1.3  IPv6 TLS 1.3     DNSSEC unsigned  HSTS preload
Time elapsed: 0s 547ms
```

### Certificate and TLS

| Field or status | Meaning | Color |
| --- | --- | --- |
| `Expiration date` and `Remaining days` | The certificate's expiration date and the number of local calendar days left. `N/A` means no expiration date is available. | Green for 14 days or more, yellow for 7–13 days, red for fewer than 7 days or `N/A` |
| `Issuer` | The organization that issued the certificate. `NOT TRUSTED` means your system does not trust the issuer. | Red for `NOT TRUSTED` |
| `TLS 1.3`, `TLS 1.2`, `TLS 1.1` or older | The protocol version used for the connection. | Green for TLS 1.3, yellow for TLS 1.2, red for TLS 1.1 and older, including SSL |
| `No address`, `Expired certificate`, `Hostname mismatch`, etc. | The reason a connection could not complete its TLS check. | Red |
| `Certificates differ` | IPv4 and IPv6 presented different certificates. The expiration date and issuer shown come from the certificate that expires first. | Red |

When your machine can reach the internet over both IPv4 and IPv6, `wcc` shows
separate results for each. Otherwise it shows a single TLS result. A local-only
IPv6 address (`fc00::/7`), which VPNs and Docker often assign, does not count as
IPv6 access.

Sites that require TLS 1.1 or older are reported when the operating system
allows offering deprecated protocols. Where the system forbids them, such
sites appear as a failed TLS check instead.

### DNSSEC and HSTS

| Status | Meaning | Color |
| --- | --- | --- |
| `DNSSEC valid` | The DNS answers passed DNSSEC validation. | Green |
| `DNSSEC unsigned` | The DNS answers could not be authenticated through a signed chain. | Gray |
| `DNSSEC invalid` | The DNS resolver reported a DNSSEC validation error. | Red |
| `DNSSEC unknown` | The DNSSEC status could not be determined. | Yellow |
| `HSTS on` | The HTTPS response tells browsers to use HTTPS for future visits. | Green |
| `HSTS off` | The HSTS header is missing, invalid, or explicitly turns HSTS off. | Red |
| `HSTS preload` | HSTS is on and the response includes the `preload` directive. Browsers maintain their own preload lists. | Green |
| `HSTS unknown` | The HTTPS response could not be obtained. | Yellow |

DNSSEC status comes from Google Public DNS (`dns.google`), queried over
HTTPS for the A and AAAA records of each hostname. The tool trusts the
resolver's validation result and sends no client subnet information.

## License

`wcc` is licensed under the [MIT License](LICENSE).
