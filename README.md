# Website Certificate Checker

Building from source requires the .NET 11 SDK (11.0.100 or later).

```cli
$ wcc example.com https://example.net:8443
https://example.com           Expiration date: 2027-02-01  Remaining days: 46  Issuer: Example CA  IPv4 TLS 1.3          IPv6 No address for this IP family  DNSSEC valid
https://example.net:8443      Expiration date: N/A                                               IPv4 Connection refused  IPv6 Connection refused          DNSSEC unknown
```

```cli
$ wcc --help
Description:
  Website Certificate Checker

Usage:
  wcc [<urls>...] [options]

Arguments:
  <urls>

Options:
  -f, --file <file>                      Get URLs from file
  -t, --elapsed-time                     Show elapsed time
  -d, --remaining-days <remaining-days>  Show certificates expiring within this many calendar days
  -?, -h, --help                         Show help and usage information
  --version                              Show version information
```

Pass hostnames, IP addresses, or HTTP(S) URLs, with an optional port.
A bare host or an `http://` URL is checked using TLS. An explicit port is
preserved. With `--file`, use one target per line. Blank lines are ignored, and
an invalid entry reports its line number on standard error.

`--remaining-days` compares the displayed number of local calendar days to
the threshold, inclusively. For example, `-d 0` includes certificates that
expire today and already expired certificates. Checks that could not obtain a
certificate stay visible with their diagnostic and `Expiration date: N/A`.

When an active network interface has a usable IPv6 address, wcc checks IPv4 and
IPv6 separately. A successful check shows the negotiated SSL/TLS version.
SSL and TLS 1.1 or earlier are red, TLS 1.2 is yellow, and TLS 1.3 is green.
Failed checks show a reason such as `No address for this IP family`,
`Connection refused`, `Hostname mismatch`, or `Expired certificate`.

On macOS, wcc enables the Network.framework TLS backend introduced in .NET 10 at startup,
before any certificate or DNSSEC checks:

```csharp
AppContext.SetSwitch("System.Net.Security.UseNetworkFramework", true);
```

This enables client-side TLS 1.3 for both `SslStream` and `HttpClient`.
Network.framework supports TLS 1.2 and TLS 1.3 only; a server that supports only
TLS 1.1 or earlier may therefore show a handshake failure on macOS. The switch is enabled only
on macOS; Windows and Linux keep their platform defaults. See the
[.NET 10 TLS documentation](https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries#tls-13-for-macos-client).

Certificates are compared by SHA-256 fingerprint. The `Certificates differ`
warning appears when both IP families present different certificates. The
expiration date and issuer both come from the certificate with the earliest
expiry. If that certificate has an untrusted issuer, the issuer is marked
`NOT TRUSTED`. Each connection reports its own validation errors, and wcc
retains the presented certificate details while rejecting a failed handshake.
Trust is determined using the host system's certificate trust store.

Each connection has a 10-second deadline covering DNS, TCP, and the TLS
handshake. IPv6 availability is detected once per run from local interfaces.
When IPv6 splitting is disabled, wcc shows a single TLS result.

DNSSEC status is shown in the last aligned column. Both the text and
color indicate the result:

| Color | Display | Meaning |
| --- | --- | --- |
| Green | `DNSSEC valid` | DNSSEC validation succeeded. |
| Gray | `DNSSEC unsigned` | Answers have no authenticated chain of trust. |
| Red | `DNSSEC invalid` | The resolver reported an explicit DNSSEC validation error. |
| Yellow | `DNSSEC unknown` | Validation could not be determined. |

An unsigned result can also mean a signed zone without a secure delegation,
rather than no signatures.

wcc sends A and AAAA queries for each hostname to [Google Public DNS over
HTTPS](https://developers.google.com/speed/public-dns/docs/doh/json), with DNSSEC
validation enabled and client-subnet sharing disabled. Both responses must be
validated to show green DNSSEC. This checks the public resolver's view, which
may differ from local or private DNS. IP literals, nonexistent names, timeouts,
network failures, and generic DNS failures are reported as unknown. Explicit
DNSSEC errors take priority over unknown results. The check runs alongside TLS
checks with a shared 10-second deadline for both DNS queries, including on
IPv4-only machines.

Run the regression tests locally with `dotnet test`. The tests use local TLS
servers and simulated DNSSEC responses. CI builds the release package for each
supported runtime and runs its executable with `--help` before archiving it.
