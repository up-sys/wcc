# Website Certificate Checker

Build from source with Rust 1.88 or later using `cargo build --locked --release`.
The executable is `target/release/wcc` on Linux and macOS and
`target\\release\\wcc.exe` on Windows. Linux source builds also require a C
compiler, Make and Perl to build the bundled OpenSSL library.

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
  --fail-on-error                        Exit with a nonzero code on TLS failures or invalid DNSSEC
  -?, -h, --help                         Show help and usage information
  --version                              Show version information
```

Pass hostnames, IP addresses, or HTTP(S) URLs, with an optional port.
A bare host or an `http://` URL is checked using TLS. An explicit port is
preserved. With `--file`, use one target per line. Targets from the file are added to
the command-line targets. Blank lines are ignored, and an invalid file entry reports
its line number on standard error.

`--remaining-days` compares the displayed number of local calendar days to
the threshold, inclusively. For example, `-d 0` includes certificates that
expire today and already expired certificates. Checks that could not obtain a
certificate stay visible with their diagnostic and `Expiration date: N/A`.

The expiration date and remaining days are red below 7 days, yellow from
7 to 13 days, and green from 14 days onward. An unavailable expiration date is red.

Use `--fail-on-error` to return exit code 1 if a target cannot complete TLS on
any IP family, a DNS lookup, connection, or TLS validation fails on either
family, or DNSSEC is reported as invalid. A missing address for one family is allowed when TLS
succeeds on the other. DNSSEC `unsigned` and `unknown` are informational.
Failed targets remain visible with this option even when an expiration filter
is active. By default, reporting a failed network check does not change the
exit code.

When an active network interface has a usable IPv6 address, wcc checks IPv4 and
IPv6 separately. A successful check shows the negotiated SSL/TLS version.
SSL and TLS 1.1 or earlier are red, TLS 1.2 is yellow, and TLS 1.3 is green.
Failed checks show a reason such as `No address`,
`Connection refused`, `Hostname mismatch`, or `Expired certificate`.

On macOS, wcc supports TLS 1.2 and TLS 1.3 and uses the system trust store.
Windows and Linux use Schannel and OpenSSL respectively. The TLS versions
available on those platforms depend on the backend and its policy.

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

DNSSEC status is shown in an aligned column. Both the text and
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

The last column reports the `Strict-Transport-Security` header from the
requested URL's HTTPS response, including redirect responses. The check runs
alongside TLS and DNSSEC, with a 10-second timeout.
See [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797.html#section-8.1) for HSTS header processing.

| Color | Display | Meaning |
| --- | --- | --- |
| Green | `HSTS on` | The header enables HSTS with a positive `max-age`. |
| Red | `HSTS off` | The header is absent, invalid, or sets `max-age=0`. |
| Green | `HSTS preload` | The header enables HSTS and includes the `preload` directive. |
| Yellow | `HSTS unknown` | The HTTPS response could not be obtained. |

`HSTS preload` describes the header directive. Browser preload list membership
is a separate property.

Run the regression tests locally with `cargo test --locked`. The tests use local
TLS servers and simulated DNSSEC responses. CI builds the release package for each
supported runtime and runs its executable with `--help` before archiving it.
See [Architecture](ARCHITECTURE.md) for the application layout, libraries, and
platform-specific details.

## Benchmark against .NET

The benchmarks ran on the same Apple Silicon Mac with the published .NET
`v0.8` package (commit `760d605`) and a locally packaged Rust build (commit
`91c22ac`). Timings are medians from 20 `--help` invocations and 10 runs
against `nix.cz`, `cloudflare.com`, `facebook.com`, and `example.com`. Both
programs printed identical output across the measured runs. [Published .NET v0.8 package](https://github.com/up-sys/wcc/releases/tag/v0.8)

| Metric | .NET | Rust |
| --- | ---: | ---: |
| Compressed macOS ARM64 package | 11.10 MB | 2.46 MB |
| `--help` wall-clock time | 21.5 ms | 4.8 ms |
| Four-site check wall-clock time | 173.0 ms | 152.7 ms |
| Median peak resident memory during the four-site check | 50.7 MiB | 13.6 MiB |
| Application source lines excluding tests | 843 | 2,346 |

Rust reduces the download size and uses less memory. It saved about 20 ms
on the four-site check. The .NET version has less application code to
maintain, while the Rust version handles more CLI parsing and platform-specific
TLS diagnostics in this repository. The Rust tests passed on macOS and Linux,
and cross-compilation checks passed for Windows x64. Windows runtime behavior
still needs verification.
