# Architecture

WCC is a single Cargo binary with separate modules for command-line input,
network checks, and terminal output. There is no service or persistent data
store. The application uses the active network configuration and system
certificate trust.

## Execution

1. [`cli.rs`](src/cli.rs) reads targets and options. A bare hostname and an
   `http://` URL become HTTPS targets. The original host spelling, explicit port,
   path, and query remain visible in the table. The normalized host is used for
   IDNA, local name resolution, TLS validation, and DNSSEC. `--file` supplies one
   target per line. An `@file` supplies command-line tokens.
2. [`main.rs`](src/main.rs) keeps up to 20 targets in flight. A target checks TLS,
   DNSSEC, and HSTS concurrently. The TLS deadline spans local DNS resolution,
   TCP connection, and the handshake. IPv6 availability is determined once per
   run. With a usable IPv6 interface, IPv4 and IPv6 each get their own check and
   10-second deadline.
3. [`tls.rs`](src/tls.rs) models each TLS result as certificate details, a
   negotiated version, or a failure. The platform backend uses the certificate
   presented by the server, including when a validation policy rejects it.
   The leaf certificate's SHA-256 digest identifies differences between the
   IPv4 and IPv6 certificates. The earlier expiration supplies both the date
   and issuer in the table.
4. [`http_checks.rs`](src/http_checks.rs) owns separate pooled HTTP clients.
   DNSSEC combines bounded A and AAAA responses from Google Public DNS over
   HTTPS. An explicit DNSSEC error takes precedence over an unknown result.
   HSTS uses the first HTTPS response from the requested address and the first
   `Strict-Transport-Security` field. It classifies the field's `max-age` and
   `preload` directives. Both clients validate HTTPS and use 10-second timeouts.
   [Google Public DNS JSON API](https://developers.google.com/speed/public-dns/docs/doh/json)
   · [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797.html#section-8.1)
5. [`output.rs`](src/output.rs) uses local calendar dates for the days remaining
   and applies the same value to the filter and the color. Rows sort by local
   expiration in descending order, then by URL using ordinal ordering.
   `--fail-on-error` keeps failed rows visible and sets exit code 1. HSTS results
   are informational.

## Libraries

| Library | Responsibility |
| --- | --- |
| [Tokio](https://docs.rs/tokio/) and [futures-util](https://docs.rs/futures-util/) | Concurrent checks, TCP sockets, deadlines, and bounded target scheduling |
| [dns-lookup](https://docs.rs/dns-lookup/) and [getifaddrs](https://docs.rs/getifaddrs/) | Local OS address resolution, address-family selection, and interface inspection |
| [Reqwest](https://docs.rs/reqwest/) and [serde_json](https://docs.rs/serde_json/) | HTTPS requests and parsing Google Public DNS responses |
| [Hyper](https://docs.rs/hyper/), [hyper-util](https://docs.rs/hyper-util/), and [http](https://docs.rs/http/) | Direct HTTP/1.1 and HTTP/2 requests for HSTS, including HTTP authorities with numeric DNS suffixes |
| [url](https://docs.rs/url/) and [idna](https://docs.rs/idna/) | HTTPS URLs and internationalized hostnames |
| [x509-parser](https://docs.rs/x509-parser/) and [sha2](https://docs.rs/sha2/) | Certificate issuer and expiration decoding and SHA-256 fingerprints |
| [Chrono](https://docs.rs/chrono/) and [termcolor](https://docs.rs/termcolor/) | Local calendar arithmetic and portable terminal colors |
| [rcgen](https://docs.rs/rcgen/) and [time](https://docs.rs/time/) | Temporary certificate hierarchies and validity intervals in regression tests |

### TLS by platform

| Platform | Direct TLS and certificate trust | HTTPS clients |
| --- | --- | --- |
| Linux | `openssl`, `openssl-sys`, and `tokio-openssl` use bundled OpenSSL. `openssl-probe` locates system certificate files and directories. | `native-tls` and OpenSSL, with `hyper-tls` for direct HTTPS |
| Windows | `schannel` uses the Windows TLS stack and certificate chain policy. `windows-sys` supplies the policy error constants. WCC reads the version from the server hello and reports it after Schannel completes validation. | `native-tls` and Schannel, with `hyper-tls` for direct HTTPS |
| macOS | `rustls` with Ring implements TLS 1.2 and 1.3. `tokio-rustls` runs the handshake and `rustls-platform-verifier` delegates trust decisions to Apple's Security framework. | Rustls and platform trust, with `hyper-rustls` for direct HTTPS |

The TLS engines and OS trust policies determine the exact result for legacy
ciphers and unusual certificate chains. macOS uses the same system trust
store as the .NET version and now negotiates TLS through Rustls.

## Builds and releases

`Cargo.lock` pins the dependency graph. GitHub Actions runs the regression
suite and verifies the packaged executable on Linux, macOS, and Windows for
both x64 and ARM64. The release workflow packages the binary from the release
tag and preserves the archive names and layout used by earlier releases.
[`package.sh`](.github/scripts/package.sh) passes the tag version to the build
and checks the resulting executable with `--help`. The `--version` output uses
the release version for packaged builds and the default project version for
local builds. The Git revision is included when available.
