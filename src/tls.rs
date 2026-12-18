use std::{
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    time::{SystemTime, UNIX_EPOCH},
};

use dns_lookup::{AddrFamily, AddrInfoHints, LookupErrorKind, SockType, getaddrinfo};
use getifaddrs::InterfaceFlags;
use sha2::{Digest, Sha256};
use tokio::{
    net::TcpStream,
    task::spawn_blocking,
    time::{Instant, timeout_at},
};
use x509_parser::prelude::*;

use crate::{TIMEOUT, cli::Target};

#[cfg(target_os = "linux")]
mod openssl;
#[cfg(not(any(target_os = "linux", windows)))]
mod rustls;
#[cfg(windows)]
mod schannel;
#[cfg(any(windows, test))]
mod server_hello;
#[cfg(target_os = "linux")]
use openssl as backend;
#[cfg(not(any(target_os = "linux", windows)))]
use rustls as backend;
#[cfg(windows)]
use schannel as backend;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Ipv4,
    Ipv6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Ssl2,
    Ssl3,
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

impl Protocol {
    fn from_label(version: &str) -> Option<Self> {
        Some(match version {
            "SSLv2" => Self::Ssl2,
            "SSLv3" => Self::Ssl3,
            "TLSv1" | "TLSv1.0" => Self::Tls10,
            "TLSv1.1" => Self::Tls11,
            "TLSv1.2" => Self::Tls12,
            "TLSv1.3" => Self::Tls13,
            _ => return None,
        })
    }
}

#[derive(Debug)]
pub struct Certificate {
    pub issuer: String,
    pub expires_unix: i64,
    pub fingerprint: [u8; 32],
    pub untrusted: bool,
}

#[derive(Debug, Default)]
pub struct Check {
    pub certificate: Option<Certificate>,
    pub protocol: Option<Protocol>,
    pub failure: Option<String>,
    pub address_unavailable: bool,
}

impl Check {
    fn failed(reason: impl Into<String>) -> Self {
        Self {
            failure: Some(reason.into()),
            ..Self::default()
        }
    }

    pub fn no_address() -> Self {
        Self {
            address_unavailable: true,
            ..Self::failed("No address")
        }
    }
}

pub struct Client {
    backend: Option<backend::Backend>,
}

impl Client {
    pub fn new() -> Self {
        Self {
            backend: backend::Backend::new(&[]).ok(),
        }
    }

    pub async fn check(&self, target: &Target, family: Option<Family>) -> Check {
        let deadline = Instant::now() + TIMEOUT;
        let result = timeout_at(deadline, connect(target, family)).await;
        let socket = match result {
            Ok(Ok(socket)) => socket,
            Ok(Err(failure)) => return failure,
            Err(_) => return Check::failed("Connection timed out"),
        };
        match &self.backend {
            Some(client) => client.handshake(socket, &target.host, deadline).await,
            None => Check::failed("TLS failed"),
        }
    }
}

async fn connect(target: &Target, family: Option<Family>) -> Result<TcpStream, Check> {
    let addresses = if let Some(address) = target.scoped_ip.map(SocketAddr::V6).or_else(|| {
        target
            .host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, target.port))
    }) {
        if matches!(family, Some(Family::Ipv4)) && address.is_ipv6()
            || matches!(family, Some(Family::Ipv6)) && address.is_ipv4()
        {
            return Err(Check::no_address());
        }
        vec![address]
    } else {
        let host = target.host.clone();
        let port = target.port.to_string();
        spawn_blocking(move || resolve(&host, &port, family))
            .await
            .unwrap_or_else(|_| Err(Check::failed("DNS failed")))?
    };
    if addresses.is_empty() {
        return Err(Check::no_address());
    }
    TcpStream::connect(addresses.as_slice())
        .await
        .map_err(connection_failure)
}

fn resolve(host: &str, port: &str, family: Option<Family>) -> Result<Vec<SocketAddr>, Check> {
    let hints = AddrInfoHints {
        address: match family {
            Some(Family::Ipv4) => AddrFamily::Inet.into(),
            Some(Family::Ipv6) => AddrFamily::Inet6.into(),
            None => 0,
        },
        socktype: SockType::Stream.into(),
        ..AddrInfoHints::default()
    };
    let addresses =
        getaddrinfo(Some(host), Some(port), Some(hints)).map_err(|error| match error.kind() {
            LookupErrorKind::NoName | LookupErrorKind::NoData => Check::no_address(),
            _ => Check::failed("DNS failed"),
        })?;
    addresses
        .map(|address| address.map(|address| address.sockaddr))
        .collect::<Result<_, _>>()
        .map_err(connection_failure)
}

fn connection_failure(error: io::Error) -> Check {
    let reason = match error.kind() {
        io::ErrorKind::ConnectionRefused => return Check::failed("Connection refused"),
        io::ErrorKind::TimedOut => return Check::failed("Connection timed out"),
        io::ErrorKind::PermissionDenied => "AccessDenied",
        io::ErrorKind::NetworkUnreachable => "NetworkUnreachable",
        io::ErrorKind::HostUnreachable => "HostUnreachable",
        io::ErrorKind::NetworkDown => "NetworkDown",
        io::ErrorKind::ConnectionReset => "ConnectionReset",
        io::ErrorKind::ConnectionAborted => "ConnectionAborted",
        io::ErrorKind::AddrNotAvailable => "AddressNotAvailable",
        io::ErrorKind::AddrInUse => "AddressAlreadyInUse",
        io::ErrorKind::Interrupted => "Interrupted",
        io::ErrorKind::InvalidInput => "InvalidArgument",
        io::ErrorKind::Unsupported => "AddressFamilyNotSupported",
        _ => "SocketError",
    };
    Check::failed(format!("Connection failed ({reason})"))
}

pub fn has_usable_ipv6() -> bool {
    getifaddrs::getifaddrs().is_ok_and(|mut interfaces| {
        interfaces.any(|interface| {
            interface
                .flags
                .contains(InterfaceFlags::UP | InterfaceFlags::RUNNING)
                && !interface.flags.contains(InterfaceFlags::LOOPBACK)
                && matches!(interface.address.ip_addr(), Some(IpAddr::V6(ip)) if usable_ipv6(ip))
        })
    })
}

fn usable_ipv6(ip: Ipv6Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_unicast_link_local()
        && (ip.segments()[0] & 0xffc0) != 0xfec0
        && ip.to_ipv4_mapped().is_none()
}

#[derive(Debug, Default)]
struct Validation {
    wrong_name: bool,
    untrusted: bool,
    time_invalid: bool,
    other: Vec<&'static str>,
}

impl Validation {
    #[cfg(target_os = "linux")]
    fn rejected(&self) -> bool {
        self.wrong_name || self.untrusted || self.time_invalid || !self.other.is_empty()
    }

    fn add(&mut self, reason: &'static str) {
        if !self.other.contains(&reason) {
            self.other.push(reason);
        }
    }

    fn failure(&self, certificate: &X509Certificate<'_>) -> Option<String> {
        let mut reasons = Vec::new();
        if self.wrong_name {
            reasons.push("Hostname mismatch".into());
        }
        if self.untrusted {
            reasons.push("Untrusted issuer".into());
        }
        if self.time_invalid {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            reasons.push(
                if now > certificate.validity().not_after.timestamp() {
                    "Expired certificate"
                } else if now < certificate.validity().not_before.timestamp() {
                    "Certificate not yet valid"
                } else {
                    "Certificate chain not time-valid"
                }
                .into(),
            );
        }
        if !self.other.is_empty() {
            let mut chain = Vec::new();
            if self.time_invalid {
                chain.push("NotTimeValid");
            }
            if self.untrusted {
                chain.push("PartialChain");
            }
            chain.extend(self.other.iter().copied());
            reasons.push(format!("Certificate chain: {}", chain.join(", ")));
        }
        (!reasons.is_empty()).then(|| reasons.join(", "))
    }
}

fn certificate_details(
    der: &[u8],
    validation: &Validation,
) -> Option<(Certificate, Option<String>)> {
    let (_, parsed) = parse_x509_certificate(der).ok()?;
    let certificate = Certificate {
        issuer: issuer_name(parsed.issuer()),
        expires_unix: parsed.validity().not_after.timestamp(),
        fingerprint: Sha256::digest(der).into(),
        untrusted: validation.untrusted,
    };
    Some((certificate, validation.failure(&parsed)))
}

fn issuer_name(issuer: &X509Name<'_>) -> String {
    let rdns: Vec<_> = issuer.iter_rdn().collect();
    for rdn in rdns.iter().rev() {
        let mut attributes = rdn.iter();
        if let Some(attribute) = attributes.next()
            && attributes.next().is_none()
            && attribute.attr_type().to_id_string() == "2.5.4.10"
            && let Some(value) = attribute_text(attribute).filter(|value| !value.is_empty())
        {
            return value;
        }
    }
    let entries: Vec<_> = rdns
        .iter()
        .rev()
        .map(|rdn| {
            rdn.iter()
                .map(|attribute| {
                    let oid = attribute.attr_type().to_id_string();
                    let name = match oid.as_str() {
                        "2.5.4.3" => "CN",
                        "2.5.4.4" => "SN",
                        "2.5.4.5" => "SERIALNUMBER",
                        "2.5.4.6" => "C",
                        "2.5.4.7" => "L",
                        "2.5.4.8" => "S",
                        "2.5.4.9" => "STREET",
                        "2.5.4.10" => "O",
                        "2.5.4.11" => "OU",
                        "2.5.4.42" => "G",
                        "0.9.2342.19200300.100.1.25" => "DC",
                        "1.2.840.113549.1.9.1" => "E",
                        _ => &oid,
                    };
                    let value = attribute_text(attribute).unwrap_or_else(|| {
                        let hex = attribute
                            .as_slice()
                            .iter()
                            .map(|byte| format!("{byte:02X}"))
                            .collect::<String>();
                        format!("#{hex}")
                    });
                    if value.starts_with(char::is_whitespace)
                        || value.ends_with(char::is_whitespace)
                        || value.contains([',', '+', '=', '"', '\n', '\r', '<', '>', ';'])
                    {
                        format!("{name}=\"{}\"", value.replace('"', "\"\""))
                    } else {
                        format!("{name}={value}")
                    }
                })
                .collect::<Vec<_>>()
                .join(" + ")
        })
        .collect();
    format!("[{}]", entries.join(", "))
}

fn attribute_text(attribute: &AttributeTypeAndValue<'_>) -> Option<String> {
    if let Ok(value) = attribute.as_str() {
        return Some(value.to_owned());
    }
    match attribute.attr_value().tag().0 {
        20 => Some(
            attribute
                .as_slice()
                .iter()
                .copied()
                .map(char::from)
                .collect(),
        ),
        30 => String::from_utf16(
            &attribute
                .as_slice()
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_be_bytes)
                .collect::<Vec<_>>(),
        )
        .ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestServer;

    async fn handshake(host: &str, san: &str, expired: bool, trusted: bool) -> (Check, [u8; 32]) {
        let server = TestServer::new(san, expired).await;
        let target = Target::parse(&server.url(host)).unwrap();
        let expected = Sha256::digest(server.leaf.der()).into();
        let roots = if trusted {
            vec![server.root.to_vec()]
        } else {
            vec![]
        };
        let client = Client {
            backend: Some(backend::Backend::new(&roots).unwrap()),
        };
        let (check, _) = tokio::join!(client.check(&target, Some(Family::Ipv4)), async {
            let (tcp, _) = server.listener.accept().await.unwrap();
            let _ = server.acceptor.accept(tcp).await;
        });
        (check, expected)
    }

    #[tokio::test]
    async fn records_certificate_and_protocol_for_trusted_server() {
        let (result, expected) = handshake("localhost", "localhost", false, true).await;
        assert_eq!(result.protocol, Some(Protocol::Tls12), "{result:?}");
        assert_eq!(result.failure, None);
        let certificate = result.certificate.unwrap();
        assert_eq!(certificate.fingerprint, expected);
        assert_eq!(certificate.issuer, "wcc tests");
        assert!(!certificate.untrusted);
    }

    #[tokio::test]
    async fn retains_untrusted_certificate_and_reports_name_mismatch() {
        for (host, san, wrong_name) in [
            ("localhost", "localhost", false),
            ("localhost", "wrong.example", true),
            ("127.0.0.1", "127.0.0.1", false),
        ] {
            let (result, expected) = handshake(host, san, false, false).await;
            assert_eq!(result.protocol, None);
            let failure = result.failure.unwrap_or_default();
            assert!(failure.contains("Untrusted issuer"), "{failure}");
            assert_eq!(
                failure.contains("Hostname mismatch"),
                wrong_name,
                "{failure}"
            );
            let certificate = result.certificate.unwrap();
            assert_eq!(certificate.fingerprint, expected);
            assert!(certificate.untrusted);
        }
    }

    #[tokio::test]
    async fn retains_expired_certificate() {
        let (result, expected) = handshake("localhost", "localhost", true, true).await;
        assert_eq!(result.protocol, None);
        assert_eq!(result.failure.as_deref(), Some("Expired certificate"));
        assert_eq!(result.certificate.unwrap().fingerprint, expected);
    }
}
