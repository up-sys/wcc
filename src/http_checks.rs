use std::{collections::HashSet, net::IpAddr};

use http::Uri;
use reqwest::{Client, redirect::Policy};
use serde_json::Value;
use url::Url;

use crate::{TIMEOUT, https};

const DNS_RESPONSE_LIMIT: usize = 1024 * 1024;
const GOOGLE_RESOLVER: &str = "https://dns.google/resolve";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dnssec {
    Unknown,
    Valid,
    Unsigned,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hsts {
    Unknown,
    Off,
    On,
    Preload,
}

pub struct Clients {
    dns: Option<Client>,
    hsts: Option<https::Client>,
}

impl Clients {
    pub fn new() -> Self {
        let dns = client_builder()
            .http1_only()
            .timeout(TIMEOUT)
            .redirect(Policy::custom(|attempt| {
                if attempt.url().scheme() != "https" {
                    attempt.stop()
                } else if attempt.previous().len() >= 51 {
                    attempt.error("Too many redirects")
                } else {
                    attempt.follow()
                }
            }))
            .build()
            .ok();
        let hsts = https::Client::new(&[]);
        Self { dns, hsts }
    }

    pub async fn hsts(&self, url: Uri) -> Hsts {
        let Some(client) = &self.hsts else {
            return Hsts::Unknown;
        };
        let Ok(header) = client.hsts_header(url).await else {
            return Hsts::Unknown;
        };
        parse_hsts(header.as_ref().map(|value| value.as_bytes()))
    }

    pub async fn dnssec(&self, host: &str) -> Dnssec {
        let Some(client) = &self.dns else {
            return Dnssec::Unknown;
        };
        if host.parse::<IpAddr>().is_ok() {
            return Dnssec::Unknown;
        }
        let (a, aaaa) = tokio::join!(
            query(client, GOOGLE_RESOLVER, host, "A"),
            query(client, GOOGLE_RESOLVER, host, "AAAA"),
        );
        combine_dnssec(a, aaaa)
    }
}

fn client_builder() -> reqwest::ClientBuilder {
    let _ = crate::crypto_provider().install_default();
    let builder = Client::builder();
    #[cfg(any(target_os = "linux", windows))]
    let builder = builder
        .tls_backend_native()
        .tls_version_min(reqwest::tls::Version::TLS_1_0);
    builder
}

async fn query(client: &Client, resolver: &str, host: &str, record: &str) -> Dnssec {
    let params = [
        ("name", host),
        ("type", record),
        ("cd", "0"),
        ("do", "1"),
        ("edns_client_subnet", "0.0.0.0/0"),
    ];
    let Ok(url) = Url::parse_with_params(resolver, params) else {
        return Dnssec::Unknown;
    };
    let Ok(mut response) = client.get(url).send().await else {
        return Dnssec::Unknown;
    };
    if !response.status().is_success()
        || response
            .content_length()
            .is_some_and(|len| len > DNS_RESPONSE_LIMIT as u64)
    {
        return Dnssec::Unknown;
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if body.len() + chunk.len() <= DNS_RESPONSE_LIMIT => {
                body.extend_from_slice(&chunk)
            }
            Ok(None) => break,
            _ => return Dnssec::Unknown,
        }
    }
    serde_json::from_slice(&body).map_or(Dnssec::Unknown, |value| parse_dnssec(&value))
}

fn combine_dnssec(a: Dnssec, aaaa: Dnssec) -> Dnssec {
    match (a, aaaa) {
        (Dnssec::Invalid, _) | (_, Dnssec::Invalid) => Dnssec::Invalid,
        (Dnssec::Unknown, _) | (_, Dnssec::Unknown) => Dnssec::Unknown,
        (Dnssec::Unsigned, _) | (_, Dnssec::Unsigned) => Dnssec::Unsigned,
        (Dnssec::Valid, Dnssec::Valid) => Dnssec::Valid,
    }
}

fn parse_dnssec(response: &Value) -> Dnssec {
    let Some(status) = response["Status"]
        .as_i64()
        .and_then(|code| i32::try_from(code).ok())
    else {
        return Dnssec::Unknown;
    };
    if response["CD"].as_bool() != Some(false) || response["TC"].as_bool() != Some(false) {
        return Dnssec::Unknown;
    }
    let ede = || {
        response["extended_dns_errors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|error| error["info_code"].as_i64())
    };
    if ede().any(|code| (6..=12).contains(&code)) {
        return Dnssec::Invalid;
    }
    if status != 0 || ede().any(|code| matches!(code, 1 | 2 | 5)) {
        return Dnssec::Unknown;
    }
    match response["AD"].as_bool() {
        Some(true) => Dnssec::Valid,
        Some(false) => Dnssec::Unsigned,
        None => Dnssec::Unknown,
    }
}

fn parse_hsts(header: Option<&[u8]>) -> Hsts {
    let mut rest = header.unwrap_or_default();
    let mut seen = HashSet::new();
    let mut enabled = false;
    let mut preload = false;
    while !rest.is_empty() {
        rest = skip_whitespace(rest);
        if rest.is_empty() {
            break;
        }
        if let Some(after) = rest.strip_prefix(b";") {
            rest = after;
            continue;
        }
        let (name, after_name) = read_token(rest);
        if name.is_empty() || !seen.insert(name.to_ascii_lowercase()) {
            return Hsts::Off;
        }
        rest = skip_whitespace(after_name);
        let value = if let Some(after_equals) = rest.strip_prefix(b"=") {
            let Some((value, after_value)) = read_value(skip_whitespace(after_equals)) else {
                return Hsts::Off;
            };
            rest = skip_whitespace(after_value);
            Some(value)
        } else {
            None
        };

        if name.eq_ignore_ascii_case(b"max-age") {
            let Some(age) = value.as_deref() else {
                return Hsts::Off;
            };
            if age.is_empty() || !age.iter().all(u8::is_ascii_digit) {
                return Hsts::Off;
            }
            enabled = age.iter().any(|&digit| digit != b'0');
        } else if name.eq_ignore_ascii_case(b"includesubdomains") && value.is_some() {
            return Hsts::Off;
        } else if name.eq_ignore_ascii_case(b"preload") {
            preload = value.is_none();
        }
        if !rest.is_empty() {
            let Some(after) = rest.strip_prefix(b";") else {
                return Hsts::Off;
            };
            rest = after;
        }
    }
    match (enabled, preload) {
        (true, true) => Hsts::Preload,
        (true, false) => Hsts::On,
        _ => Hsts::Off,
    }
}

fn skip_whitespace(bytes: &[u8]) -> &[u8] {
    &bytes[bytes
        .iter()
        .take_while(|&&byte| matches!(byte, b' ' | b'\t'))
        .count()..]
}

fn read_token(bytes: &[u8]) -> (&[u8], &[u8]) {
    let len = bytes
        .iter()
        .take_while(|&&byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&byte))
        .count();
    bytes.split_at(len)
}

fn read_value(bytes: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let Some(quoted) = bytes.strip_prefix(b"\"") else {
        let (token, rest) = read_token(bytes);
        return (!token.is_empty()).then(|| (token.to_vec(), rest));
    };
    let mut value = Vec::new();
    let mut remaining = quoted.iter();
    while let Some(&byte) = remaining.next() {
        match byte {
            b'"' => return Some((value, remaining.as_slice())),
            b'\\' => value.push(*remaining.next().filter(|byte| byte.is_ascii())?),
            b'\t' | 0x20..=0x7e | 0x80..=0xff => value.push(byte),
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::test_support::TestServer;

    #[test]
    fn parses_hsts_directives() {
        for (header, expected) in [
            (None, Hsts::Off),
            (Some("max-age=0; preload"), Hsts::Off),
            (Some("max-age=-1; preload"), Hsts::Off),
            (Some("max-age=1; max-age=2"), Hsts::Off),
            (Some("preload; includeSubDomains"), Hsts::Off),
            (Some("max-age=31536000; includeSubDomains=1"), Hsts::Off),
            (Some("max-age=31536000; includeSubDomains"), Hsts::On),
            (Some("max-age=31536000; preload=no"), Hsts::On),
            (
                Some("PRELOAD; MAX-AGE = \"31536000\"; custom=\"a;b\""),
                Hsts::Preload,
            ),
            (
                Some("max-age=99999999999999999999999; preload"),
                Hsts::Preload,
            ),
            (Some("max-age=1, max-age=2"), Hsts::Off),
        ] {
            assert_eq!(
                parse_hsts(header.map(str::as_bytes)),
                expected,
                "{header:?}"
            );
        }
    }

    #[test]
    fn combines_resolver_responses() {
        let valid = r#"{"Status":0,"AD":true,"CD":false,"TC":false}"#;
        for (json, expected) in [
            (valid, Dnssec::Valid),
            (
                r#"{"Status":0,"AD":false,"CD":false,"TC":false}"#,
                Dnssec::Unsigned,
            ),
            (
                r#"{"Status":2,"AD":false,"CD":false,"TC":false}"#,
                Dnssec::Unknown,
            ),
            (
                r#"{"Status":2,"CD":false,"TC":false,"extended_dns_errors":[{"info_code":7}]}"#,
                Dnssec::Invalid,
            ),
            (
                r#"{"Status":0,"AD":true,"CD":false,"TC":true}"#,
                Dnssec::Unknown,
            ),
            (
                r#"{"Status":0,"AD":true,"CD":false,"TC":false,"extended_dns_errors":[{"info_code":1}]}"#,
                Dnssec::Unknown,
            ),
        ] {
            let parsed = |text| parse_dnssec(&serde_json::from_str(text).unwrap());
            assert_eq!(combine_dnssec(parsed(valid), parsed(json)), expected);
        }
        assert_eq!(
            combine_dnssec(Dnssec::Invalid, Dnssec::Unknown),
            Dnssec::Invalid
        );
        assert_eq!(
            combine_dnssec(Dnssec::Unsigned, Dnssec::Unknown),
            Dnssec::Unknown
        );
    }

    #[tokio::test]
    async fn uses_hsts_from_the_first_https_response_and_first_header() {
        let server = TestServer::new("127.0.0.1", false).await;
        let client = Clients {
            dns: None,
            hsts: https::Client::new(&[server.root.to_vec()]),
        };
        let url = format!("{}/path?q=1", server.url("127.0.0.1"))
            .parse()
            .unwrap();
        let (status, ()) = tokio::join!(client.hsts(url), async {
            let (socket, _) = server.listener.accept().await.unwrap();
            let mut socket = server.acceptor.accept(socket).await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            assert!(request.starts_with(b"GET /path?q=1 HTTP/1.1\r\n"));
            socket
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: https://other.example\r\n\
                Strict-Transport-Security: max-age=10; preload\r\n\
                Strict-Transport-Security: max-age=0\r\nContent-Length: 0\r\n\r\n",
                )
                .await
                .unwrap();
            socket.shutdown().await.unwrap();
        });
        assert_eq!(status, Hsts::Preload);
    }
}
