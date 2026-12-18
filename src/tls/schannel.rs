use std::{
    io::{self, Read, Write},
    net::{IpAddr, TcpStream as BlockingTcpStream},
    sync::{Arc, Mutex},
};

use ::rustls::{
    client::verify_server_name,
    pki_types::{CertificateDer, ServerName},
    server::ParsedCertificate,
};
use ::schannel::{
    cert_store::{CertStore, Memory},
    schannel_cred::{Direction, SchannelCred},
    tls_stream::{Builder, HandshakeError},
};
use tokio::{
    net::TcpStream,
    task::spawn_blocking,
    time::{Instant, timeout_at},
};
use windows_sys::Win32::Foundation::{
    CERT_E_CHAINING, CERT_E_CN_NO_MATCH, CERT_E_EXPIRED, CERT_E_REVOKED, CERT_E_UNTRUSTEDROOT,
    CERT_E_WRONG_USAGE, CRYPT_E_REVOKED, SEC_E_WRONG_PRINCIPAL,
};

use super::{Check, Validation, certificate_details, server_hello::ServerHello};

pub struct Backend(Option<CertStore>);

impl Backend {
    pub fn new(extra_roots: &[Vec<u8>]) -> io::Result<Self> {
        if extra_roots.is_empty() {
            return Ok(Self(None));
        }
        let mut store = Memory::new()?;
        for root in extra_roots {
            store.add_encoded_certificate(root)?;
        }
        Ok(Self(Some(store.into_store())))
    }

    pub async fn handshake(&self, tcp: TcpStream, host: &str, deadline: Instant) -> Check {
        let Ok(socket) = tcp.into_std() else {
            return Check::failed("TLS failed");
        };
        if socket.set_nonblocking(false).is_err() {
            return Check::failed("TLS failed");
        }
        let host = host.to_owned();
        let roots = self.0.clone();
        let handshake = spawn_blocking(move || {
            blocking_handshake(
                ObservedStream {
                    socket,
                    deadline,
                    hello: ServerHello::default(),
                },
                &host,
                roots,
            )
        });
        match timeout_at(deadline, handshake).await {
            Ok(Ok(check)) => check,
            Ok(Err(_)) => Check::failed("TLS failed"),
            Err(_) => Check::failed("TLS timed out"),
        }
    }
}

fn blocking_handshake(socket: ObservedStream, host: &str, roots: Option<CertStore>) -> Check {
    let Ok(credentials) = SchannelCred::builder().acquire(Direction::Outbound) else {
        return Check::failed("TLS failed");
    };
    let evidence = Arc::new(Mutex::new(None));
    let callback = Arc::clone(&evidence);
    let server_name = ServerName::try_from(host.to_owned()).ok();
    let mut builder = Builder::new();
    builder
        .domain(host)
        .use_sni(host.parse::<IpAddr>().is_err())
        .verify_callback(move |response| {
            let result = response.result();
            if let Some(chain) = response.chain()
                && let Some(leaf) = chain.get(0)
            {
                let mut validation = Validation::default();
                if let Err(error) = &result {
                    validation.time_invalid = chain
                        .certificates()
                        .any(|cert| matches!(cert.is_time_valid(), Ok(false)));
                    let der = CertificateDer::from(leaf.to_der());
                    if let Some(name) = &server_name
                        && let Ok(parsed) = ParsedCertificate::try_from(&der)
                    {
                        validation.wrong_name = verify_server_name(&parsed, name).is_err();
                    }
                    match error.raw_os_error() {
                        Some(CERT_E_CN_NO_MATCH | SEC_E_WRONG_PRINCIPAL) => {
                            validation.wrong_name = true
                        }
                        Some(CERT_E_CHAINING | CERT_E_UNTRUSTEDROOT) => validation.untrusted = true,
                        Some(CERT_E_EXPIRED) => validation.time_invalid = true,
                        Some(CERT_E_REVOKED | CRYPT_E_REVOKED) => validation.add("Revoked"),
                        Some(CERT_E_WRONG_USAGE) => validation.add("NotValidForUsage"),
                        _ => {}
                    }
                }
                *callback.lock().unwrap() = certificate_details(leaf.to_der(), &validation);
            }
            result
        });
    if let Some(roots) = roots {
        builder.cert_store(roots);
    }
    let stream = builder.connect(credentials, socket);
    let protocol = stream
        .as_ref()
        .ok()
        .and_then(|stream| stream.get_ref().hello.protocol);
    let evidence = evidence.lock().unwrap().take().or_else(|| {
        stream
            .as_ref()
            .ok()?
            .peer_certificate()
            .ok()
            .and_then(|certificate| {
                certificate_details(certificate.to_der(), &Validation::default())
            })
    });
    let fallback = match stream {
        Err(HandshakeError::Failure(error))
            if matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            "TLS timed out"
        }
        Err(HandshakeError::Interrupted(_)) => "TLS timed out",
        Ok(_) if evidence.is_none() => "No server certificate",
        Err(_) if evidence.is_some() => "Certificate validation failed",
        _ => "TLS failed",
    };
    let (certificate, failure) = if let Some((certificate, failure)) = evidence {
        (Some(certificate), failure)
    } else {
        (None, None)
    };
    Check {
        certificate,
        protocol,
        failure: failure.or_else(|| protocol.is_none().then(|| fallback.into())),
        address_unavailable: false,
    }
}

struct ObservedStream {
    socket: BlockingTcpStream,
    deadline: Instant,
    hello: ServerHello,
}

impl ObservedStream {
    fn remaining(&self) -> io::Result<std::time::Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|time| !time.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    }
}

impl Read for ObservedStream {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        let read = self.socket.read(data)?;
        self.hello.observe(&data[..read]);
        Ok(read)
    }
}

impl Write for ObservedStream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
