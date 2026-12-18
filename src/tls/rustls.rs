use std::sync::{Arc, Mutex};

use ::rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
    client::{
        Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_name,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
};
use rustls_platform_verifier::Verifier;
use tokio::{
    net::TcpStream,
    time::{Instant, timeout_at},
};
use tokio_rustls::TlsConnector;
use x509_parser::prelude::*;

use super::{Check, Protocol, Validation, certificate_details};

pub struct Backend {
    config: ClientConfig,
    verifier: Arc<Verifier>,
}

impl Backend {
    pub fn new(extra_roots: &[Vec<u8>]) -> Result<Self, Error> {
        let provider = Arc::new(crate::crypto_provider());
        let verifier = Arc::new(if extra_roots.is_empty() {
            Verifier::new(Arc::clone(&provider))?
        } else {
            Verifier::new_with_extra_roots(
                extra_roots.iter().cloned().map(CertificateDer::from),
                Arc::clone(&provider),
            )?
        });
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        config.resumption = Resumption::disabled();
        Ok(Self { config, verifier })
    }

    pub async fn handshake(&self, socket: TcpStream, host: &str, deadline: Instant) -> Check {
        let Ok(name) = ServerName::try_from(host.to_owned()) else {
            return Check::failed("TLS failed");
        };
        let recorder = Arc::new(Recorder {
            verifier: Arc::clone(&self.verifier),
            evidence: Mutex::new(None),
        });
        let mut config = self.config.clone();
        config
            .dangerous()
            .set_certificate_verifier(recorder.clone());
        let result = timeout_at(
            deadline,
            TlsConnector::from(Arc::new(config)).connect(name, socket),
        )
        .await;
        let Some((der, validation, rejected)) = recorder.evidence.lock().unwrap().take() else {
            return Check::failed(match result {
                Err(_) => "TLS timed out",
                Ok(Ok(_)) => "No server certificate",
                Ok(Err(_)) => "TLS failed",
            });
        };
        let Some((certificate, failure)) = certificate_details(&der, &validation) else {
            return Check::failed("TLS failed");
        };
        let protocol = match &result {
            Ok(Ok(stream)) => match stream.get_ref().1.protocol_version() {
                Some(::rustls::ProtocolVersion::TLSv1_2) => Protocol::from_label("TLSv1.2"),
                Some(::rustls::ProtocolVersion::TLSv1_3) => Protocol::from_label("TLSv1.3"),
                _ => None,
            },
            _ => None,
        };
        let failure = failure.or_else(|| {
            protocol.is_none().then(|| {
                if rejected {
                    "Certificate validation failed".into()
                } else if result.is_err() {
                    "TLS timed out".into()
                } else {
                    "TLS failed".into()
                }
            })
        });
        Check {
            certificate: Some(certificate),
            protocol,
            failure,
            address_unavailable: false,
        }
    }
}

#[derive(Debug)]
struct Recorder {
    verifier: Arc<Verifier>,
    evidence: Mutex<Option<(Vec<u8>, Validation, bool)>>,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let result = self
            .verifier
            .verify_server_cert(leaf, chain, name, ocsp, now);
        let mut validation = Validation::default();
        if let Err(error) = &result {
            validation.wrong_name = ParsedCertificate::try_from(leaf)
                .is_ok_and(|parsed| verify_server_name(&parsed, name).is_err());
            let now_seconds = now.as_secs() as i64;
            for der in std::iter::once(leaf).chain(chain) {
                if let Ok((_, certificate)) = parse_x509_certificate(der.as_ref())
                    && (now_seconds < certificate.validity().not_before.timestamp()
                        || now_seconds > certificate.validity().not_after.timestamp())
                {
                    validation.time_invalid = true;
                }
            }
            if let Error::InvalidCertificate(error) = error {
                match error {
                    CertificateError::UnknownIssuer => validation.untrusted = true,
                    CertificateError::NotValidForName
                    | CertificateError::NotValidForNameContext { .. } => {
                        validation.wrong_name = true
                    }
                    CertificateError::Expired
                    | CertificateError::ExpiredContext { .. }
                    | CertificateError::NotValidYet
                    | CertificateError::NotValidYetContext { .. } => validation.time_invalid = true,
                    CertificateError::Revoked => validation.add("Revoked"),
                    CertificateError::InvalidPurpose
                    | CertificateError::InvalidPurposeContext { .. } => {
                        validation.add("NotValidForUsage")
                    }
                    CertificateError::BadSignature => validation.add("NotSignatureValid"),
                    CertificateError::UnhandledCriticalExtension => {
                        validation.add("HasNotSupportedCriticalExtension")
                    }
                    CertificateError::Other(_) => {
                        let description = error.to_string();
                        if ["-67843", "-67688", "0x800B010A"]
                            .iter()
                            .any(|code| description.contains(code))
                        {
                            validation.untrusted = true;
                        }
                    }
                    _ => {}
                }
            }
            // Some platform APIs return only the first policy error. Check trust again
            // at a time when the leaf is valid to distinguish an expired untrusted leaf.
            if validation.time_invalid
                && !validation.untrusted
                && let Ok((_, certificate)) = parse_x509_certificate(leaf.as_ref())
                && let Ok(midpoint) = u64::try_from(i64::midpoint(
                    certificate.validity().not_before.timestamp(),
                    certificate.validity().not_after.timestamp(),
                ))
                && let Err(other) = self.verifier.verify_server_cert(
                    leaf,
                    chain,
                    name,
                    ocsp,
                    UnixTime::since_unix_epoch(std::time::Duration::from_secs(midpoint)),
                )
            {
                validation.untrusted = matches!(
                    other,
                    Error::InvalidCertificate(CertificateError::UnknownIssuer)
                ) || ["-67843", "-67688", "0x800B010A"]
                    .iter()
                    .any(|code| other.to_string().contains(code));
            }
        }
        *self.evidence.lock().unwrap() =
            Some((leaf.as_ref().to_vec(), validation, result.is_err()));
        result
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verifier
            .verify_tls12_signature(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verifier
            .verify_tls13_signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}
