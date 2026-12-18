use std::{
    pin::Pin,
    sync::{Arc, Mutex},
};

use ::openssl::{
    error::ErrorStack,
    ssl::{SslConnector, SslMethod, SslVerifyMode},
    x509::X509,
};
use openssl_sys::{
    X509_V_ERR_CERT_HAS_EXPIRED, X509_V_ERR_CERT_NOT_YET_VALID, X509_V_ERR_CERT_REVOKED,
    X509_V_ERR_CERT_SIGNATURE_FAILURE, X509_V_ERR_CERT_UNTRUSTED,
    X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT, X509_V_ERR_HOSTNAME_MISMATCH, X509_V_ERR_INVALID_CA,
    X509_V_ERR_INVALID_EXTENSION, X509_V_ERR_INVALID_PURPOSE, X509_V_ERR_IP_ADDRESS_MISMATCH,
    X509_V_ERR_KEYUSAGE_NO_CERTSIGN, X509_V_ERR_PATH_LENGTH_EXCEEDED,
    X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT,
    X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE,
    X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION,
};
use tokio::{
    net::TcpStream,
    time::{Instant, timeout_at},
};
use tokio_openssl::SslStream;

use super::{Check, Protocol, Validation, certificate_details};

pub struct Backend(SslConnector);

impl Backend {
    pub fn new(extra_roots: &[Vec<u8>]) -> Result<Self, ErrorStack> {
        let mut builder = SslConnector::builder(SslMethod::tls_client())?;
        let roots = openssl_probe::probe();
        // Vendored OpenSSL has its own default directory. Include the OS trust paths.
        if let Some(file) = roots.cert_file {
            builder.load_verify_locations(Some(&file), None)?;
        }
        for directory in roots.cert_dir {
            builder.load_verify_locations(None, Some(&directory))?;
        }
        for root in extra_roots {
            builder.cert_store_mut().add_cert(X509::from_der(root)?)?;
        }
        Ok(Self(builder.build()))
    }

    pub async fn handshake(&self, socket: TcpStream, host: &str, deadline: Instant) -> Check {
        let Ok(mut ssl) = self.0.configure().and_then(|config| config.into_ssl(host)) else {
            return Check::failed("TLS failed");
        };
        let observed = Arc::new(Mutex::new(Evidence::default()));
        let callback = Arc::clone(&observed);
        ssl.set_verify_callback(SslVerifyMode::PEER, move |valid, context| {
            let mut observed = callback.lock().unwrap();
            if observed.leaf.is_none() {
                observed.leaf = context
                    .chain()
                    .and_then(|chain| chain.get(0))
                    .and_then(|leaf| leaf.to_der().ok());
            }
            if !valid {
                observed.record_error(context.error().as_raw());
            }
            // OpenSSL calls back from root to leaf after reporting the policy
            // errors. Reject at the leaf so the earlier diagnostics are retained.
            !valid || context.error_depth() != 0 || !observed.validation.rejected()
        });
        let Ok(mut stream) = SslStream::new(ssl, socket) else {
            return Check::failed("TLS failed");
        };
        let result = timeout_at(deadline, Pin::new(&mut stream).connect()).await;
        let observed = observed.lock().unwrap();
        let peer = stream
            .ssl()
            .peer_certificate()
            .and_then(|leaf| leaf.to_der().ok());
        let Some((certificate, failure)) = observed
            .leaf
            .as_deref()
            .or(peer.as_deref())
            .and_then(|der| certificate_details(der, &observed.validation))
        else {
            return Check::failed(match result {
                Err(_) => "TLS timed out",
                Ok(Ok(())) => "No server certificate",
                Ok(Err(_)) => "TLS failed",
            });
        };
        let protocol = if failure.is_none() && matches!(result, Ok(Ok(()))) {
            Protocol::from_label(stream.ssl().version_str())
        } else {
            None
        };
        let failure = failure.or_else(|| {
            protocol.is_none().then(|| {
                if result.is_err() {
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

#[derive(Default)]
struct Evidence {
    leaf: Option<Vec<u8>>,
    validation: Validation,
}

impl Evidence {
    fn record_error(&mut self, error: i32) {
        match error {
            X509_V_ERR_HOSTNAME_MISMATCH | X509_V_ERR_IP_ADDRESS_MISMATCH => {
                self.validation.wrong_name = true
            }
            X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN
            | X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
            | X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
            | X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT
            | X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE
            | X509_V_ERR_CERT_UNTRUSTED => self.validation.untrusted = true,
            X509_V_ERR_CERT_HAS_EXPIRED | X509_V_ERR_CERT_NOT_YET_VALID => {
                self.validation.time_invalid = true
            }
            X509_V_ERR_CERT_REVOKED => self.validation.add("Revoked"),
            X509_V_ERR_INVALID_PURPOSE => self.validation.add("NotValidForUsage"),
            X509_V_ERR_CERT_SIGNATURE_FAILURE => self.validation.add("NotSignatureValid"),
            X509_V_ERR_INVALID_CA
            | X509_V_ERR_PATH_LENGTH_EXCEEDED
            | X509_V_ERR_KEYUSAGE_NO_CERTSIGN => {
                self.validation.add("InvalidBasicConstraints");
            }
            X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION => {
                self.validation.add("HasNotSupportedCriticalExtension")
            }
            X509_V_ERR_INVALID_EXTENSION => self.validation.add("InvalidExtension"),
            _ => self.validation.add("Certificate validation failed"),
        }
    }
}
