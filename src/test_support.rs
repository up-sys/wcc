use std::sync::Arc;

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertifiedIssuer, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub struct TestServer {
    pub listener: TcpListener,
    pub acceptor: TlsAcceptor,
    pub root: CertificateDer<'static>,
    pub leaf: Certificate,
}

impl TestServer {
    pub async fn new(name: &str, expired: bool) -> Self {
        let now = OffsetDateTime::now_utc();
        let mut root = CertificateParams::default();
        root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        root.not_before = now - Duration::days(5);
        root.not_after = now + Duration::days(5);
        root.distinguished_name
            .push(DnType::CommonName, "wcc test CA");
        root.distinguished_name
            .push(DnType::OrganizationName, "wcc tests");
        let root = CertifiedIssuer::self_signed(root, KeyPair::generate().unwrap()).unwrap();
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = now - Duration::days(2);
        params.not_after = if expired {
            now - Duration::days(1)
        } else {
            now + Duration::days(1)
        };
        let key = KeyPair::generate().unwrap();
        let leaf = params.signed_by(&key, &root).unwrap();
        let config = ServerConfig::builder_with_provider(Arc::new(crate::crypto_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone(), root.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        Self {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            acceptor: TlsAcceptor::from(Arc::new(config)),
            root: root.der().clone(),
            leaf,
        }
    }

    pub fn url(&self, host: &str) -> String {
        format!(
            "https://{host}:{}",
            self.listener.local_addr().unwrap().port()
        )
    }
}
