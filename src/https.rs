use bytes::Bytes;
use http::{HeaderValue, Request, Uri, header::STRICT_TRANSPORT_SECURITY};
use http_body_util::Empty;
use hyper_util::{
    client::legacy::{Client as HyperClient, connect::HttpConnector},
    rt::TokioExecutor,
};
use tokio::time::timeout;

use crate::TIMEOUT;

#[cfg(any(target_os = "linux", windows))]
type Connector = hyper_tls::HttpsConnector<HttpConnector>;
#[cfg(not(any(target_os = "linux", windows)))]
type Connector = hyper_rustls::HttpsConnector<HttpConnector>;

pub struct Client(HyperClient<Connector, Empty<Bytes>>);

impl Client {
    pub fn new(extra_roots: &[Vec<u8>]) -> Option<Self> {
        let client = HyperClient::builder(TokioExecutor::new()).build(connector(extra_roots)?);
        Some(Self(client))
    }

    pub async fn hsts_header(&self, uri: Uri) -> Result<Option<HeaderValue>, ()> {
        let request = Request::get(uri).body(Empty::new()).map_err(|_| ())?;
        let response = timeout(TIMEOUT, self.0.request(request))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        Ok(response.headers().get(STRICT_TRANSPORT_SECURITY).cloned())
    }
}

#[cfg(any(target_os = "linux", windows))]
fn connector(extra_roots: &[Vec<u8>]) -> Option<Connector> {
    let mut tls = native_tls::TlsConnector::builder();
    tls.min_protocol_version(Some(native_tls::Protocol::Tlsv10))
        .request_alpns(&["h2", "http/1.1"]);
    for root in extra_roots {
        tls.add_root_certificate(native_tls::Certificate::from_der(root).ok()?);
    }
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    let mut connector = Connector::from((http, tls.build().ok()?.into()));
    connector.https_only(true);
    Some(connector)
}

#[cfg(not(any(target_os = "linux", windows)))]
fn connector(extra_roots: &[Vec<u8>]) -> Option<Connector> {
    use rustls::{ClientConfig, pki_types::CertificateDer};
    use rustls_platform_verifier::Verifier;
    use std::sync::Arc;

    let provider = Arc::new(crate::crypto_provider());
    let roots = extra_roots.iter().cloned().map(CertificateDer::from);
    let verifier = Verifier::new_with_extra_roots(roots, Arc::clone(&provider)).ok()?;
    let tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Some(
        hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .enable_http2()
            .build(),
    )
}
