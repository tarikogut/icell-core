#![forbid(unsafe_code)]
//! TS 29.573 N32-c capability negotiation over verified mutual TLS, loopback only.
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, client::conn::http2 as client_h2, header, server::conn::http2 as server_h2,
    service::service_fn, Method, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::WebPkiClientVerifier,
    ClientConfig, RootCertStore, ServerConfig,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    convert::Infallible,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Notify, Semaphore},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub const CAPABILITY_PATH: &str = "/n32c-handshake/v1/exchange-capability";
const BODY: usize = 4096;
const DEADLINE: Duration = Duration::from_secs(5);
type Reply = Response<Full<Bytes>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidConfiguration,
    InvalidMessage,
    NonLoopback,
    Tls,
    PeerMismatch,
    Transport,
    Timeout,
    HttpStatus(StatusCode),
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlmnId {
    pub mcc: String,
    pub mnc: String,
}
impl PlmnId {
    fn valid(&self) -> bool {
        ["001", "999"].contains(&self.mcc.as_str())
            && [2, 3].contains(&self.mnc.len())
            && self.mnc.bytes().all(|b| b.is_ascii_digit())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SecurityCapability {
    Tls,
    Prins,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecNegotiateReqData {
    pub sender: String,
    pub supported_sec_capability_list: Vec<SecurityCapability>,
    #[serde(rename = "3GppSbiTargetApiRootSupported", default)]
    pub target_api_root_supported: bool,
    pub plmn_id_list: Vec<PlmnId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecNegotiateRspData {
    pub sender: String,
    pub selected_sec_capability: SecurityCapability,
    #[serde(rename = "3GppSbiTargetApiRootSupported", default)]
    pub target_api_root_supported: bool,
    pub plmn_id_list: Vec<PlmnId>,
}

#[derive(Debug, Clone)]
pub struct Endpoint {
    fqdn: String,
    plmns: BTreeSet<PlmnId>,
}
fn fqdn(s: &str) -> bool {
    // Only reserved testing names; no real network domains.
    s.len() <= 253
        && s.ends_with(".test")
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn plmns(values: &[PlmnId]) -> Option<BTreeSet<PlmnId>> {
    if values.is_empty() || values.len() > 8 || values.iter().any(|p| !p.valid()) {
        return None;
    }
    let set: BTreeSet<_> = values.iter().cloned().collect();
    (set.len() == values.len()).then_some(set)
}
impl Endpoint {
    pub fn new(fqdn_name: String, values: Vec<PlmnId>) -> Result<Self, Error> {
        if !fqdn(&fqdn_name) {
            return Err(Error::InvalidConfiguration);
        }
        Ok(Self {
            fqdn: fqdn_name,
            plmns: plmns(&values).ok_or(Error::InvalidConfiguration)?,
        })
    }
    fn request(&self) -> SecNegotiateReqData {
        SecNegotiateReqData {
            sender: self.fqdn.clone(),
            supported_sec_capability_list: vec![SecurityCapability::Tls],
            target_api_root_supported: false,
            plmn_id_list: self.plmns.iter().cloned().collect(),
        }
    }
    fn response(&self) -> SecNegotiateRspData {
        SecNegotiateRspData {
            sender: self.fqdn.clone(),
            selected_sec_capability: SecurityCapability::Tls,
            target_api_root_supported: false,
            plmn_id_list: self.plmns.iter().cloned().collect(),
        }
    }
}

/// Explicit pin of the authenticated peer leaf certificate and exact associated FQDN/PLMN set.
/// Certificate trust chains are independently verified by rustls.
#[derive(Clone)]
pub struct Peer {
    endpoint: Endpoint,
    leaf: CertificateDer<'static>,
}
impl Peer {
    pub fn new(endpoint: Endpoint, leaf: CertificateDer<'static>) -> Result<Self, Error> {
        if leaf.is_empty() || leaf.len() > 16 * 1024 {
            return Err(Error::InvalidConfiguration);
        }
        Ok(Self { endpoint, leaf })
    }
}
pub struct TlsMaterial {
    pub ca: CertificateDer<'static>,
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}
/// Opaque TLS selection context: constructed only after authenticated N32-c success.
/// Certificate equality is a deliberately stricter local correlation rule than
/// the standard's separate certificate PLMN extension check (not implemented).
#[derive(Clone)]
pub struct TlsContext {
    local: Endpoint,
    peer: Peer,
    local_leaf: CertificateDer<'static>,
    issued: std::time::Instant,
}
impl TlsContext {
    fn new(local: Endpoint, peer: Peer, local_leaf: CertificateDer<'static>) -> Self {
        Self {
            local,
            peer,
            local_leaf,
            issued: std::time::Instant::now(),
        }
    }
    pub fn valid(&self) -> bool {
        self.issued.elapsed() < Duration::from_secs(300)
    }
    pub fn peer_name(&self) -> &str {
        &self.peer.endpoint.fqdn
    }
    pub fn local_name(&self) -> &str {
        &self.local.fqdn
    }
    pub fn peer_certificate_matches(&self, certs: Option<&[CertificateDer<'_>]>) -> bool {
        self.valid() && peer_matches(certs, &self.peer)
    }
    fn check_material(&self, material: &TlsMaterial) -> Result<(), Error> {
        if !self.valid()
            || material.chain.first().map(|c| c.as_ref()) != Some(self.local_leaf.as_ref())
        {
            return Err(Error::PeerMismatch);
        }
        Ok(())
    }
    /// Build only the verified, h2/TLS1.3 server configuration with the same
    /// certificate used for N32-c; the caller still enforces peer pin per connection.
    pub fn forwarding_server_config(&self, material: TlsMaterial) -> Result<ServerConfig, Error> {
        self.check_material(&material)?;
        server_config(material)
    }
    pub fn forwarding_client_config(&self, material: TlsMaterial) -> Result<ClientConfig, Error> {
        self.check_material(&material)?;
        client_config(material)
    }
}

/// One bounded, ephemeral authenticated context for a statically configured peer.
#[derive(Clone, Default)]
pub struct ContextStore(Arc<std::sync::Mutex<Option<TlsContext>>>);
impl ContextStore {
    pub fn current(&self) -> Option<TlsContext> {
        self.0
            .lock()
            .ok()?
            .as_ref()
            .filter(|ctx| ctx.valid())
            .cloned()
    }
    fn select(&self, context: TlsContext) {
        if let Ok(mut entry) = self.0.lock() {
            *entry = Some(context);
        }
    }
}
fn roots(material: &TlsMaterial) -> Result<RootCertStore, Error> {
    let mut roots = RootCertStore::empty();
    roots
        .add(material.ca.clone())
        .map_err(|_| Error::InvalidConfiguration)?;
    if material.chain.is_empty() || material.chain.len() > 4 {
        return Err(Error::InvalidConfiguration);
    }
    Ok(roots)
}
fn server_config(material: TlsMaterial) -> Result<ServerConfig, Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots(&material)?), provider.clone())
            .build()
            .map_err(|_| Error::InvalidConfiguration)?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::InvalidConfiguration)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(material.chain, material.key)
        .map_err(|_| Error::InvalidConfiguration)?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.send_tls13_tickets = 0;
    Ok(config)
}
fn client_config(material: TlsMaterial) -> Result<ClientConfig, Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = roots(&material)?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::InvalidConfiguration)?
        .with_root_certificates(roots)
        .with_client_auth_cert(material.chain, material.key)
        .map_err(|_| Error::InvalidConfiguration)?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}
fn peer_matches(certs: Option<&[CertificateDer<'_>]>, peer: &Peer) -> bool {
    certs
        .and_then(|c| c.first())
        .is_some_and(|c| c.as_ref() == peer.leaf.as_ref())
}
fn reply(code: StatusCode, data: Bytes, media: &str) -> Reply {
    Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, media)
        .body(Full::new(data))
        .expect("static valid headers")
}
fn problem(code: StatusCode, detail: &str) -> Reply {
    reply(
        code,
        Bytes::from(serde_json::json!({"status": code.as_u16(), "detail": detail}).to_string()),
        "application/problem+json",
    )
}
fn validate_message(request: &SecNegotiateReqData, peer: &Peer) -> Result<(), StatusCode> {
    if !fqdn(&request.sender)
        || request.supported_sec_capability_list.is_empty()
        || request.supported_sec_capability_list.len() > 2
        || (request.supported_sec_capability_list.len() == 2
            && request.supported_sec_capability_list[0] == request.supported_sec_capability_list[1])
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let values = plmns(&request.plmn_id_list).ok_or(StatusCode::BAD_REQUEST)?;
    if request.sender != peer.endpoint.fqdn || values != peer.endpoint.plmns {
        return Err(StatusCode::FORBIDDEN);
    }
    if !request
        .supported_sec_capability_list
        .contains(&SecurityCapability::Tls)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

async fn request(req: Request<Incoming>, local: Endpoint, peer: Peer) -> Reply {
    if req.method() != Method::POST {
        return problem(StatusCode::METHOD_NOT_ALLOWED, "POST required");
    }
    if req.uri().path() != CAPABILITY_PATH || req.uri().query().is_some() {
        return problem(StatusCode::NOT_FOUND, "unsupported endpoint");
    }
    if req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "application/json required",
        );
    }
    let body = match timeout(DEADLINE, Limited::new(req.into_body(), BODY).collect()).await {
        Ok(Ok(data)) => data.to_bytes(),
        Ok(Err(_)) => return problem(StatusCode::PAYLOAD_TOO_LARGE, "invalid or oversized body"),
        Err(_) => return problem(StatusCode::REQUEST_TIMEOUT, "body timed out"),
    };
    let req: SecNegotiateReqData = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return problem(
                StatusCode::BAD_REQUEST,
                "malformed security capability request",
            )
        }
    };
    if let Err(code) = validate_message(&req, &peer) {
        return problem(
            code,
            "unsupported capability or unauthorized peer identity/PLMN",
        );
    }
    match serde_json::to_vec(&local.response()) {
        Ok(data) => reply(StatusCode::OK, Bytes::from(data), "application/json"),
        Err(_) => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "response encoding failed",
        ),
    }
}

/// The caller supplies ephemeral lab material. Binds no interface itself; only
/// a previously-bound loopback listener is accepted. No cleartext connection path.
pub async fn serve(
    listener: TcpListener,
    local: Endpoint,
    peer: Peer,
    material: TlsMaterial,
) -> Result<(), Error> {
    serve_inner(listener, local, peer, material, None).await
}

/// As serve, and retains a short-lived TLS selection context on successful exchange.
pub async fn serve_with_context(
    listener: TcpListener,
    local: Endpoint,
    peer: Peer,
    material: TlsMaterial,
    store: ContextStore,
) -> Result<(), Error> {
    serve_inner(listener, local, peer, material, Some(store)).await
}
async fn serve_inner(
    listener: TcpListener,
    local: Endpoint,
    peer: Peer,
    material: TlsMaterial,
    store: Option<ContextStore>,
) -> Result<(), Error> {
    if !listener
        .local_addr()
        .map_err(|_| Error::Transport)?
        .ip()
        .is_loopback()
    {
        return Err(Error::NonLoopback);
    }
    let local_leaf = material
        .chain
        .first()
        .ok_or(Error::InvalidConfiguration)?
        .clone();
    let acceptor = TlsAcceptor::from(Arc::new(server_config(material)?));
    let slots = Arc::new(Semaphore::new(8));
    loop {
        let (stream, remote) = listener.accept().await.map_err(|_| Error::Transport)?;
        if !remote.ip().is_loopback() {
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let (a, local, peer) = (acceptor.clone(), local.clone(), peer.clone());
        let store = store.clone();
        let local_leaf = local_leaf.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls)) = timeout(DEADLINE, a.accept(stream)).await else {
                return;
            };
            let (_, session) = tls.get_ref();
            if session.alpn_protocol() != Some(b"h2")
                || !peer_matches(session.peer_certificates(), &peer)
            {
                return;
            }
            let done = Arc::new(Notify::new());
            let seen = Arc::new(AtomicBool::new(false));
            let notify = done.clone();
            let mut builder = server_h2::Builder::new(TokioExecutor::new());
            builder.max_concurrent_streams(1).max_header_list_size(8192);
            let conn = builder.serve_connection(
                TokioIo::new(tls),
                service_fn(move |req| {
                    let (local, peer, done, seen) =
                        (local.clone(), peer.clone(), notify.clone(), seen.clone());
                    let store = store.clone();
                    let local_leaf = local_leaf.clone();
                    async move {
                        let out = if seen.swap(true, Ordering::AcqRel) {
                            problem(
                                StatusCode::BAD_REQUEST,
                                "one capability exchange per connection",
                            )
                        } else {
                            let out = request(req, local.clone(), peer.clone()).await;
                            if out.status() == StatusCode::OK {
                                if let Some(store) = store {
                                    store.select(TlsContext::new(local, peer, local_leaf));
                                }
                            }
                            out
                        };
                        done.notify_one();
                        Ok::<_, Infallible>(out)
                    }
                }),
            );
            tokio::pin!(conn);
            // TLS selected: close this N32-c HTTP/2 connection after response.
            let _ = timeout(DEADLINE * 2, async {
                tokio::select! {
                    _ = &mut conn => {}
                    _ = done.notified() => {
                        conn.as_mut().graceful_shutdown();
                        let _ = conn.await;
                    }
                }
            })
            .await;
        });
    }
}

async fn exchange_raw(
    addr: SocketAddr,
    peer: &Peer,
    material: TlsMaterial,
    body: Vec<u8>,
) -> Result<SecNegotiateRspData, Error> {
    if !addr.ip().is_loopback() {
        return Err(Error::NonLoopback);
    }
    if body.len() > BODY {
        return Err(Error::InvalidMessage);
    }
    let name = ServerName::try_from(peer.endpoint.fqdn.clone())
        .map_err(|_| Error::InvalidConfiguration)?;
    let connector = TlsConnector::from(Arc::new(client_config(material)?));
    let stream = timeout(DEADLINE, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let tls = timeout(DEADLINE, connector.connect(name, stream))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Tls)?;
    let (_, session) = tls.get_ref();
    if session.alpn_protocol() != Some(b"h2") || !peer_matches(session.peer_certificates(), peer) {
        return Err(Error::PeerMismatch);
    }
    let mut builder = client_h2::Builder::new(TokioExecutor::new());
    builder.max_header_list_size(8192);
    let (mut sender, conn) = timeout(DEADLINE, builder.handshake(TokioIo::new(tls)))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let outcome = timeout(DEADLINE, async {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("https://{}{CAPABILITY_PATH}", peer.endpoint.fqdn))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| Error::InvalidMessage)?;
        sender.ready().await.map_err(|_| Error::Transport)?;
        let res = sender
            .send_request(req)
            .await
            .map_err(|_| Error::Transport)?;
        if res.version() != hyper::Version::HTTP_2 {
            return Err(Error::InvalidMessage);
        }
        if res.status() != StatusCode::OK {
            return Err(Error::HttpStatus(res.status()));
        }
        if res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some("application/json")
        {
            return Err(Error::InvalidMessage);
        }
        let body = Limited::new(res.into_body(), BODY)
            .collect()
            .await
            .map_err(|_| Error::InvalidMessage)?
            .to_bytes();
        let response: SecNegotiateRspData =
            serde_json::from_slice(&body).map_err(|_| Error::InvalidMessage)?;
        if response.sender != peer.endpoint.fqdn
            || plmns(&response.plmn_id_list).as_ref() != Some(&peer.endpoint.plmns)
            || response.selected_sec_capability != SecurityCapability::Tls
            || response.target_api_root_supported
        {
            return Err(Error::PeerMismatch);
        }
        Ok(response)
    })
    .await;
    drop(sender);
    task.abort();
    outcome.map_err(|_| Error::Timeout)?
}

/// Perform a single mutually authenticated TLS-only exchange and close.
/// The return value is a negotiated capability, not an N32-f forwarding session.
pub async fn exchange(
    addr: SocketAddr,
    local: &Endpoint,
    peer: &Peer,
    material: TlsMaterial,
) -> Result<SecNegotiateRspData, Error> {
    let body = serde_json::to_vec(&local.request()).map_err(|_| Error::InvalidMessage)?;
    exchange_raw(addr, peer, material, body).await
}

/// Return the negotiated TLS selection and its certificate-correlated context.
pub async fn exchange_with_context(
    addr: SocketAddr,
    local: &Endpoint,
    peer: &Peer,
    material: TlsMaterial,
) -> Result<(SecNegotiateRspData, TlsContext), Error> {
    let local_leaf = material
        .chain
        .first()
        .ok_or(Error::InvalidConfiguration)?
        .clone();
    let response = exchange(addr, local, peer, material).await?;
    Ok((
        response,
        TlsContext::new(local.clone(), peer.clone(), local_leaf),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::pki_types::PrivatePkcs8KeyDer;
    struct Ca {
        cert: Certificate,
        key: KeyPair,
    }
    impl Ca {
        fn new() -> Self {
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::CrlSign,
                KeyUsagePurpose::DigitalSignature,
            ];
            let key = KeyPair::generate().unwrap();
            let cert = params.self_signed(&key).unwrap();
            Self { cert, key }
        }
        fn leaf(&self, name: &str, usage: ExtendedKeyUsagePurpose) -> TlsMaterial {
            let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
            params.extended_key_usages = vec![usage];
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            let key = KeyPair::generate().unwrap();
            let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
            TlsMaterial {
                ca: self.cert.der().clone(),
                chain: vec![cert.der().clone()],
                key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            }
        }
    }
    fn clone_material(m: &TlsMaterial) -> TlsMaterial {
        TlsMaterial {
            ca: m.ca.clone(),
            chain: m.chain.clone(),
            key: m.key.clone_key(),
        }
    }
    fn endpoint(name: &str, mcc: &str, mnc: &str) -> Endpoint {
        Endpoint::new(
            name.into(),
            vec![PlmnId {
                mcc: mcc.into(),
                mnc: mnc.into(),
            }],
        )
        .unwrap()
    }
    #[tokio::test]
    async fn real_mtls_h2_exchange_peer_plmn_and_capability_checks() {
        let ca = Ca::new();
        let server = endpoint("sepp-a.test", "001", "01");
        let client = endpoint("sepp-b.test", "999", "007");
        let server_material = ca.leaf(&server.fqdn, ExtendedKeyUsagePurpose::ServerAuth);
        let client_material = ca.leaf(&client.fqdn, ExtendedKeyUsagePurpose::ClientAuth);
        let server_peer = Peer::new(server.clone(), server_material.chain[0].clone()).unwrap();
        let client_peer = Peer::new(client.clone(), client_material.chain[0].clone()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let running = tokio::spawn(serve(
            listener,
            server.clone(),
            client_peer,
            server_material,
        ));
        let response = exchange(
            addr,
            &client,
            &server_peer,
            clone_material(&client_material),
        )
        .await
        .unwrap();
        assert_eq!(response, server.response());
        let mut bad = client.request();
        bad.sender = "impostor.test".into();
        assert_eq!(
            exchange_raw(
                addr,
                &server_peer,
                clone_material(&client_material),
                serde_json::to_vec(&bad).unwrap()
            )
            .await,
            Err(Error::HttpStatus(StatusCode::FORBIDDEN))
        );
        let mut bad = client.request();
        bad.plmn_id_list[0].mnc = "008".into();
        assert_eq!(
            exchange_raw(
                addr,
                &server_peer,
                clone_material(&client_material),
                serde_json::to_vec(&bad).unwrap()
            )
            .await,
            Err(Error::HttpStatus(StatusCode::FORBIDDEN))
        );
        let mut bad = client.request();
        bad.supported_sec_capability_list = vec![SecurityCapability::Prins];
        assert_eq!(
            exchange_raw(
                addr,
                &server_peer,
                clone_material(&client_material),
                serde_json::to_vec(&bad).unwrap()
            )
            .await,
            Err(Error::HttpStatus(StatusCode::FORBIDDEN))
        );
        let mut both = client.request();
        both.supported_sec_capability_list
            .push(SecurityCapability::Prins);
        both.target_api_root_supported = true;
        assert_eq!(
            exchange_raw(
                addr,
                &server_peer,
                clone_material(&client_material),
                serde_json::to_vec(&both).unwrap()
            )
            .await
            .unwrap(),
            server.response()
        );
        // Trusted CA but different leaf certificate with the same claimed FQDN must fail.
        let wrong_leaf = ca.leaf(&client.fqdn, ExtendedKeyUsagePurpose::ClientAuth);
        assert!(exchange(addr, &client, &server_peer, wrong_leaf)
            .await
            .is_err());
        // Wrong server trust root, no verifier bypass.
        let wrong_ca = Ca::new();
        let wrong_trust = TlsMaterial {
            ca: wrong_ca.cert.der().clone(),
            ..clone_material(&client_material)
        };
        assert!(matches!(
            exchange(addr, &client, &server_peer, wrong_trust).await,
            Err(Error::Tls)
        ));
        running.abort();
    }
    #[tokio::test]
    async fn refuses_public_listener_and_client() {
        let ca = Ca::new();
        let local = endpoint("sepp-a.test", "001", "01");
        let peer_ep = endpoint("sepp-b.test", "999", "007");
        let server = ca.leaf(&local.fqdn, ExtendedKeyUsagePurpose::ServerAuth);
        let client = ca.leaf(&peer_ep.fqdn, ExtendedKeyUsagePurpose::ClientAuth);
        let peer = Peer::new(peer_ep.clone(), client.chain[0].clone()).unwrap();
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        assert_eq!(
            serve(listener, local, peer, server).await,
            Err(Error::NonLoopback)
        );
        let server = ca.leaf("sepp-a.test", ExtendedKeyUsagePurpose::ServerAuth);
        let remote = Peer::new(
            endpoint("sepp-a.test", "001", "01"),
            server.chain[0].clone(),
        )
        .unwrap();
        assert_eq!(
            exchange("192.0.2.1:443".parse().unwrap(), &peer_ep, &remote, client).await,
            Err(Error::NonLoopback)
        );
    }
    #[test]
    fn exact_standard_fields_and_validation() {
        let ep = endpoint("sepp-b.test", "999", "007");
        let json = serde_json::to_value(ep.request()).unwrap();
        assert_eq!(json["sender"], "sepp-b.test");
        assert_eq!(json["supportedSecCapabilityList"][0], "TLS");
        assert_eq!(json["3GppSbiTargetApiRootSupported"], false);
        assert_eq!(json["plmnIdList"][0]["mnc"], "007");
        assert!(Endpoint::new(
            "sepp.example.com".into(),
            vec![PlmnId {
                mcc: "001".into(),
                mnc: "01".into()
            }]
        )
        .is_err());
        assert!(Endpoint::new(
            "sepp.test".into(),
            vec![PlmnId {
                mcc: "286".into(),
                mnc: "01".into()
            }]
        )
        .is_err());
        assert!(Endpoint::new(
            "sepp.test".into(),
            vec![PlmnId {
                mcc: "999".into(),
                mnc: "7".into()
            }]
        )
        .is_err());
    }
}
