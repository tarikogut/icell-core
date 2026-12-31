#![forbid(unsafe_code)]
//! Bounded direct-SEPP PRINS negotiation and protected request/response relay.
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, client::conn::http2 as ch2, header, server::conn::http2 as sh2,
    service::service_fn, Method, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use icell_prins::{
    Channel, Direction, Master, Policy, RequestData, ResponseChannel, ResponseData, ResponsePolicy,
};
use icell_sepp::{PlmnId, TlsMaterial};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::{
    pki_types::{CertificateDer, ServerName},
    server::WebPkiClientVerifier,
    ClientConfig, RootCertStore, ServerConfig,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Notify,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
pub const CAP: &str = "/n32c-handshake/v1/exchange-capability";
pub const PARAMS: &str = "/n32c-handshake/v1/exchange-params";
pub const TERMINATE: &str = "/n32c-handshake/v1/n32f-terminate";
pub const PROCESS: &str = "/n32f-forward/v1/n32f-process";
const DEADLINE: Duration = Duration::from_secs(5);
const MAX: usize = 32768;
type Reply = Response<Full<Bytes>>;
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    NonLoopback,
    Configuration,
    Tls,
    Peer,
    Transport,
    Timeout,
    Protocol,
    Negotiation,
    Crypto,
    Http(StatusCode),
    Expired,
}
#[derive(Clone)]
pub struct Identity {
    fqdn: String,
    plmn: PlmnId,
    leaf: CertificateDer<'static>,
}
impl Identity {
    pub fn new(fqdn: &str, plmn: PlmnId, leaf: CertificateDer<'static>) -> Result<Self, Error> {
        if !fqdn.ends_with(".test")
            || fqdn.len() > 253
            || !fqdn.split('.').all(|p| {
                !p.is_empty()
                    && p.len() <= 63
                    && p.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            || !["001", "999"].contains(&plmn.mcc.as_str())
            || ![2, 3].contains(&plmn.mnc.len())
            || !plmn.mnc.bytes().all(|b| b.is_ascii_digit())
            || leaf.is_empty()
            || leaf.len() > 16384
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            fqdn: fqdn.into(),
            plmn,
            leaf,
        })
    }
    fn verifies(&self, certs: Option<&[CertificateDer<'_>]>) -> bool {
        certs
            .and_then(|c| c.first())
            .is_some_and(|c| c.as_ref() == self.leaf.as_ref())
    }
}
#[derive(Clone)]
pub struct Pair {
    pub local: Identity,
    pub peer: Identity,
}
impl Pair {
    fn local_material(&self, m: &TlsMaterial) -> bool {
        self.local.verifies(Some(&m.chain))
    }
}
pub struct Policies {
    pub send_request: Policy,
    pub receive_request: Policy,
    pub send_response: ResponsePolicy,
    pub receive_response: ResponsePolicy,
}
fn roots(m: &TlsMaterial) -> Result<RootCertStore, Error> {
    let mut r = RootCertStore::empty();
    r.add(m.ca.clone()).map_err(|_| Error::Configuration)?;
    Ok(r)
}
#[allow(deprecated)]
fn server_config(pair: &Pair, m: TlsMaterial) -> Result<ServerConfig, Error> {
    if !pair.local_material(&m) {
        return Err(Error::Peer);
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let v = WebPkiClientVerifier::builder_with_provider(Arc::new(roots(&m)?), provider.clone())
        .build()
        .map_err(|_| Error::Configuration)?;
    let mut c = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::Configuration)?
        .with_client_cert_verifier(v)
        .with_single_cert(m.chain, m.key)
        .map_err(|_| Error::Configuration)?;
    c.alpn_protocols = vec![b"h2".to_vec()];
    c.send_tls13_tickets = 0;
    Ok(c)
}
#[allow(deprecated)]
fn client_config(pair: &Pair, m: TlsMaterial) -> Result<ClientConfig, Error> {
    if !pair.local_material(&m) {
        return Err(Error::Peer);
    }
    let r = roots(&m)?;
    let mut c =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| Error::Configuration)?
            .with_root_certificates(r)
            .with_client_auth_cert(m.chain, m.key)
            .map_err(|_| Error::Configuration)?;
    c.alpn_protocols = vec![b"h2".to_vec()];
    c.resumption = rustls::client::Resumption::disabled();
    Ok(c)
}
fn local(addr: SocketAddr) -> Result<(), Error> {
    if !addr.ip().is_loopback() {
        Err(Error::NonLoopback)
    } else {
        Ok(())
    }
}
fn context_id() -> Result<[u8; 8], Error> {
    let mut id = [0; 8];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| Error::Crypto)?;
    if id == [0; 8] {
        return Err(Error::Crypto);
    }
    Ok(id)
}
fn hex(b: [u8; 8]) -> String {
    b.iter().map(|i| format!("{i:02x}")).collect()
}
fn parse_id(s: &str) -> Result<[u8; 8], Error> {
    if s.len() != 16 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Negotiation);
    }
    let mut b = [0; 8];
    for i in 0..8 {
        b[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| Error::Negotiation)?;
    }
    if b == [0; 8] {
        return Err(Error::Negotiation);
    }
    Ok(b)
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CapRequest {
    sender: String,
    supported_sec_capability_list: Vec<String>,
    plmn_id_list: Vec<PlmnId>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CapResponse {
    sender: String,
    selected_sec_capability: String,
    plmn_id_list: Vec<PlmnId>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ParamsRequest {
    sender: String,
    n32f_context_id: String,
    jwe_cipher_suite_list: Vec<String>,
    jws_cipher_suite_list: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ParamsResponse {
    sender: String,
    n32f_context_id: String,
    selected_jwe_cipher_suite: String,
    selected_jws_cipher_suite: String,
}
fn reply(code: StatusCode, body: Vec<u8>) -> Reply {
    Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}
fn bad(code: StatusCode) -> Reply {
    reply(
        code,
        serde_json::to_vec(&json!({"status":code.as_u16()})).unwrap(),
    )
}
fn good<T: Serialize>(data: &T) -> Reply {
    match serde_json::to_vec(data) {
        Ok(v) => reply(StatusCode::OK, v),
        Err(_) => bad(StatusCode::INTERNAL_SERVER_ERROR),
    }
}
async fn read(req: Request<Incoming>, path: &str) -> Result<Bytes, Error> {
    if req.method() != Method::POST
        || req.uri().path() != path
        || req.uri().query().is_some()
        || req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some("application/json")
    {
        return Err(Error::Protocol);
    }
    timeout(DEADLINE, Limited::new(req.into_body(), MAX).collect())
        .await
        .map_err(|_| Error::Timeout)?
        .map(|b| b.to_bytes())
        .map_err(|_| Error::Protocol)
}
type Sender = ch2::SendRequest<Full<Bytes>>;
async fn post(
    sender: &mut Sender,
    authority: &str,
    path: &str,
    bytes: Vec<u8>,
) -> Result<Bytes, Error> {
    if bytes.len() > MAX {
        return Err(Error::Protocol);
    }
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{authority}{path}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(bytes)))
        .map_err(|_| Error::Protocol)?;
    timeout(DEADLINE, async {
        sender.ready().await.map_err(|_| Error::Transport)?;
        let res = sender
            .send_request(req)
            .await
            .map_err(|_| Error::Transport)?;
        if res.version() != hyper::Version::HTTP_2 {
            return Err(Error::Protocol);
        }
        if res.status() != StatusCode::OK {
            return Err(Error::Http(res.status()));
        }
        if res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some("application/json")
        {
            return Err(Error::Protocol);
        }
        Limited::new(res.into_body(), MAX)
            .collect()
            .await
            .map(|b| b.to_bytes())
            .map_err(|_| Error::Protocol)
    })
    .await
    .map_err(|_| Error::Timeout)?
}
async fn connect(
    pair: &Pair,
    addr: SocketAddr,
    m: TlsMaterial,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, Error> {
    local(addr)?;
    let c = client_config(pair, m)?;
    let stream = timeout(DEADLINE, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let name = ServerName::try_from(pair.peer.fqdn.clone()).map_err(|_| Error::Configuration)?;
    let tls = timeout(
        DEADLINE,
        TlsConnector::from(Arc::new(c)).connect(name, stream),
    )
    .await
    .map_err(|_| Error::Timeout)?
    .map_err(|_| Error::Tls)?;
    let (_, s) = tls.get_ref();
    if s.alpn_protocol() != Some(b"h2") || !pair.peer.verifies(s.peer_certificates()) {
        return Err(Error::Peer);
    }
    Ok(tls)
}
async fn accept(
    pair: &Pair,
    l: &TcpListener,
    m: TlsMaterial,
) -> Result<tokio_rustls::server::TlsStream<TcpStream>, Error> {
    local(l.local_addr().map_err(|_| Error::Transport)?)?;
    let c = server_config(pair, m)?;
    let (stream, peer) = timeout(DEADLINE, l.accept())
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    local(peer)?;
    let tls = timeout(DEADLINE, TlsAcceptor::from(Arc::new(c)).accept(stream))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Tls)?;
    let (_, s) = tls.get_ref();
    if s.alpn_protocol() != Some(b"h2") || !pair.peer.verifies(s.peer_certificates()) {
        return Err(Error::Peer);
    }
    Ok(tls)
}
struct Lifecycle {
    local: [u8; 8],
    remote: [u8; 8],
    issued: Instant,
    closed: AtomicBool,
    drain: tokio::sync::RwLock<()>,
}
impl Lifecycle {
    fn check(&self, poisoned: bool) -> Result<(), Error> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::Expired);
        }
        fresh(self.issued, poisoned)
    }
    async fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let _drain = self.drain.write().await;
    }
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ContextInfo {
    n32f_context_id: String,
}
pub struct Outgoing {
    pair: Pair,
    tx: Channel,
    rx: ResponseChannel,
    life: Arc<Lifecycle>,
    poisoned: bool,
}
pub struct IncomingRelay {
    inner: Arc<tokio::sync::Mutex<IncomingState>>,
}
struct IncomingState {
    pair: Pair,
    rx: Channel,
    tx: ResponseChannel,
    life: Arc<Lifecycle>,
    poisoned: bool,
}
pub struct Negotiated {
    pub outgoing: Outgoing,
    pub incoming: IncomingRelay,
}
fn channels(
    pair: Pair,
    secret: [u8; 64],
    local: [u8; 8],
    remote: [u8; 8],
    initiator: bool,
    p: Policies,
) -> Result<Negotiated, Error> {
    if local == remote {
        return Err(Error::Negotiation);
    }
    let mut master = Master::from_exporter(secret);
    let (sr, rr, ss, rs) = if initiator {
        (
            Direction::ParallelRequest,
            Direction::ReverseRequest,
            Direction::ReverseResponse,
            Direction::ParallelResponse,
        )
    } else {
        (
            Direction::ReverseRequest,
            Direction::ParallelRequest,
            Direction::ParallelResponse,
            Direction::ReverseResponse,
        )
    };
    let life = Arc::new(Lifecycle {
        local,
        remote,
        issued: Instant::now(),
        closed: AtomicBool::new(false),
        drain: tokio::sync::RwLock::new(()),
    });
    let outgoing = Outgoing {
        pair: pair.clone(),
        tx: master
            .request_channel(remote, sr, p.send_request)
            .map_err(|_| Error::Crypto)?,
        rx: master
            .response_channel(local, rs, p.receive_response)
            .map_err(|_| Error::Crypto)?,
        life: life.clone(),
        poisoned: false,
    };
    let incoming = IncomingRelay {
        inner: Arc::new(tokio::sync::Mutex::new(IncomingState {
            pair,
            rx: master
                .request_channel(local, rr, p.receive_request)
                .map_err(|_| Error::Crypto)?,
            tx: master
                .response_channel(remote, ss, p.send_response)
                .map_err(|_| Error::Crypto)?,
            life,
            poisoned: false,
        })),
    };
    Ok(Negotiated { outgoing, incoming })
}
async fn handshake_h2(
    tls: tokio_rustls::client::TlsStream<TcpStream>,
) -> Result<(Sender, tokio::task::JoinHandle<()>), Error> {
    let mut b = ch2::Builder::new(TokioExecutor::new());
    b.max_header_list_size(8192);
    let (s, c) = timeout(DEADLINE, b.handshake(TokioIo::new(tls)))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    Ok((
        s,
        tokio::spawn(async move {
            let _ = c.await;
        }),
    ))
}
/// Capability and cipher negotiation occur on a single mutually authenticated
/// TLS connection; master bytes are the actual TLS exporter output.
pub async fn negotiate_client(
    addr: SocketAddr,
    pair: Pair,
    m: TlsMaterial,
    policy: Policies,
) -> Result<Negotiated, Error> {
    let tls = connect(&pair, addr, m).await?;
    let secret = tls
        .get_ref()
        .1
        .export_keying_material([0u8; 64], b"EXPORTER_3GPP_N32_MASTER", Some(b""))
        .map_err(|_| Error::Crypto)?;
    let local_id = context_id()?;
    let (mut sender, driver) = handshake_h2(tls).await?;
    let result = async {
        let req = CapRequest {
            sender: pair.local.fqdn.clone(),
            supported_sec_capability_list: vec!["PRINS".into()],
            plmn_id_list: vec![pair.local.plmn.clone()],
        };
        let rsp: CapResponse = serde_json::from_slice(
            &post(
                &mut sender,
                &pair.peer.fqdn,
                CAP,
                serde_json::to_vec(&req).unwrap(),
            )
            .await?,
        )
        .map_err(|_| Error::Negotiation)?;
        if rsp.sender != pair.peer.fqdn
            || rsp.selected_sec_capability != "PRINS"
            || rsp.plmn_id_list != vec![pair.peer.plmn.clone()]
        {
            return Err(Error::Negotiation);
        }
        let req = ParamsRequest {
            sender: pair.local.fqdn.clone(),
            n32f_context_id: hex(local_id),
            jwe_cipher_suite_list: vec!["A128GCM".into()],
            jws_cipher_suite_list: vec!["ES256".into()],
        };
        let rsp: ParamsResponse = serde_json::from_slice(
            &post(
                &mut sender,
                &pair.peer.fqdn,
                PARAMS,
                serde_json::to_vec(&req).unwrap(),
            )
            .await?,
        )
        .map_err(|_| Error::Negotiation)?;
        if rsp.sender != pair.peer.fqdn
            || rsp.selected_jwe_cipher_suite != "A128GCM"
            || rsp.selected_jws_cipher_suite != "ES256"
        {
            return Err(Error::Negotiation);
        }
        channels(
            pair,
            secret,
            local_id,
            parse_id(&rsp.n32f_context_id)?,
            true,
            policy,
        )
    }
    .await;
    drop(sender);
    driver.abort();
    result
}
struct Stage {
    cap: bool,
    remote: Option<[u8; 8]>,
}
/// A single negotiated peer per service invocation; no new context on bad stage.
pub async fn negotiate_server(
    l: TcpListener,
    pair: Pair,
    m: TlsMaterial,
    policy: Policies,
) -> Result<Negotiated, Error> {
    let tls = accept(&pair, &l, m).await?;
    let secret = tls
        .get_ref()
        .1
        .export_keying_material([0u8; 64], b"EXPORTER_3GPP_N32_MASTER", Some(b""))
        .map_err(|_| Error::Crypto)?;
    let local_id = context_id()?;
    let state = Arc::new(Mutex::new(Stage {
        cap: false,
        remote: None,
    }));
    let done = Arc::new(Notify::new());
    let ss = state.clone();
    let dd = done.clone();
    let p = pair.clone();
    let mut b = sh2::Builder::new(TokioExecutor::new());
    b.max_concurrent_streams(1).max_header_list_size(8192);
    let connection = b.serve_connection(
        TokioIo::new(tls),
        service_fn(move |req: Request<Incoming>| {
            let (s, d, p) = (ss.clone(), dd.clone(), p.clone());
            async move {
                let path = req.uri().path().to_owned();
                let out = match read(req, &path).await {
                    Err(_) => bad(StatusCode::BAD_REQUEST),
                    Ok(body) => {
                        let mut st = s.lock().unwrap();
                        match path.as_str() {
                            CAP if !st.cap => match serde_json::from_slice::<CapRequest>(&body) {
                                Ok(r)
                                    if r.sender == p.peer.fqdn
                                        && r.plmn_id_list == vec![p.peer.plmn.clone()]
                                        && r.supported_sec_capability_list == vec!["PRINS"] =>
                                {
                                    st.cap = true;
                                    good(&CapResponse {
                                        sender: p.local.fqdn.clone(),
                                        selected_sec_capability: "PRINS".into(),
                                        plmn_id_list: vec![p.local.plmn.clone()],
                                    })
                                }
                                _ => bad(StatusCode::FORBIDDEN),
                            },
                            PARAMS if st.cap && st.remote.is_none() => {
                                match serde_json::from_slice::<ParamsRequest>(&body) {
                                    Ok(r)
                                        if r.sender == p.peer.fqdn
                                            && r.jwe_cipher_suite_list == vec!["A128GCM"]
                                            && r.jws_cipher_suite_list == vec!["ES256"] =>
                                    {
                                        match parse_id(&r.n32f_context_id) {
                                            Ok(remote) if remote != local_id => {
                                                st.remote = Some(remote);
                                                d.notify_one();
                                                good(&ParamsResponse {
                                                    sender: p.local.fqdn.clone(),
                                                    n32f_context_id: hex(local_id),
                                                    selected_jwe_cipher_suite: "A128GCM".into(),
                                                    selected_jws_cipher_suite: "ES256".into(),
                                                })
                                            }
                                            _ => bad(StatusCode::FORBIDDEN),
                                        }
                                    }
                                    _ => bad(StatusCode::FORBIDDEN),
                                }
                            }
                            _ => bad(StatusCode::FORBIDDEN),
                        }
                    }
                };
                Ok::<_, Infallible>(out)
            }
        }),
    );
    tokio::pin!(connection);
    timeout(DEADLINE*2,async{tokio::select!{_=&mut connection=>{},_=done.notified()=>{connection.as_mut().graceful_shutdown();let _=connection.await;}}}).await.map_err(|_|Error::Timeout)?;
    let remote = state.lock().unwrap().remote.ok_or(Error::Negotiation)?;
    channels(pair, secret, local_id, remote, false, policy)
}
fn fresh(issued: Instant, poisoned: bool) -> Result<(), Error> {
    if poisoned || issued.elapsed() >= Duration::from_secs(300) {
        Err(Error::Expired)
    } else {
        Ok(())
    }
}
async fn send_outer(
    pair: &Pair,
    addr: SocketAddr,
    m: TlsMaterial,
    wire: Vec<u8>,
) -> Result<Bytes, Error> {
    let tls = connect(pair, addr, m).await?;
    let (mut s, driver) = handshake_h2(tls).await?;
    let r = post(&mut s, &pair.peer.fqdn, PROCESS, wire).await;
    drop(s);
    driver.abort();
    r
}
impl Outgoing {
    pub async fn forward(
        &mut self,
        addr: SocketAddr,
        m: TlsMaterial,
        request: RequestData,
    ) -> Result<ResponseData, Error> {
        let life = self.life.clone();
        let _active = life.drain.read().await;
        life.check(self.poisoned)?;
        local(addr)?;
        let id = self.tx.next_message_id().map_err(|_| Error::Crypto)?;
        let wire = self.tx.seal(request).map_err(|_| Error::Crypto)?;
        self.poisoned = true;
        let rsp = send_outer(&self.pair, addr, m, wire).await?;
        let response = self.rx.open(&id, &rsp).map_err(|_| Error::Crypto)?;
        self.poisoned = false;
        Ok(response)
    }
}
impl Outgoing {
    /// Explicit N32-c termination. Stop new local traffic immediately, drain
    /// local in-flight exchanges, then request peer context teardown over a
    /// new authenticated N32-c connection. Failure leaves local context closed.
    pub async fn terminate(&mut self, addr: SocketAddr, m: TlsMaterial) -> Result<(), Error> {
        self.life.close().await;
        let tls = connect(&self.pair, addr, m).await?;
        let (mut sender, driver) = handshake_h2(tls).await?;
        let result = post(
            &mut sender,
            &self.pair.peer.fqdn,
            TERMINATE,
            serde_json::to_vec(&ContextInfo {
                n32f_context_id: hex(self.life.remote),
            })
            .unwrap(),
        )
        .await;
        drop(sender);
        driver.abort();
        let response: ContextInfo =
            serde_json::from_slice(&result?).map_err(|_| Error::Protocol)?;
        if parse_id(&response.n32f_context_id)? != self.life.local {
            return Err(Error::Negotiation);
        }
        Ok(())
    }
}
impl IncomingRelay {
    /// Authentic peer and exact negotiated receiver context only. Repeat of
    /// the same termination is idempotent to permit retry after lost reply.
    pub async fn terminate_one(&mut self, l: &TcpListener, m: TlsMaterial) -> Result<(), Error> {
        let (pair, life) = {
            let i = self.inner.lock().await;
            (i.pair.clone(), i.life.clone())
        };
        let tls = accept(&pair, l, m).await?;
        let done = Arc::new(Notify::new());
        let completion = done.clone();
        let mut builder = sh2::Builder::new(TokioExecutor::new());
        builder.max_concurrent_streams(1).max_header_list_size(8192);
        let conn = builder.serve_connection(
            TokioIo::new(tls),
            service_fn(move |req| {
                let (done, life) = (done.clone(), life.clone());
                async move {
                    let reply = match read(req, TERMINATE).await {
                        Ok(wire) => match serde_json::from_slice::<ContextInfo>(&wire) {
                            Ok(info) if parse_id(&info.n32f_context_id) == Ok(life.local) => {
                                life.close().await;
                                good(&ContextInfo {
                                    n32f_context_id: hex(life.remote),
                                })
                            }
                            _ => bad(StatusCode::FORBIDDEN),
                        },
                        Err(_) => bad(StatusCode::BAD_REQUEST),
                    };
                    done.notify_one();
                    Ok::<_, Infallible>(reply)
                }
            }),
        );
        tokio::pin!(conn);
        timeout(DEADLINE*3,async{tokio::select!{_=&mut conn=>{},_=completion.notified()=>{conn.as_mut().graceful_shutdown();let _=conn.await;}}}).await.map_err(|_|Error::Timeout)?;
        Ok(())
    }
}
/// A fixed, numeric loopback NF socket; request URI is authenticated by the JWE
/// policy and is never used for DNS, arbitrary dynamic routing or redirects.
async fn nf_forward(addr: SocketAddr, request: RequestData) -> Result<ResponseData, Error> {
    local(addr)?;
    let stream = timeout(DEADLINE, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let mut b = ch2::Builder::new(TokioExecutor::new());
    b.max_header_list_size(8192);
    let (mut sender, conn) = timeout(DEADLINE, b.handshake(TokioIo::new(stream)))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let result = async {
        let mut body = BTreeMap::new();
        for (k, v) in request.payload {
            let key = k.strip_prefix('/').ok_or(Error::Protocol)?;
            body.insert(key.to_owned(), v);
        }
        let data = serde_json::to_vec(&body).map_err(|_| Error::Protocol)?;
        if data.len() > MAX {
            return Err(Error::Protocol);
        }
        let mut req = Request::builder()
            .method(request.line.method.as_str())
            .uri(format!(
                "{}://{}{}",
                request.line.scheme, request.line.authority, request.line.path
            ));
        for (k, v) in request.headers {
            req = req.header(k, v);
        }
        let req = req
            .body(Full::new(Bytes::from(data)))
            .map_err(|_| Error::Protocol)?;
        sender.ready().await.map_err(|_| Error::Transport)?;
        let res = timeout(DEADLINE, sender.send_request(req))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Transport)?;
        let status = res.status().as_u16();
        let mut headers = BTreeMap::new();
        for (k, v) in res.headers() {
            if [header::CONTENT_LENGTH, header::DATE].contains(k) {
                continue;
            }
            if headers
                .insert(
                    k.as_str().to_owned(),
                    v.to_str().map_err(|_| Error::Protocol)?.to_owned(),
                )
                .is_some()
            {
                return Err(Error::Protocol);
            }
        }
        let body = timeout(DEADLINE, Limited::new(res.into_body(), MAX).collect())
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Protocol)?
            .to_bytes();
        let obj: BTreeMap<String, Value> =
            serde_json::from_slice(&body).map_err(|_| Error::Protocol)?;
        let payload = obj.into_iter().map(|(k, v)| (format!("/{k}"), v)).collect();
        Ok(ResponseData {
            status,
            headers,
            payload,
        })
    }
    .await;
    drop(sender);
    driver.abort();
    result
}
impl IncomingRelay {
    /// One protected N32-f exchange on a fresh, separate mutual-TLS HTTP/2
    /// connection. Authenticated JWE failure never calls the downstream NF.
    pub async fn serve_one(
        &mut self,
        l: &TcpListener,
        m: TlsMaterial,
        nf: SocketAddr,
    ) -> Result<(), Error> {
        let pair = {
            let inner = self.inner.lock().await;
            inner.life.check(inner.poisoned)?;
            inner.pair.clone()
        };
        local(nf)?;
        let tls = accept(&pair, l, m).await?;
        let slot = self.inner.clone();
        let done = Arc::new(Notify::new());
        let ss = slot.clone();
        let dd = done.clone();
        let mut b = sh2::Builder::new(TokioExecutor::new());
        b.max_concurrent_streams(1).max_header_list_size(8192);
        let conn = b.serve_connection(
            TokioIo::new(tls),
            service_fn(move |req| {
                let (s, d) = (ss.clone(), dd.clone());
                async move {
                    let out = match read(req, PROCESS).await {
                        Err(_) => bad(StatusCode::BAD_REQUEST),
                        Ok(wire) => {
                            let mut this = s.lock().await;
                            let result = async {
                                let life = this.life.clone();
                                let _active = life.drain.read().await;
                                life.check(this.poisoned)?;
                                let id = this.rx.next_message_id().map_err(|_| Error::Crypto)?;
                                let request = this.rx.open(&wire).map_err(|_| Error::Crypto)?;
                                this.poisoned = true;
                                let rsp = nf_forward(nf, request).await?;
                                let protected =
                                    this.tx.seal(&id, rsp).map_err(|_| Error::Crypto)?;
                                this.poisoned = false;
                                Ok::<_, Error>(protected)
                            }
                            .await;
                            match result {
                                Ok(v) => reply(StatusCode::OK, v),
                                Err(_) => bad(StatusCode::FORBIDDEN),
                            }
                        }
                    };
                    d.notify_one();
                    Ok::<_, Infallible>(out)
                }
            }),
        );
        tokio::pin!(conn);
        timeout(DEADLINE*3,async{tokio::select!{_=&mut conn=>{},_=done.notified()=>{conn.as_mut().graceful_shutdown();let _=conn.await;}}}).await.map_err(|_|Error::Timeout)?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use icell_prins::{Protection, RequestLine};
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::sync::atomic::{AtomicUsize, Ordering};
    fn copy(m: &TlsMaterial) -> TlsMaterial {
        TlsMaterial {
            ca: m.ca.clone(),
            chain: m.chain.clone(),
            key: m.key.clone_key(),
        }
    }
    fn materials() -> (Identity, TlsMaterial, Identity, TlsMaterial) {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let key = KeyPair::generate().unwrap();
        let ca = params.self_signed(&key).unwrap();
        let leaf = |name: &str, mcc: &str, mnc: &str| {
            let mut p = CertificateParams::new(vec![name.into()]).unwrap();
            p.extended_key_usages = vec![
                ExtendedKeyUsagePurpose::ClientAuth,
                ExtendedKeyUsagePurpose::ServerAuth,
            ];
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            let k = KeyPair::generate().unwrap();
            let cert = p.signed_by(&k, &ca, &key).unwrap();
            let id = Identity::new(
                name,
                PlmnId {
                    mcc: mcc.into(),
                    mnc: mnc.into(),
                },
                cert.der().clone(),
            )
            .unwrap();
            let material = TlsMaterial {
                ca: ca.der().clone(),
                chain: vec![cert.der().clone()],
                key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(k.serialize_der())),
            };
            (id, material)
        };
        let (a, ma) = leaf("a.test", "001", "01");
        let (b, mb) = leaf("b.test", "999", "007");
        (a, ma, b, mb)
    }
    fn line(host: &str) -> RequestLine {
        RequestLine {
            method: "POST".into(),
            scheme: "http".into(),
            authority: host.into(),
            path: "/nf/v1/echo".into(),
            protocol_version: "HTTP/2".into(),
        }
    }
    fn request(host: &str) -> RequestData {
        RequestData {
            line: line(host),
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
            payload: BTreeMap::from([("/secret".into(), json!({"value":"synthetic"}))]),
        }
    }
    fn req_policy(host: &str) -> Policy {
        Policy::new(
            line(host),
            BTreeMap::from([("content-type".into(), Protection::IntegrityOnly)]),
            BTreeMap::from([("/secret".into(), Protection::Encrypted)]),
        )
        .unwrap()
    }
    fn rsp_policy() -> ResponsePolicy {
        ResponsePolicy::new(
            BTreeMap::from([("content-type".into(), Protection::IntegrityOnly)]),
            BTreeMap::from([("/answer".into(), Protection::Encrypted)]),
        )
        .unwrap()
    }
    fn policies(send: &str, recv: &str) -> Policies {
        Policies {
            send_request: req_policy(send),
            receive_request: req_policy(recv),
            send_response: rsp_policy(),
            receive_response: rsp_policy(),
        }
    }
    async fn nf(name: &'static str) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let n = count.clone();
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = l.accept().await.unwrap();
                let n = n.clone();
                tokio::spawn(async move {
                    let _ = sh2::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |req: Request<Incoming>| {
                                let n = n.clone();
                                async move {
                                    assert_eq!(req.uri().authority().unwrap().as_str(), name);
                                    assert_eq!(req.uri().path(), "/nf/v1/echo");
                                    assert_eq!(req.method(), Method::POST);
                                    let body = req.into_body().collect().await.unwrap().to_bytes();
                                    assert_eq!(
                                        serde_json::from_slice::<Value>(&body).unwrap(),
                                        json!({"secret":{"value":"synthetic"}})
                                    );
                                    n.fetch_add(1, Ordering::SeqCst);
                                    Ok::<_, Infallible>(reply(
                                        StatusCode::CREATED,
                                        serde_json::to_vec(&json!({"answer":{"received":name}}))
                                            .unwrap(),
                                    ))
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        (addr, count, task)
    }
    #[tokio::test]
    async fn real_separate_n32c_exporter_and_bidirectional_n32f_relay() {
        let (a, ma, b, mb) = materials();
        let pa = Pair {
            local: a.clone(),
            peer: b.clone(),
        };
        let pb = Pair { local: b, peer: a };
        let c = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let caddr = c.local_addr().unwrap();
        let server = tokio::spawn(negotiate_server(
            c,
            pb,
            copy(&mb),
            policies("nf-a.test", "nf-b.test"),
        ));
        let mut na = negotiate_client(caddr, pa, copy(&ma), policies("nf-b.test", "nf-a.test"))
            .await
            .unwrap();
        let mut nb = server.await.unwrap().unwrap();
        let (nfa, counta, ra) = nf("nf-a.test").await;
        let (nfb, countb, rb) = nf("nf-b.test").await;
        // Separate N32-f data listener, forward A->B and B->A with direction-specific keys.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (serve, rsp) = tokio::join!(
            nb.incoming.serve_one(&l, copy(&mb), nfb),
            na.outgoing.forward(addr, copy(&ma), request("nf-b.test"))
        );
        serve.unwrap();
        let rsp = rsp.unwrap();
        assert_eq!(rsp.status, 201);
        assert_eq!(rsp.payload["/answer"], json!({"received":"nf-b.test"}));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (serve, rsp) = tokio::join!(
            na.incoming.serve_one(&l, copy(&ma), nfa),
            nb.outgoing.forward(addr, copy(&mb), request("nf-a.test"))
        );
        serve.unwrap();
        assert_eq!(
            rsp.unwrap().payload["/answer"],
            json!({"received":"nf-a.test"})
        );
        assert_eq!(counta.load(Ordering::SeqCst), 1);
        assert_eq!(countb.load(Ordering::SeqCst), 1);
        // Independent replay of an authenticated request on new transport connection.
        let id = na.outgoing.tx.next_message_id().unwrap();
        let wire = na.outgoing.tx.seal(request("nf-b.test")).unwrap();
        let mut tampered: Value = serde_json::from_slice(&wire).unwrap();
        let mut tag = tampered["reformattedData"]["tag"]
            .as_str()
            .unwrap()
            .to_owned();
        let first = if tag.starts_with('A') { 'B' } else { 'A' };
        tag.replace_range(0..1, &first.to_string());
        tampered["reformattedData"]["tag"] = json!(tag);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (s, r) = tokio::join!(
            nb.incoming.serve_one(&l, copy(&mb), nfb),
            send_outer(
                &na.outgoing.pair,
                addr,
                copy(&ma),
                serde_json::to_vec(&tampered).unwrap()
            )
        );
        s.unwrap();
        assert_eq!(r, Err(Error::Http(StatusCode::FORBIDDEN)));
        assert_eq!(countb.load(Ordering::SeqCst), 1);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (s, r) = tokio::join!(
            nb.incoming.serve_one(&l, copy(&mb), nfb),
            send_outer(&na.outgoing.pair, addr, copy(&ma), wire.clone())
        );
        s.unwrap();
        na.outgoing.rx.open(&id, &r.unwrap()).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (s, r) = tokio::join!(
            nb.incoming.serve_one(&l, copy(&mb), nfb),
            send_outer(&na.outgoing.pair, addr, copy(&ma), wire)
        );
        s.unwrap();
        assert_eq!(r, Err(Error::Http(StatusCode::FORBIDDEN)));
        assert_eq!(countb.load(Ordering::SeqCst), 2);
        ra.abort();
        rb.abort();
    }
    #[tokio::test]
    async fn real_context_termination_and_renegotiation_rejects_old_ciphertext() {
        let (a, ma, b, mb) = materials();
        let pa = Pair {
            local: a.clone(),
            peer: b.clone(),
        };
        let pb = Pair { local: b, peer: a };
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let task = tokio::spawn(negotiate_server(
            l,
            pb.clone(),
            copy(&mb),
            policies("nf-a.test", "nf-b.test"),
        ));
        let mut na = negotiate_client(
            addr,
            pa.clone(),
            copy(&ma),
            policies("nf-b.test", "nf-a.test"),
        )
        .await
        .unwrap();
        let mut nb = task.await.unwrap().unwrap();
        let old = na.outgoing.tx.seal(request("nf-b.test")).unwrap();
        let (nfaddr, count, task) = nf("nf-b.test").await;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let bad = async {
            let tls = connect(&pa, addr, copy(&ma)).await.unwrap();
            let (mut s, d) = handshake_h2(tls).await.unwrap();
            let r = post(
                &mut s,
                &pa.peer.fqdn,
                TERMINATE,
                serde_json::to_vec(&ContextInfo {
                    n32f_context_id: hex(na.outgoing.life.local),
                })
                .unwrap(),
            )
            .await;
            drop(s);
            d.abort();
            r
        };
        let (s, r) = tokio::join!(nb.incoming.terminate_one(&l, copy(&mb)), bad);
        s.unwrap();
        assert_eq!(r, Err(Error::Http(StatusCode::FORBIDDEN)));
        assert!(!nb.outgoing.life.closed.load(Ordering::Acquire));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (a, b) = tokio::join!(
            na.outgoing.terminate(addr, copy(&ma)),
            nb.incoming.terminate_one(&l, copy(&mb))
        );
        a.unwrap();
        b.unwrap();
        assert!(
            na.outgoing.life.closed.load(Ordering::Acquire)
                && nb.outgoing.life.closed.load(Ordering::Acquire)
        );
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        assert!(matches!(
            nb.incoming.serve_one(&l, copy(&mb), nfaddr).await,
            Err(Error::Expired)
        ));
        assert!(matches!(
            na.outgoing
                .forward(addr, copy(&ma), request("nf-b.test"))
                .await,
            Err(Error::Expired)
        ));
        // Same authenticated termination retry must receive the same paired ID.
        let (a, b) = tokio::join!(
            na.outgoing.terminate(addr, copy(&ma)),
            nb.incoming.terminate_one(&l, copy(&mb))
        );
        a.unwrap();
        b.unwrap();
        // Re-negotiate a fresh TLS exporter, IDs and counters, never accept old JWE.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let s = tokio::spawn(negotiate_server(
            l,
            pb,
            copy(&mb),
            policies("nf-a.test", "nf-b.test"),
        ));
        let mut new_a = negotiate_client(
            addr,
            pa.clone(),
            copy(&ma),
            policies("nf-b.test", "nf-a.test"),
        )
        .await
        .unwrap();
        let mut new_b = s.await.unwrap().unwrap();
        assert_ne!(new_a.outgoing.life.local, na.outgoing.life.local);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (s, r) = tokio::join!(
            new_b.incoming.serve_one(&l, copy(&mb), nfaddr),
            send_outer(&pa, addr, copy(&ma), old)
        );
        s.unwrap();
        assert_eq!(r, Err(Error::Http(StatusCode::FORBIDDEN)));
        assert_eq!(count.load(Ordering::SeqCst), 0);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (s, r) = tokio::join!(
            new_b.incoming.serve_one(&l, copy(&mb), nfaddr),
            new_a
                .outgoing
                .forward(addr, copy(&ma), request("nf-b.test"))
        );
        s.unwrap();
        assert_eq!(r.unwrap().status, 201);
        assert_eq!(count.load(Ordering::SeqCst), 1);
        // Time expiry, without waiting five minutes in the test.
        assert!(matches!(
            fresh(Instant::now() - Duration::from_secs(301), false),
            Err(Error::Expired)
        ));
        task.abort();
    }
    #[tokio::test]
    async fn negotiation_rejects_wrong_plmn_and_nonlocal() {
        let (a, ma, b, mb) = materials();
        let mut wrong = a.clone();
        wrong.plmn.mnc = "02".into();
        let pa = Pair {
            local: wrong,
            peer: b.clone(),
        };
        let pb = Pair { local: b, peer: a };
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let server = tokio::spawn(negotiate_server(
            l,
            pb,
            mb,
            policies("nf-a.test", "nf-b.test"),
        ));
        assert!(matches!(
            negotiate_client(
                addr,
                pa.clone(),
                copy(&ma),
                policies("nf-b.test", "nf-a.test")
            )
            .await,
            Err(Error::Http(StatusCode::FORBIDDEN))
        ));
        assert!(server.await.unwrap().is_err());
        assert!(matches!(
            negotiate_client(
                "192.0.2.9:443".parse().unwrap(),
                pa,
                ma,
                policies("nf-b.test", "nf-a.test")
            )
            .await,
            Err(Error::NonLoopback)
        ));
    }
}
