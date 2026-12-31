#![forbid(unsafe_code)]
//! Static, isolated TLS-protected N32-f forwarding subset, not PRINS.
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::{Body, Incoming},
    client::conn::http2 as client_h2,
    header,
    server::conn::http2 as server_h2,
    service::service_fn,
    Method, Request, Response, StatusCode, Uri,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use icell_sepp::{TlsContext, TlsMaterial};
use rustls::pki_types::ServerName;
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const LIMIT: usize = 8192;
const DEADLINE: Duration = Duration::from_secs(5);
const AUTHENTICATED_PEER: &str = "x-icell-authenticated-sepp";
type Reply = Response<Full<Bytes>>;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidConfiguration,
    NonLoopback,
    Context,
    Tls,
    PeerMismatch,
    Transport,
    Timeout,
    InvalidResponse,
}

/// One statically provisioned NF authority and local socket; at most 16 exact
/// (method,path) rules. No arbitrary dynamic authority or target URL resolution.
#[derive(Clone)]
pub struct Target {
    authority: String,
    addr: SocketAddr,
    rules: Vec<(Method, String)>,
}
impl Target {
    pub fn new(
        authority: &str,
        addr: SocketAddr,
        rules: Vec<(Method, String)>,
    ) -> Result<Self, Error> {
        if !addr.ip().is_loopback() {
            return Err(Error::NonLoopback);
        }
        if authority.len() > 253
            || !authority.ends_with(".test")
            || !authority.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            || rules.is_empty()
            || rules.len() > 16
            || rules.iter().any(|(method, path)| {
                !matches!(
                    *method,
                    Method::GET | Method::POST | Method::PUT | Method::PATCH | Method::DELETE
                ) || path.len() > 256
                    || !path.starts_with('/')
                    || path.starts_with("//")
                    || !path
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"/_-.~".contains(&b))
                    || path.split('/').any(|p| p == "." || p == "..")
            })
        {
            return Err(Error::InvalidConfiguration);
        }
        Ok(Self {
            authority: authority.into(),
            addr,
            rules,
        })
    }
    fn authorize(&self, method: &Method, uri: &Uri) -> Result<(), StatusCode> {
        if uri.scheme_str() != Some("http")
            || uri.authority().map(|a| a.as_str()) != Some(self.authority.as_str())
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if uri.query().is_some() || !self.rules.iter().any(|(_, p)| p == uri.path()) {
            return Err(StatusCode::FORBIDDEN);
        }
        if !self
            .rules
            .iter()
            .any(|(m, p)| m == method && p == uri.path())
        {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        Ok(())
    }
}
fn request_headers_allowed(headers: &header::HeaderMap) -> bool {
    headers.keys().all(|name| {
        matches!(
            name.as_str(),
            "content-type" | "content-length" | "accept" | "x-lab-correlation"
        )
    })
}
fn response_headers_allowed(headers: &header::HeaderMap) -> bool {
    headers.keys().all(|name| {
        matches!(
            name.as_str(),
            "content-type" | "content-length" | "date" | "retry-after" | "x-lab-correlation"
        )
    })
}
fn problem(status: StatusCode, detail: &'static str) -> Reply {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Full::new(Bytes::from_static(detail.as_bytes())))
        .expect("static response")
}

async fn upstream(target: &Target, req: Request<Full<Bytes>>) -> Result<Reply, Error> {
    let stream = timeout(DEADLINE, TcpStream::connect(target.addr))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let mut builder = client_h2::Builder::new(TokioExecutor::new());
    builder.max_header_list_size(8192);
    let (mut sender, conn) = timeout(DEADLINE, builder.handshake(TokioIo::new(stream)))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let result = timeout(DEADLINE, async {
        sender.ready().await.map_err(|_| Error::Transport)?;
        let res = sender
            .send_request(req)
            .await
            .map_err(|_| Error::Transport)?;
        if res.version() != hyper::Version::HTTP_2 || !response_headers_allowed(res.headers()) {
            return Err(Error::InvalidResponse);
        }
        let (parts, body) = res.into_parts();
        let data = Limited::new(body, LIMIT)
            .collect()
            .await
            .map_err(|_| Error::InvalidResponse)?
            .to_bytes();
        Ok(Response::from_parts(parts, Full::new(data)))
    })
    .await;
    drop(sender);
    driver.abort();
    result.map_err(|_| Error::Timeout)?
}
async fn receive(req: Request<Incoming>, ctx: TlsContext, target: Target) -> Reply {
    if !ctx.valid() {
        return problem(StatusCode::FORBIDDEN, "N32-c context expired");
    }
    if let Err(status) = target.authorize(req.method(), req.uri()) {
        return problem(status, "target or method not authorized");
    }
    if !request_headers_allowed(req.headers()) {
        return problem(
            StatusCode::BAD_REQUEST,
            "unsupported or spoofed request header",
        );
    }
    let (mut parts, body) = req.into_parts();
    let data = match timeout(DEADLINE, Limited::new(body, LIMIT).collect()).await {
        Ok(Ok(data)) => data.to_bytes(),
        Ok(Err(_)) => return problem(StatusCode::PAYLOAD_TOO_LARGE, "invalid or oversized body"),
        Err(_) => return problem(StatusCode::REQUEST_TIMEOUT, "body timeout"),
    };
    // Private downstream metadata only, never trust an inbound header of this name.
    let Ok(peer) = header::HeaderValue::from_str(ctx.peer_name()) else {
        return problem(StatusCode::FORBIDDEN, "peer context invalid");
    };
    parts.headers.insert(AUTHENTICATED_PEER, peer);
    match upstream(&target, Request::from_parts(parts, Full::new(data))).await {
        Ok(reply) => reply,
        Err(_) => problem(
            StatusCode::BAD_GATEWAY,
            "local NF unavailable or invalid response",
        ),
    }
}

/// Start the receiving SEPP with an opaque successful N32-c TLS context.
/// Inter-SEPP transport is mTLS/h2; the isolated downstream NF is fixed loopback h2c.
pub async fn serve(
    listener: TcpListener,
    ctx: TlsContext,
    material: TlsMaterial,
    target: Target,
) -> Result<(), Error> {
    if !listener
        .local_addr()
        .map_err(|_| Error::Transport)?
        .ip()
        .is_loopback()
    {
        return Err(Error::NonLoopback);
    }
    let acceptor = TlsAcceptor::from(Arc::new(
        ctx.forwarding_server_config(material)
            .map_err(|_| Error::Context)?,
    ));
    let slots = Arc::new(Semaphore::new(8));
    loop {
        let (stream, remote) = listener.accept().await.map_err(|_| Error::Transport)?;
        if !remote.ip().is_loopback() || !ctx.valid() {
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let (ctx, target, acceptor) = (ctx.clone(), target.clone(), acceptor.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls)) = timeout(DEADLINE, acceptor.accept(stream)).await else {
                return;
            };
            let (_, session) = tls.get_ref();
            if session.alpn_protocol() != Some(b"h2")
                || !ctx.peer_certificate_matches(session.peer_certificates())
            {
                return;
            }
            let mut builder = server_h2::Builder::new(TokioExecutor::new());
            builder.max_concurrent_streams(4).max_header_list_size(8192);
            let conn = builder.serve_connection(
                TokioIo::new(tls),
                service_fn(move |req| {
                    let (ctx, target) = (ctx.clone(), target.clone());
                    async move { Ok::<_, Infallible>(receive(req, ctx, target).await) }
                }),
            );
            let _ = timeout(DEADLINE * 4, conn).await;
        });
    }
}

async fn send_tls(
    addr: SocketAddr,
    name: ServerName<'static>,
    config: rustls::ClientConfig,
    ctx: &TlsContext,
    req: Request<Full<Bytes>>,
) -> Result<Reply, Error> {
    let stream = timeout(DEADLINE, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let tls = timeout(
        DEADLINE,
        TlsConnector::from(Arc::new(config)).connect(name, stream),
    )
    .await
    .map_err(|_| Error::Timeout)?
    .map_err(|_| Error::Tls)?;
    let (_, session) = tls.get_ref();
    if session.alpn_protocol() != Some(b"h2")
        || !ctx.peer_certificate_matches(session.peer_certificates())
    {
        return Err(Error::PeerMismatch);
    }
    let mut builder = client_h2::Builder::new(TokioExecutor::new());
    builder.max_header_list_size(8192);
    let (mut sender, conn) = timeout(DEADLINE, builder.handshake(TokioIo::new(tls)))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let out = timeout(DEADLINE, async {
        sender.ready().await.map_err(|_| Error::Transport)?;
        let response = sender
            .send_request(req)
            .await
            .map_err(|_| Error::Transport)?;
        if response.version() != hyper::Version::HTTP_2
            || !response_headers_allowed(response.headers())
        {
            return Err(Error::InvalidResponse);
        }
        let (parts, body) = response.into_parts();
        let data = Limited::new(body, LIMIT)
            .collect()
            .await
            .map_err(|_| Error::InvalidResponse)?
            .to_bytes();
        Ok(Response::from_parts(parts, Full::new(data)))
    })
    .await;
    drop(sender);
    driver.abort();
    out.map_err(|_| Error::Timeout)?
}
/// Transmit an original SBI method/URI/body over a fresh certificate-correlated
/// N32-f connection. No HTTP redirect is followed; response status/body retained.
pub async fn forward(
    addr: SocketAddr,
    ctx: &TlsContext,
    material: TlsMaterial,
    req: Request<Full<Bytes>>,
) -> Result<Reply, Error> {
    if !addr.ip().is_loopback() {
        return Err(Error::NonLoopback);
    }
    if req.uri().to_string().len() > 512
        || req.body().size_hint().upper().unwrap_or(u64::MAX) > LIMIT as u64
    {
        return Err(Error::InvalidConfiguration);
    }
    let config = ctx
        .forwarding_client_config(material)
        .map_err(|_| Error::Context)?;
    let name = ServerName::try_from(ctx.peer_name().to_owned())
        .map_err(|_| Error::InvalidConfiguration)?;
    send_tls(addr, name, config, ctx, req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use icell_sepp::{
        exchange_with_context, serve_with_context, ContextStore, Endpoint, Peer, PlmnId,
    };
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::{
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
        RootCertStore,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Ca {
        cert: Certificate,
        key: KeyPair,
    }
    impl Ca {
        fn new() -> Self {
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.key_usages = vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::CrlSign,
            ];
            let key = KeyPair::generate().unwrap();
            let cert = p.self_signed(&key).unwrap();
            Self { cert, key }
        }
        fn leaf(&self, name: &str, purpose: ExtendedKeyUsagePurpose) -> TlsMaterial {
            let mut p = CertificateParams::new(vec![name.into()]).unwrap();
            p.extended_key_usages = vec![purpose];
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            let key = KeyPair::generate().unwrap();
            let cert = p.signed_by(&key, &self.cert, &self.key).unwrap();
            TlsMaterial {
                ca: self.cert.der().clone(),
                chain: vec![cert.der().clone()],
                key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            }
        }
    }
    fn copy(m: &TlsMaterial) -> TlsMaterial {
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
    fn req(method: Method, uri: &str) -> Request<Full<Bytes>> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-lab-correlation", "test001")
            .body(Full::new(Bytes::from_static(b"{\"synthetic\":true}")))
            .unwrap()
    }
    #[tokio::test]
    async fn real_n32c_then_tls_n32f_static_forwarding_and_denials() {
        let ca = Ca::new();
        let a = endpoint("sepp-a.test", "001", "01");
        let b = endpoint("sepp-b.test", "999", "007");
        let a_cert = ca.leaf("sepp-a.test", ExtendedKeyUsagePurpose::ClientAuth);
        let b_cert = ca.leaf("sepp-b.test", ExtendedKeyUsagePurpose::ServerAuth);
        let peer_a = Peer::new(a.clone(), a_cert.chain[0].clone()).unwrap();
        let peer_b = Peer::new(b.clone(), b_cert.chain[0].clone()).unwrap();
        let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_addr = control.local_addr().unwrap();
        let store = ContextStore::default();
        assert!(store.current().is_none());
        let control_task = tokio::spawn(serve_with_context(
            control,
            b,
            peer_a,
            copy(&b_cert),
            store.clone(),
        ));
        let (_, ctx_a) = exchange_with_context(control_addr, &a, &peer_b, copy(&a_cert))
            .await
            .unwrap();
        let ctx_b = store.current().expect("actual N32-c TLS selection");
        assert_eq!(ctx_a.peer_name(), "sepp-b.test");
        assert_eq!(ctx_b.peer_name(), "sepp-a.test");
        let nf_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let nf_addr = nf_listener.local_addr().unwrap();
        let received = Arc::new(AtomicUsize::new(0));
        let count = received.clone();
        let nf = tokio::spawn(async move {
            loop {
                let (stream, _) = nf_listener.accept().await.unwrap();
                let count = count.clone();
                tokio::spawn(async move {
                    let handler = service_fn(move |r: Request<Incoming>| {
                        let count = count.clone();
                        async move {
                            assert_eq!(r.method(), Method::POST);
                            assert_eq!(r.uri(), "http://producer.test/lab-service/v1/echo");
                            assert_eq!(r.headers()[AUTHENTICATED_PEER], "sepp-a.test");
                            assert_eq!(r.headers()["x-lab-correlation"], "test001");
                            assert_eq!(
                                r.into_body().collect().await.unwrap().to_bytes(),
                                Bytes::from_static(b"{\"synthetic\":true}")
                            );
                            count.fetch_add(1, Ordering::SeqCst);
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::CREATED)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .header("x-lab-correlation", "test001")
                                    .body(Full::new(Bytes::from_static(b"{\"accepted\":true}")))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = server_h2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), handler)
                        .await;
                });
            }
        });
        let ingress = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ingress.local_addr().unwrap();
        let target = Target::new(
            "producer.test",
            nf_addr,
            vec![(Method::POST, "/lab-service/v1/echo".into())],
        )
        .unwrap();
        let forwarding = tokio::spawn(serve(ingress, ctx_b, copy(&b_cert), target));
        let uri = "http://producer.test/lab-service/v1/echo";
        let reply = forward(addr, &ctx_a, copy(&a_cert), req(Method::POST, uri))
            .await
            .unwrap();
        assert_eq!(reply.status(), StatusCode::CREATED);
        assert_eq!(reply.headers()["x-lab-correlation"], "test001");
        assert_eq!(
            reply.into_body().collect().await.unwrap().to_bytes(),
            Bytes::from_static(b"{\"accepted\":true}")
        );
        assert_eq!(
            forward(addr, &ctx_a, copy(&a_cert), req(Method::DELETE, uri))
                .await
                .unwrap()
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            forward(
                addr,
                &ctx_a,
                copy(&a_cert),
                req(Method::POST, "http://wrong.test/lab-service/v1/echo")
            )
            .await
            .unwrap()
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            forward(
                addr,
                &ctx_a,
                copy(&a_cert),
                req(Method::POST, "http://producer.test/other")
            )
            .await
            .unwrap()
            .status(),
            StatusCode::FORBIDDEN
        );
        let mut spoof = req(Method::POST, uri);
        spoof.headers_mut().insert(
            AUTHENTICATED_PEER,
            header::HeaderValue::from_static("spoof.test"),
        );
        assert_eq!(
            forward(addr, &ctx_a, copy(&a_cert), spoof)
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let rogue = ca.leaf("sepp-a.test", ExtendedKeyUsagePurpose::ClientAuth);
        assert!(matches!(
            forward(addr, &ctx_a, copy(&rogue), req(Method::POST, uri)).await,
            Err(Error::Context)
        ));
        // A direct rogue TLS connection from same CA is independently rejected by receiving SEPP.
        let mut roots = RootCertStore::empty();
        roots.add(rogue.ca).unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(rogue.chain, rogue.key)
        .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        assert!(send_tls(
            addr,
            ServerName::try_from("sepp-b.test").unwrap(),
            config,
            &ctx_a,
            req(Method::POST, uri)
        )
        .await
        .is_err());
        assert_eq!(received.load(Ordering::SeqCst), 1);
        forwarding.abort();
        control_task.abort();
        nf.abort();
    }
    #[test]
    fn static_target_rejects_invalid_authority_and_nonlocal() {
        assert!(matches!(
            Target::new(
                "producer.test",
                "192.0.2.1:8000".parse().unwrap(),
                vec![(Method::GET, "/x".into())]
            ),
            Err(Error::NonLoopback)
        ));
        assert!(Target::new(
            "real.example.com",
            "127.0.0.1:8000".parse().unwrap(),
            vec![(Method::GET, "/x".into())]
        )
        .is_err());
        assert!(Target::new(
            "producer.test",
            "127.0.0.1:8000".parse().unwrap(),
            vec![(Method::GET, "/../x".into())]
        )
        .is_err());
    }
}
