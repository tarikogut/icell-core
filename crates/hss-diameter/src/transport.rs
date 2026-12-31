//! One-peer, synthetic-only TCP loopback entry point. The caller selects a
//! single application and established lab peer policy. No TLS or deployment.
use crate::{Backend, PeerPolicy};
use diameter::{
    Avp, Header, Message, APP_BASE, APP_CX, APP_S6A, AVP_AUTH_APPLICATION_ID, AVP_HOST_IP_ADDRESS,
    AVP_ORIGIN_HOST, AVP_ORIGIN_REALM, AVP_PRODUCT_NAME, AVP_RESULT_CODE, AVP_VENDOR_ID,
    AVP_VENDOR_SPECIFIC_APPLICATION_ID, CER_CEA, MAX_FRAME, VENDOR_3GPP,
};
use std::{
    collections::HashSet,
    io,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use zeroize::Zeroizing;

const DEADLINE: Duration = Duration::from_secs(3);
const LIMIT: usize = 32;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Application {
    S6a,
    Cx,
}
impl Application {
    fn id(self) -> u32 {
        match self {
            Self::S6a => APP_S6A,
            Self::Cx => APP_CX,
        }
    }
}
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Timeout,
    Framing,
    Diameter(diameter::Error),
    Hss(crate::Error),
    Peer,
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<diameter::Error> for Error {
    fn from(e: diameter::Error) -> Self {
        Self::Diameter(e)
    }
}
impl From<crate::Error> for Error {
    fn from(e: crate::Error) -> Self {
        Self::Hss(e)
    }
}

pub async fn bind_loopback() -> Result<TcpListener, Error> {
    Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?)
}
fn is_loopback(addr: SocketAddr) -> bool {
    addr.ip().is_loopback()
}
async fn read_frame(s: &mut TcpStream) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    timeout(DEADLINE, async {
        let mut prefix = [0; 4];
        if s.read(&mut prefix[..1]).await? == 0 {
            return Ok(None);
        }
        s.read_exact(&mut prefix[1..]).await?;
        let n = u32::from_be_bytes([0, prefix[1], prefix[2], prefix[3]]) as usize;
        if prefix[0] != 1 || !(20..=MAX_FRAME).contains(&n) || n % 4 != 0 {
            return Err(Error::Framing);
        }
        let mut frame = Zeroizing::new(vec![0; n]);
        frame[..4].copy_from_slice(&prefix);
        s.read_exact(&mut frame[4..]).await?;
        Ok(Some(frame))
    })
    .await
    .map_err(|_| Error::Timeout)?
}
async fn write_frame(s: &mut TcpStream, wire: &[u8]) -> Result<(), Error> {
    timeout(DEADLINE, s.write_all(wire))
        .await
        .map_err(|_| Error::Timeout)??;
    Ok(())
}
fn avp(code: u32, data: &[u8], mandatory: bool) -> Avp<'_> {
    Avp {
        code,
        mandatory,
        vendor: None,
        data,
    }
}
fn vendor_app(application: Application) -> Result<Vec<u8>, Error> {
    let vendor = VENDOR_3GPP.to_be_bytes();
    let app = application.id().to_be_bytes();
    // Grouped AVP 260 holds base (non-V-bit) Vendor-Id and Auth-Application-Id.
    let m = Message {
        header: Header {
            flags: 0,
            command: 1,
            application: APP_BASE,
            hop_by_hop: 0,
            end_to_end: 0,
        },
        avps: vec![
            avp(AVP_VENDOR_ID, &vendor, true),
            avp(AVP_AUTH_APPLICATION_ID, &app, true),
        ],
    };
    Ok(m.encode()?[20..].to_vec())
}
fn capabilities(
    request: bool,
    ids: (u32, u32),
    host: &str,
    realm: &str,
    application: Application,
) -> Result<Vec<u8>, Error> {
    let vendor = [0u8; 4];
    let app = vendor_app(application)?;
    let result = 2001u32.to_be_bytes();
    let mut avps = vec![
        avp(AVP_ORIGIN_HOST, host.as_bytes(), true),
        avp(AVP_ORIGIN_REALM, realm.as_bytes(), true),
        avp(AVP_HOST_IP_ADDRESS, &[0, 1, 127, 0, 0, 1], true),
        avp(AVP_VENDOR_ID, &vendor, true),
        avp(AVP_PRODUCT_NAME, b"iCell HSS Lab", false),
        avp(AVP_VENDOR_SPECIFIC_APPLICATION_ID, &app, true),
    ];
    if !request {
        avps.push(avp(AVP_RESULT_CODE, &result, true));
    }
    let m = Message {
        header: Header {
            flags: if request { 0x80 } else { 0 },
            command: CER_CEA,
            application: APP_BASE,
            hop_by_hop: ids.0,
            end_to_end: ids.1,
        },
        avps,
    };
    m.validate_capabilities()?;
    Ok(m.encode()?)
}
fn check_capabilities(
    wire: &[u8],
    request: bool,
    host: &str,
    realm: &str,
    application: Application,
) -> Result<(u32, u32), Error> {
    let m = Message::parse(wire)?;
    m.validate_capabilities()?;
    if m.header.flags != if request { 0x80 } else { 0 } {
        return Err(Error::Peer);
    }
    let allowed = [
        AVP_ORIGIN_HOST,
        AVP_ORIGIN_REALM,
        AVP_PRODUCT_NAME,
        AVP_HOST_IP_ADDRESS,
        AVP_VENDOR_SPECIFIC_APPLICATION_ID,
        AVP_VENDOR_ID,
        AVP_RESULT_CODE,
    ];
    let mut claimed = false;
    for a in &m.avps {
        if a.vendor.is_some()
            || !allowed.contains(&a.code)
            || a.mandatory == (a.code == AVP_PRODUCT_NAME)
        {
            return Err(Error::Peer);
        }
        match a.code {
            AVP_ORIGIN_HOST if a.data != host.as_bytes() => return Err(Error::Peer),
            AVP_ORIGIN_REALM if a.data != realm.as_bytes() => return Err(Error::Peer),
            AVP_HOST_IP_ADDRESS if a.data != [0, 1, 127, 0, 0, 1] => return Err(Error::Peer),
            AVP_RESULT_CODE if a.unsigned32()? != 2001 => return Err(Error::Peer),
            AVP_VENDOR_SPECIFIC_APPLICATION_ID => {
                if claimed {
                    return Err(Error::Peer);
                }
                let inner = diameter::parse_avps(a.data)?;
                if inner.len() != 2 {
                    return Err(Error::Peer);
                }
                let mut vid = false;
                let mut app = false;
                for v in inner {
                    if !v.mandatory || v.vendor.is_some() {
                        return Err(Error::Peer);
                    }
                    match v.code {
                        AVP_VENDOR_ID if v.unsigned32()? == VENDOR_3GPP && !vid => vid = true,
                        AVP_AUTH_APPLICATION_ID if v.unsigned32()? == application.id() && !app => {
                            app = true
                        }
                        _ => return Err(Error::Peer),
                    }
                }
                if !vid || !app {
                    return Err(Error::Peer);
                }
                claimed = true;
            }
            _ => {}
        }
    }
    if !claimed {
        return Err(Error::Peer);
    }
    Ok((m.header.hop_by_hop, m.header.end_to_end))
}

/// Serve one explicitly configured, isolated synthetic peer, up to 32 frames.
/// A single S6a or Cx application is negotiated independently per connection.
/// A loopback endpoint is not a security boundary against other local users:
/// do not run this with real credentials, real subscriber material or an
/// untrusted local machine. Use an authenticated channel for any real deployment.
/// Reject retransmission flags and repeated end-to-end IDs within this connection.
/// This is not durable retransmission deduplication.
pub async fn serve_one<B: Backend>(
    listener: TcpListener,
    policy: &PeerPolicy<'_>,
    application: Application,
    backend: &B,
) -> Result<usize, Error> {
    serve(&listener, policy, application, backend, None).await
}

/// Explicit synthetic relay identity from trusted configuration, independent
/// of the original peer identity in `PeerPolicy`. Loopback cannot authenticate
/// a peer; use only on an isolated local machine with synthetic subscribers.
pub struct RelayPeer<'a> {
    pub host: &'a str,
    pub realm: &'a str,
}
/// Explicit one-hop relay mode. Direct mode never accepts Route-Record.
/// Here, the CER identity must match the configured relay, while the request's
/// Origin-Host/Realm must match the separately configured original peer. A
/// single mandatory Route-Record for that original peer is required; only
/// that AVP is stripped before passing to the existing strict HSS handler.
pub async fn serve_relay_one<B: Backend>(
    listener: TcpListener,
    policy: &PeerPolicy<'_>,
    relay: &RelayPeer<'_>,
    application: Application,
    backend: &B,
) -> Result<usize, Error> {
    serve(&listener, policy, application, backend, Some(relay)).await
}
fn strip_relay(wire: &[u8], policy: &PeerPolicy<'_>) -> Result<Zeroizing<Vec<u8>>, Error> {
    const ROUTE_RECORD: u32 = 282;
    let m = Message::parse(wire)?;
    let mut entries = m
        .avps
        .iter()
        .filter(|a| a.vendor.is_none() && a.code == ROUTE_RECORD);
    let record = entries.next().ok_or(Error::Peer)?;
    if !record.mandatory || record.data != policy.origin_host.as_bytes() || entries.next().is_some()
    {
        return Err(Error::Peer);
    }
    // All unrelated AVPs, including unexpected vendor-specific ones, retain
    // their existing strict validation in crate::decode.
    let avps = m
        .avps
        .into_iter()
        .filter(|a| !(a.vendor.is_none() && a.code == ROUTE_RECORD))
        .collect();
    Ok(Zeroizing::new(
        Message {
            header: m.header,
            avps,
        }
        .encode()?,
    ))
}
async fn serve<B: Backend>(
    listener: &TcpListener,
    policy: &PeerPolicy<'_>,
    application: Application,
    backend: &B,
    relay: Option<&RelayPeer<'_>>,
) -> Result<usize, Error> {
    validate_listener(listener, policy, relay)?;
    let (socket, peer) = timeout(DEADLINE, listener.accept())
        .await
        .map_err(|_| Error::Timeout)??;
    serve_connection(socket, peer, policy, application, backend, relay).await
}
fn validate_listener(
    listener: &TcpListener,
    policy: &PeerPolicy<'_>,
    relay: Option<&RelayPeer<'_>>,
) -> Result<(), Error> {
    if !is_loopback(listener.local_addr()?) {
        return Err(Error::Peer);
    }
    validate_policy(policy, relay)
}
fn validate_policy(policy: &PeerPolicy<'_>, relay: Option<&RelayPeer<'_>>) -> Result<(), Error> {
    crate::validate_peer(policy)?;
    if let Some(r) = relay {
        for id in [r.host, r.realm] {
            if id.is_empty()
                || id.len() > 255
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
            {
                return Err(Error::Peer);
            }
        }
        if r.host.eq_ignore_ascii_case(policy.origin_host)
            || r.host.eq_ignore_ascii_case(policy.hss_host)
        {
            return Err(Error::Peer);
        }
    }
    Ok(())
}
/// Long-lived isolated service: sequential bounded connections, no peer error
/// terminates the listener. Transport trust still requires real authentication
/// before enabling any non-loopback deployment.
pub async fn serve_continuous<B: Backend>(
    listener: TcpListener,
    policy: &PeerPolicy<'_>,
    application: Application,
    backend: &B,
    relay: Option<&RelayPeer<'_>>,
) -> Result<(), Error> {
    validate_listener(&listener, policy, relay)?;
    loop {
        let (socket, peer) = listener.accept().await?;
        if serve_connection(socket, peer, policy, application, backend, relay)
            .await
            .is_err()
        {
            // No subscriber, vector, credentials or wire data in logs.
            eprintln!("HSS peer connection rejected or interrupted");
        }
    }
}
/// Serve an already accepted loopback connection with the supplied immutable
/// per-connection snapshot. Validate the actual local/remote socket addresses
/// and policy, not a caller-provided remote identity.
pub async fn serve_accepted<B: Backend>(
    socket: TcpStream,
    policy: &PeerPolicy<'_>,
    application: Application,
    backend: &B,
    relay: Option<&RelayPeer<'_>>,
) -> Result<usize, Error> {
    if !is_loopback(socket.local_addr()?) {
        return Err(Error::Peer);
    }
    let peer = socket.peer_addr()?;
    validate_policy(policy, relay)?;
    serve_connection(socket, peer, policy, application, backend, relay).await
}
async fn serve_connection<B: Backend>(
    mut socket: TcpStream,
    peer: SocketAddr,
    policy: &PeerPolicy<'_>,
    application: Application,
    backend: &B,
    relay: Option<&RelayPeer<'_>>,
) -> Result<usize, Error> {
    if !is_loopback(peer) {
        return Err(Error::Peer);
    }
    let cer = read_frame(&mut socket).await?.ok_or(Error::Framing)?;
    let ids = check_capabilities(
        &cer,
        true,
        relay.map(|r| r.host).unwrap_or(policy.origin_host),
        relay.map(|r| r.realm).unwrap_or(policy.origin_realm),
        application,
    )?;
    write_frame(
        &mut socket,
        &capabilities(false, ids, policy.hss_host, policy.hss_realm, application)?,
    )
    .await?;
    let mut seen = HashSet::from([ids.1]);
    let mut count = 0;
    while count < LIMIT {
        let Some(wire) = read_frame(&mut socket).await? else {
            return Ok(count);
        };
        let normalized = relay.map(|_| strip_relay(&wire, policy)).transpose()?;
        let body = normalized
            .as_ref()
            .map(|b| b.as_slice())
            .unwrap_or(wire.as_slice());
        let decoded = crate::decode(body, policy)?;
        if decoded.header.application != application.id()
            || decoded.header.flags != 0xc0
            || !seen.insert(decoded.header.end_to_end)
        {
            return Err(Error::Peer);
        }
        let answer = Zeroizing::new(crate::handle(body, policy, backend).await?);
        write_frame(&mut socket, &answer).await?;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        borrowed, group, num, oct, BackendError, EpsVector, ImsVector, Owned, Profile, B, V,
    };
    use std::cell::Cell;
    struct Fixture {
        count: Cell<usize>,
    }
    fn profile() -> Profile {
        Profile {
            apn: "internet".into(),
            ambr_up: 1234,
            ambr_down: 5678,
            private: "001010000000001@lab.invalid".into(),
            public: "sip:alice@lab.invalid".into(),
            scscf: None,
        }
    }
    impl Fixture {
        fn new() -> Self {
            Self {
                count: Cell::new(0),
            }
        }
        fn step(&self) {
            self.count.set(self.count.get() + 1);
        }
    }
    impl Backend for Fixture {
        async fn eps_vector(&self, _: &str, _: &str, _: &str) -> Result<EpsVector, BackendError> {
            self.step();
            Ok(EpsVector {
                rand: [1; 16],
                xres: [2; 8],
                autn: [3; 16],
                kasme: [4; 32],
            })
        }
        async fn update_location(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<Profile, BackendError> {
            self.step();
            Ok(profile())
        }
        async fn ims_lookup(&self, _: &str, _: &str) -> Result<Profile, BackendError> {
            self.step();
            Ok(profile())
        }
        async fn ims_vector(&self, _: &str, _: &str) -> Result<ImsVector, BackendError> {
            self.step();
            Ok(ImsVector {
                rand: [1; 16],
                xres: [2; 8],
                autn: [3; 16],
                ck: [4; 16],
                ik: [5; 16],
            })
        }
        async fn assign_server(&self, _: &str, _: &str, _: &str) -> Result<Profile, BackendError> {
            self.step();
            Ok(profile())
        }
    }
    fn peer(app: Application) -> PeerPolicy<'static> {
        PeerPolicy {
            origin_host: match app {
                Application::S6a => "mme.lab.invalid",
                Application::Cx => "scscf.lab.invalid",
            },
            origin_realm: "lab.invalid",
            hss_host: "hss.lab.invalid",
            hss_realm: "lab.invalid",
            mcc: "001",
            mnc: "01",
            ims_visited_network: "lab.invalid",
            scscf: "sip:scscf.lab.invalid",
        }
    }
    fn request(app: Application, code: u32, id: u32, extras: Vec<Owned>) -> Vec<u8> {
        let p = peer(app);
        let user = if app == Application::S6a {
            "001010000000001"
        } else {
            "001010000000001@lab.invalid"
        };
        let mut items = vec![
            oct(B, 263, b"lab.invalid;1"),
            group(
                B,
                260,
                vec![num(B, 266, VENDOR_3GPP), num(B, 258, app.id())],
            )
            .unwrap(),
            num(B, 277, 1),
            oct(B, 264, p.origin_host),
            oct(B, 296, p.origin_realm),
            oct(B, 283, p.hss_realm),
            oct(B, 1, user),
        ];
        items.extend(extras);
        Message {
            header: Header {
                flags: 0xc0,
                application: app.id(),
                command: code,
                hop_by_hop: id,
                end_to_end: id,
            },
            avps: borrowed(&items),
        }
        .encode()
        .unwrap()
    }
    fn air(id: u32) -> Vec<u8> {
        request(
            Application::S6a,
            318,
            id,
            vec![
                oct(V, 1407, [0, 0xf1, 0x10]),
                group(V, 1408, vec![num(V, 1410, 1)]).unwrap(),
            ],
        )
    }
    async fn handshake(s: &mut TcpStream, app: Application) {
        let p = peer(app);
        let cer = capabilities(true, (1, 2), p.origin_host, p.origin_realm, app).unwrap();
        s.write_all(&cer[..2]).await.unwrap();
        tokio::task::yield_now().await;
        s.write_all(&cer[2..]).await.unwrap();
        let cea = read_frame(s).await.unwrap().unwrap();
        assert_eq!(
            check_capabilities(&cea, false, p.hss_host, p.hss_realm, app).unwrap(),
            (1, 2)
        );
    }
    async fn check_answer(
        s: &mut TcpStream,
        app: Application,
        code: u32,
        id: u32,
        required: u32,
        vendor: Option<u32>,
    ) {
        let wire = read_frame(s).await.unwrap().unwrap();
        let m = Message::parse(&wire).unwrap();
        assert_eq!(
            (m.header.application, m.header.command, m.header.end_to_end),
            (app.id(), code, id)
        );
        assert!(!m.header.request());
        assert!(m
            .avps
            .iter()
            .any(|a| a.code == required && a.vendor == vendor));
        // Deliberately no printing or Debug representation of vector contents.
    }
    #[tokio::test(flavor = "current_thread")]
    async fn s6a_air_ulr_actual_socket() {
        let listener = bind_loopback().await.unwrap();
        let addr = listener.local_addr().unwrap();
        let p = peer(Application::S6a);
        let f = Fixture::new();
        let server = serve_one(listener, &p, Application::S6a, &f);
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            handshake(&mut s, Application::S6a).await;
            let mut two = air(3);
            two.extend_from_slice(&request(
                Application::S6a,
                316,
                4,
                vec![
                    oct(V, 1407, [0, 0xf1, 0x10]),
                    num(V, 1405, 0x22),
                    num(V, 1032, 1004),
                ],
            ));
            write_frame(&mut s, &two).await.unwrap();
            check_answer(&mut s, Application::S6a, 318, 3, 1413, V).await;
            check_answer(&mut s, Application::S6a, 316, 4, 1400, V).await;
            s.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(server, client);
        assert_eq!(result.unwrap(), 2);
        assert_eq!(f.count.get(), 2);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn cx_uar_mar_sar_actual_socket() {
        let listener = bind_loopback().await.unwrap();
        let addr = listener.local_addr().unwrap();
        let p = peer(Application::Cx);
        let f = Fixture::new();
        let server = serve_one(listener, &p, Application::Cx, &f);
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            handshake(&mut s, Application::Cx).await;
            let public = "sip:alice@lab.invalid";
            let scscf = "sip:scscf.lab.invalid";
            let uar = request(
                Application::Cx,
                300,
                3,
                vec![oct(V, 601, public), oct(V, 600, "lab.invalid")],
            );
            let mar = request(
                Application::Cx,
                303,
                4,
                vec![
                    oct(V, 601, public),
                    oct(V, 602, scscf),
                    num(V, 607, 1),
                    group(V, 612, vec![oct(V, 608, b"Digest-AKAv1-MD5")]).unwrap(),
                ],
            );
            let sar = request(
                Application::Cx,
                301,
                5,
                vec![
                    oct(V, 601, public),
                    oct(V, 602, scscf),
                    num(V, 614, 1),
                    num(V, 624, 0),
                ],
            );
            write_frame(&mut s, &uar).await.unwrap();
            check_answer(&mut s, Application::Cx, 300, 3, 602, V).await;
            write_frame(&mut s, &mar).await.unwrap();
            check_answer(&mut s, Application::Cx, 303, 4, 612, V).await;
            write_frame(&mut s, &sar).await.unwrap();
            check_answer(&mut s, Application::Cx, 301, 5, 606, V).await;
            s.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(server, client);
        assert_eq!(result.unwrap(), 3);
        assert_eq!(f.count.get(), 3);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn replay_not_forwarded() {
        let listener = bind_loopback().await.unwrap();
        let addr = listener.local_addr().unwrap();
        let p = peer(Application::S6a);
        let f = Fixture::new();
        let server = serve_one(listener, &p, Application::S6a, &f);
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            handshake(&mut s, Application::S6a).await;
            write_frame(&mut s, &air(3)).await.unwrap();
            check_answer(&mut s, Application::S6a, 318, 3, 1413, V).await;
            write_frame(&mut s, &air(3)).await.unwrap();
            s.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(server, client);
        assert!(matches!(result, Err(Error::Peer)));
        assert_eq!(f.count.get(), 1);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn mismatched_application_caps_rejected() {
        let listener = bind_loopback().await.unwrap();
        let addr = listener.local_addr().unwrap();
        let p = peer(Application::S6a);
        let f = Fixture::new();
        let server = serve_one(listener, &p, Application::S6a, &f);
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let wrong =
                capabilities(true, (1, 2), p.origin_host, p.origin_realm, Application::Cx).unwrap();
            write_frame(&mut s, &wrong).await.unwrap();
        };
        let (result, ()) = tokio::join!(server, client);
        assert!(matches!(result, Err(Error::Peer)));
        assert_eq!(f.count.get(), 0);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn oversize_prefix_rejected() {
        let listener = bind_loopback().await.unwrap();
        let addr = listener.local_addr().unwrap();
        let p = peer(Application::S6a);
        let f = Fixture::new();
        let server = serve_one(listener, &p, Application::S6a, &f);
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(&[1, 0xff, 0xff, 0xfc]).await.unwrap();
        };
        let (result, ()) = tokio::join!(server, client);
        assert!(matches!(result, Err(Error::Framing)));
        assert_eq!(f.count.get(), 0);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn dra_to_hss_s6a_real_relay_socket() {
        use diameter_router::{Peer, Route, Service};
        let hss = bind_loopback().await.unwrap();
        let hss_addr = hss.local_addr().unwrap();
        let dra = diameter_router::bind_loopback().await.unwrap();
        let dra_addr = dra.local_addr().unwrap();
        let mut p = peer(Application::S6a);
        p.origin_realm = "visited.invalid";
        p.hss_realm = "home.invalid";
        let relay = RelayPeer {
            host: "dra.lab.invalid",
            realm: "router.invalid",
        };
        let route = Route {
            downstream: Peer {
                host: p.origin_host,
                realm: p.origin_realm,
            },
            router: Peer {
                host: relay.host,
                realm: relay.realm,
            },
            upstream: Peer {
                host: p.hss_host,
                realm: p.hss_realm,
            },
            endpoint: hss_addr,
            service: Service::S6a,
        };
        let f = Fixture::new();
        let hss_server = serve_relay_one(hss, &p, &relay, Application::S6a, &f);
        let dra_server = diameter_router::serve_one(dra, &route);
        let client = async {
            let mut socket = TcpStream::connect(dra_addr).await.unwrap();
            let cer = capabilities(
                true,
                (1, 2),
                p.origin_host,
                p.origin_realm,
                Application::S6a,
            )
            .unwrap();
            write_frame(&mut socket, &cer).await.unwrap();
            let cea = read_frame(&mut socket).await.unwrap().unwrap();
            assert_eq!(
                check_capabilities(&cea, false, relay.host, relay.realm, Application::S6a).unwrap(),
                (1, 2)
            );
            let raw = air(3);
            let mut m = Message::parse(&raw).unwrap();
            for a in &mut m.avps {
                if a.vendor.is_none() && a.code == AVP_ORIGIN_REALM {
                    a.data = p.origin_realm.as_bytes();
                }
                if a.vendor.is_none() && a.code == 283 {
                    a.data = p.hss_realm.as_bytes();
                }
            }
            write_frame(&mut socket, &m.encode().unwrap())
                .await
                .unwrap();
            let reply = read_frame(&mut socket).await.unwrap().unwrap();
            let a = Message::parse(&reply).unwrap();
            assert_eq!(
                (
                    a.header.application,
                    a.header.command,
                    a.header.hop_by_hop,
                    a.header.end_to_end
                ),
                (APP_S6A, 318, 3, 3)
            );
            assert!(a
                .avps
                .iter()
                .any(|a| a.vendor == Some(VENDOR_3GPP) && a.code == 1413));
            assert!(a.avps.iter().any(|a| a.vendor.is_none()
                && a.code == AVP_ORIGIN_REALM
                && a.data == p.hss_realm.as_bytes()));
            socket.shutdown().await.unwrap();
        };
        let (hss_count, dra_count, ()) = tokio::join!(hss_server, dra_server, client);
        assert_eq!(hss_count.unwrap(), 1);
        assert_eq!(dra_count.unwrap(), 1);
        assert_eq!(f.count.get(), 1);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn relay_record_cannot_bypass_direct_mode() {
        let listener = bind_loopback().await.unwrap();
        let addr = listener.local_addr().unwrap();
        let p = peer(Application::S6a);
        let f = Fixture::new();
        let server = serve_one(listener, &p, Application::S6a, &f);
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            handshake(&mut s, Application::S6a).await;
            let raw = air(3);
            let mut m = Message::parse(&raw).unwrap();
            m.avps.push(avp(282, p.origin_host.as_bytes(), true));
            write_frame(&mut s, &m.encode().unwrap()).await.unwrap();
            s.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(server, client);
        assert!(result.is_err());
        assert_eq!(f.count.get(), 0);
    }
    #[test]
    fn missing_wrong_duplicate_route_record_rejected() {
        let p = peer(Application::S6a);
        let raw = air(3);
        let mut m = Message::parse(&raw).unwrap();
        assert!(strip_relay(&raw, &p).is_err());
        m.avps.push(avp(282, b"wrong.invalid", true));
        assert!(strip_relay(&m.encode().unwrap(), &p).is_err());
        m.avps.pop();
        m.avps.push(avp(282, p.origin_host.as_bytes(), false));
        assert!(strip_relay(&m.encode().unwrap(), &p).is_err());
        m.avps.pop();
        m.avps.push(avp(282, p.origin_host.as_bytes(), true));
        assert!(strip_relay(&m.encode().unwrap(), &p).is_ok());
        m.avps.push(avp(282, p.origin_host.as_bytes(), true));
        assert!(strip_relay(&m.encode().unwrap(), &p).is_err());
    }
}
