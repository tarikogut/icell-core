//! Static, single-next-hop, synthetic Diameter relay for isolated loopback tests.
//! RFC 6733 framing/peer exchange and routing concepts, not DRA/DEA conformance.
#![forbid(unsafe_code)]
use diameter::{
    Avp, Header, Message, APP_BASE, APP_S6A, AVP_AUTH_APPLICATION_ID, AVP_DESTINATION_HOST,
    AVP_DESTINATION_REALM, AVP_HOST_IP_ADDRESS, AVP_ORIGIN_HOST, AVP_ORIGIN_REALM,
    AVP_PRODUCT_NAME, AVP_RESULT_CODE, AVP_SESSION_ID, AVP_VENDOR_ID,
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

pub const ROUTE_RECORD: u32 = 282;
const PROXY_INFO: u32 = 284;
const SERVICE_CONTEXT: u32 = 461;
const APP_CREDIT: u32 = 4;
const CCR_CCA: u32 = 272;
const MAX_REQUESTS: usize = 32;
const DEADLINE: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service<'a> {
    S6a,
    Gy { context: &'a str },
    Ro { context: &'a str },
}
impl Service<'_> {
    pub fn application(self) -> u32 {
        match self {
            Self::S6a => APP_S6A,
            _ => APP_CREDIT,
        }
    }
    fn command_allowed(self, cmd: u32) -> bool {
        match self {
            Self::S6a => matches!(cmd, 316 | 318),
            _ => cmd == CCR_CCA,
        }
    }
}
#[derive(Clone, Copy)]
pub struct Peer<'a> {
    pub host: &'a str,
    pub realm: &'a str,
}
/// Fully static routing authority. The caller obtains authorization from trusted
/// in-process policy; a CER identity does not authenticate a peer.
pub struct Route<'a> {
    pub downstream: Peer<'a>,
    pub router: Peer<'a>,
    pub upstream: Peer<'a>,
    pub endpoint: SocketAddr,
    pub service: Service<'a>,
}
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Timeout,
    Framing,
    Diameter(diameter::Error),
    Policy,
    Loop,
    Duplicate,
    Mismatch,
    Missing(u32),
    Invalid(u32),
}
impl From<diameter::Error> for Error {
    fn from(e: diameter::Error) -> Self {
        Self::Diameter(e)
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn text(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
}
impl Route<'_> {
    fn validate(&self) -> Result<(), Error> {
        if !self.endpoint.ip().is_loopback() || self.endpoint.port() == 0 {
            return Err(Error::Policy);
        }
        for p in [self.downstream, self.router, self.upstream] {
            if !text(p.host) || !text(p.realm) {
                return Err(Error::Policy);
            }
        }
        if self
            .downstream
            .realm
            .eq_ignore_ascii_case(self.upstream.realm)
            || self
                .downstream
                .host
                .eq_ignore_ascii_case(self.upstream.host)
            || self.router.host.eq_ignore_ascii_case(self.upstream.host)
            || self.router.host.eq_ignore_ascii_case(self.downstream.host)
        {
            return Err(Error::Policy);
        }
        if let Service::Gy { context } | Service::Ro { context } = self.service {
            if context.is_empty()
                || context.len() > 255
                || !context.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(Error::Policy);
            }
        }
        Ok(())
    }
}
pub async fn bind_loopback() -> Result<TcpListener, Error> {
    Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?)
}
async fn read(s: &mut TcpStream) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    timeout(DEADLINE, async {
        let mut prefix = [0u8; 4];
        if s.read(&mut prefix[..1]).await? == 0 {
            return Ok(None);
        }
        s.read_exact(&mut prefix[1..]).await?;
        let n = u32::from_be_bytes([0, prefix[1], prefix[2], prefix[3]]) as usize;
        if prefix[0] != 1 || !(20..=MAX_FRAME).contains(&n) || n % 4 != 0 {
            return Err(Error::Framing);
        }
        let mut data = Zeroizing::new(vec![0; n]);
        data[..4].copy_from_slice(&prefix);
        s.read_exact(&mut data[4..]).await?;
        Ok(Some(data))
    })
    .await
    .map_err(|_| Error::Timeout)?
}
async fn write(s: &mut TcpStream, wire: &[u8]) -> Result<(), Error> {
    timeout(DEADLINE, s.write_all(wire))
        .await
        .map_err(|_| Error::Timeout)??;
    Ok(())
}
fn avp(code: u32, data: &[u8], mandatory: bool) -> Avp<'_> {
    Avp {
        code,
        vendor: None,
        data,
        mandatory,
    }
}
fn base_opt<'a>(a: &[Avp<'a>], code: u32) -> Result<Option<&'a [u8]>, Error> {
    let mut i = a.iter().filter(|x| x.code == code && x.vendor.is_none());
    let first = i.next();
    if i.next().is_some() {
        return Err(Error::Invalid(code));
    }
    if first.is_some_and(|v| !v.mandatory) {
        return Err(Error::Invalid(code));
    }
    Ok(first.map(|x| x.data))
}
fn base<'a>(a: &[Avp<'a>], code: u32) -> Result<&'a [u8], Error> {
    base_opt(a, code)?.ok_or(Error::Missing(code))
}
fn peer_identity(a: &[Avp<'_>], p: Peer<'_>) -> Result<(), Error> {
    if base(a, AVP_ORIGIN_HOST)? != p.host.as_bytes()
        || base(a, AVP_ORIGIN_REALM)? != p.realm.as_bytes()
    {
        return Err(Error::Policy);
    }
    Ok(())
}
fn vendor_application(app: u32) -> Result<Vec<u8>, Error> {
    let vendor = VENDOR_3GPP.to_be_bytes();
    let app = app.to_be_bytes();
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
    peer: Peer<'_>,
    service: Service<'_>,
) -> Result<Vec<u8>, Error> {
    let ven = [0u8; 4];
    let app_id = service.application().to_be_bytes();
    let grouped = vendor_application(service.application())?;
    let result = 2001u32.to_be_bytes();
    let mut avps = vec![
        avp(AVP_ORIGIN_HOST, peer.host.as_bytes(), true),
        avp(AVP_ORIGIN_REALM, peer.realm.as_bytes(), true),
        avp(AVP_HOST_IP_ADDRESS, &[0, 1, 127, 0, 0, 1], true),
        avp(AVP_VENDOR_ID, &ven, true),
        avp(AVP_PRODUCT_NAME, b"iCell Router Lab", false),
    ];
    avps.push(if service == Service::S6a {
        avp(AVP_VENDOR_SPECIFIC_APPLICATION_ID, &grouped, true)
    } else {
        avp(AVP_AUTH_APPLICATION_ID, &app_id, true)
    });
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
fn check_caps(
    wire: &[u8],
    request: bool,
    peer: Peer<'_>,
    service: Service<'_>,
) -> Result<(u32, u32), Error> {
    let m = Message::parse(wire)?;
    m.validate_capabilities()?;
    if m.header.flags != if request { 0x80 } else { 0 } {
        return Err(Error::Mismatch);
    }
    peer_identity(&m.avps, peer)?;
    for a in &m.avps {
        if a.vendor.is_some()
            || a.mandatory == (a.code == AVP_PRODUCT_NAME)
            || !matches!(
                a.code,
                AVP_ORIGIN_HOST
                    | AVP_ORIGIN_REALM
                    | AVP_HOST_IP_ADDRESS
                    | AVP_VENDOR_ID
                    | AVP_PRODUCT_NAME
                    | AVP_AUTH_APPLICATION_ID
                    | AVP_VENDOR_SPECIFIC_APPLICATION_ID
                    | AVP_RESULT_CODE
            )
        {
            return Err(Error::Policy);
        }
        if a.code == AVP_HOST_IP_ADDRESS && a.data != [0, 1, 127, 0, 0, 1] {
            return Err(Error::Policy);
        }
    }
    if service == Service::S6a {
        if base_opt(&m.avps, AVP_AUTH_APPLICATION_ID)?.is_some() {
            return Err(Error::Policy);
        }
        let inner = diameter::parse_avps(base(&m.avps, AVP_VENDOR_SPECIFIC_APPLICATION_ID)?)?;
        if inner.len() != 2
            || base(&inner, AVP_VENDOR_ID)? != VENDOR_3GPP.to_be_bytes()
            || base(&inner, AVP_AUTH_APPLICATION_ID)? != service.application().to_be_bytes()
        {
            return Err(Error::Policy);
        }
    } else if base_opt(&m.avps, AVP_VENDOR_SPECIFIC_APPLICATION_ID)?.is_some()
        || base(&m.avps, AVP_AUTH_APPLICATION_ID)? != APP_CREDIT.to_be_bytes()
    {
        return Err(Error::Policy);
    }
    if !request && base(&m.avps, AVP_RESULT_CODE)? != 2001u32.to_be_bytes() {
        return Err(Error::Policy);
    }
    Ok((m.header.hop_by_hop, m.header.end_to_end))
}
fn route_request(m: &Message<'_>, r: &Route<'_>) -> Result<(), Error> {
    if m.header.flags != 0xc0
        || m.header.application != r.service.application()
        || !r.service.command_allowed(m.header.command)
    {
        return Err(Error::Policy);
    }
    peer_identity(&m.avps, r.downstream)?;
    if base(&m.avps, AVP_DESTINATION_REALM)? != r.upstream.realm.as_bytes()
        || base_opt(&m.avps, AVP_DESTINATION_HOST)?.is_some_and(|x| x != r.upstream.host.as_bytes())
    {
        return Err(Error::Policy);
    }
    let sid = base(&m.avps, AVP_SESSION_ID)?;
    if sid.is_empty() || sid.len() > 255 {
        return Err(Error::Invalid(AVP_SESSION_ID));
    }
    if let Service::Gy { context } | Service::Ro { context } = r.service {
        if base(&m.avps, SERVICE_CONTEXT)? != context.as_bytes() {
            return Err(Error::Policy);
        }
    }
    if let Some(app) = base_opt(&m.avps, AVP_AUTH_APPLICATION_ID)? {
        if app != r.service.application().to_be_bytes() {
            return Err(Error::Policy);
        }
    }
    if let Some(v) = base_opt(&m.avps, AVP_VENDOR_SPECIFIC_APPLICATION_ID)? {
        let avps = diameter::parse_avps(v)?;
        if avps.len() != 2
            || base(&avps, AVP_VENDOR_ID)? != VENDOR_3GPP.to_be_bytes()
            || base(&avps, AVP_AUTH_APPLICATION_ID)? != r.service.application().to_be_bytes()
        {
            return Err(Error::Policy);
        }
    }
    let mut seen = HashSet::new();
    for a in &m.avps {
        if a.code == PROXY_INFO && a.vendor.is_none() {
            return Err(Error::Policy);
        } // strict direct-relay profile
        if a.code == ROUTE_RECORD && a.vendor.is_none() {
            if !a.mandatory {
                return Err(Error::Invalid(ROUTE_RECORD));
            }
            let id = std::str::from_utf8(a.data).map_err(|_| Error::Invalid(ROUTE_RECORD))?;
            if !text(id)
                || !seen.insert(id.to_ascii_lowercase())
                || [r.router.host, r.upstream.host, r.downstream.host]
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(id))
            {
                return Err(Error::Loop);
            }
        }
    }
    Ok(())
}
fn relay_request(m: &Message<'_>, r: &Route<'_>, hop: u32) -> Result<Zeroizing<Vec<u8>>, Error> {
    route_request(m, r)?;
    let mut avps = m.avps.clone();
    // RFC 6733 §6.7.1: append identity of the immediate sending peer's CER.
    avps.push(avp(ROUTE_RECORD, r.downstream.host.as_bytes(), true));
    Ok(Zeroizing::new(
        Message {
            header: Header {
                hop_by_hop: hop,
                ..m.header
            },
            avps,
        }
        .encode()?,
    ))
}
fn relay_answer(
    m: &Message<'_>,
    from: &Message<'_>,
    r: &Route<'_>,
    upstream_hop: u32,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if m.header.flags != 0x40
        || m.header.command != from.header.command
        || m.header.application != from.header.application
        || m.header.end_to_end != from.header.end_to_end
        || m.header.hop_by_hop != upstream_hop
    {
        return Err(Error::Mismatch);
    }
    peer_identity(&m.avps, r.upstream)?;
    if base_opt(&m.avps, AVP_DESTINATION_REALM)?.is_some()
        || base_opt(&m.avps, AVP_DESTINATION_HOST)?.is_some()
        || base(&m.avps, AVP_SESSION_ID)? != base(&from.avps, AVP_SESSION_ID)?
    {
        return Err(Error::Mismatch);
    }
    if m.avps
        .iter()
        .any(|a| a.vendor.is_none() && matches!(a.code, PROXY_INFO | ROUTE_RECORD))
    {
        return Err(Error::Mismatch);
    }
    // Require a base Result-Code in the selected S6a/Gy/Ro lab subset.
    if base(&m.avps, AVP_RESULT_CODE)?.len() != 4 {
        return Err(Error::Mismatch);
    }
    Ok(Zeroizing::new(
        Message {
            header: Header {
                hop_by_hop: from.header.hop_by_hop,
                ..m.header
            },
            avps: m.avps.clone(),
        }
        .encode()?,
    ))
}
/// One downstream peer and one fixed loopback upstream. No path from packet
/// contents to DNS or sockets. On unsupported routing or correlation failures
/// close the connection without synthesizing an incomplete Diameter error.
pub async fn serve_one(listener: TcpListener, route: &Route<'_>) -> Result<usize, Error> {
    route.validate()?;
    if !listener.local_addr()?.ip().is_loopback() || listener.local_addr()? == route.endpoint {
        return Err(Error::Policy);
    }
    let (mut d, peer) = timeout(DEADLINE, listener.accept())
        .await
        .map_err(|_| Error::Timeout)??;
    if !peer.ip().is_loopback() {
        return Err(Error::Policy);
    }
    let cer = read(&mut d).await?.ok_or(Error::Framing)?;
    let downstream_ids = check_caps(&cer, true, route.downstream, route.service)?;
    let mut u = timeout(DEADLINE, TcpStream::connect(route.endpoint))
        .await
        .map_err(|_| Error::Timeout)??;
    if !u.peer_addr()?.ip().is_loopback() {
        return Err(Error::Policy);
    }
    // One connection and one in-flight message; no peer failover.
    let ids = (0x5a00_0000, 0x5a00_0001);
    write(
        &mut u,
        &capabilities(true, ids, route.router, route.service)?,
    )
    .await?;
    let cea = read(&mut u).await?.ok_or(Error::Framing)?;
    if check_caps(&cea, false, route.upstream, route.service)? != ids {
        return Err(Error::Mismatch);
    }
    write(
        &mut d,
        &capabilities(false, downstream_ids, route.router, route.service)?,
    )
    .await?;
    let mut seen = HashSet::from([downstream_ids.1]);
    let mut count = 0;
    while count < MAX_REQUESTS {
        let Some(wire) = read(&mut d).await? else {
            return Ok(count);
        };
        let m = Message::parse(&wire)?;
        if !seen.insert(m.header.end_to_end) {
            return Err(Error::Duplicate);
        }
        let hop = ids.0 + 1 + count as u32;
        write(&mut u, &relay_request(&m, route, hop)?).await?;
        let reply = read(&mut u).await?.ok_or(Error::Framing)?;
        let answer = Message::parse(&reply)?;
        write(&mut d, &relay_answer(&answer, &m, route, hop)?).await?;
        count += 1;
    }
    Ok(count)
}
/// Validate a trusted roaming-policy request against the static route before
/// opening an upstream socket. Direction is subscriber travel relative to the
/// local tenant (inbound = foreign home realm is upstream, outbound = foreign
/// visited realm is downstream). Both PLMNs and tenant must be supplied by the
/// authenticated caller, not inferred from packet data. The anchor decision
/// is returned, never treated as a network endpoint.
pub fn authorize_route(
    route: &Route<'_>,
    registry: &icell_roaming_policy::Registry,
    ctx: &icell_roaming_policy::Request<'_>,
) -> Result<icell_roaming_policy::Decision, Error> {
    use icell_roaming_policy::{Direction, Service as PolicyService};
    route.validate()?;
    let service = match route.service {
        Service::S6a => PolicyService::S6a,
        Service::Gy { .. } => PolicyService::Gy,
        Service::Ro { .. } => PolicyService::Ro,
    };
    let partner = match ctx.direction {
        Direction::Inbound => route.upstream.realm,
        Direction::Outbound => route.downstream.realm,
    };
    if ctx.service != service || ctx.partner_realm != partner {
        return Err(Error::Policy);
    }
    registry.authorize(ctx).map_err(|_| Error::Policy)
}
/// Preferred entry point for roaming lab traffic. Static policy and routing
/// are validated together before accepting a connection.
pub async fn serve_authorized(
    listener: TcpListener,
    route: &Route<'_>,
    registry: &icell_roaming_policy::Registry,
    ctx: &icell_roaming_policy::Request<'_>,
) -> Result<(usize, icell_roaming_policy::Decision), Error> {
    let decision = authorize_route(route, registry, ctx)?;
    let count = serve_one(listener, route).await?;
    Ok((count, decision))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn plan(endpoint: SocketAddr, service: Service<'static>) -> Route<'static> {
        Route {
            downstream: Peer {
                host: "mme.visited.invalid",
                realm: "visited.invalid",
            },
            router: Peer {
                host: "dra.lab.invalid",
                realm: "router.invalid",
            },
            upstream: Peer {
                host: "hss.home.invalid",
                realm: "home.invalid",
            },
            endpoint,
            service,
        }
    }
    fn req(r: &Route<'_>, end: u32, route_record: Option<&[u8]>, bad_realm: bool) -> Vec<u8> {
        let app = r.service.application();
        let cmd = if app == APP_S6A { 318 } else { 272 };
        let app_bytes = app.to_be_bytes();
        let n = 0u32.to_be_bytes();
        let mut a = vec![
            avp(AVP_ORIGIN_HOST, r.downstream.host.as_bytes(), true),
            avp(AVP_ORIGIN_REALM, r.downstream.realm.as_bytes(), true),
            avp(
                AVP_DESTINATION_REALM,
                if bad_realm {
                    b"unknown.invalid"
                } else {
                    r.upstream.realm.as_bytes()
                },
                true,
            ),
            avp(AVP_SESSION_ID, b"mme.visited.invalid;1", true),
            avp(AVP_AUTH_APPLICATION_ID, &app_bytes, true),
        ];
        if let Service::Gy { context } | Service::Ro { context } = r.service {
            a.push(avp(SERVICE_CONTEXT, context.as_bytes(), true));
            a.push(avp(415, &n, true));
        }
        if let Some(record) = route_record {
            a.push(avp(ROUTE_RECORD, record, true));
        }
        Message {
            header: Header {
                flags: 0xc0,
                command: cmd,
                application: app,
                hop_by_hop: 10,
                end_to_end: end,
            },
            avps: a,
        }
        .encode()
        .unwrap()
    }
    fn response(m: &Message<'_>, r: &Route<'_>, bad_hop: bool) -> Vec<u8> {
        let result = 2001u32.to_be_bytes();
        Message {
            header: Header {
                flags: 0x40,
                hop_by_hop: m.header.hop_by_hop + u32::from(bad_hop),
                ..m.header
            },
            avps: vec![
                avp(AVP_ORIGIN_HOST, r.upstream.host.as_bytes(), true),
                avp(AVP_ORIGIN_REALM, r.upstream.realm.as_bytes(), true),
                avp(AVP_SESSION_ID, base(&m.avps, AVP_SESSION_ID).unwrap(), true),
                avp(AVP_RESULT_CODE, &result, true),
            ],
        }
        .encode()
        .unwrap()
    }
    async fn handshake(s: &mut TcpStream, r: &Route<'_>) {
        let cer = capabilities(true, (1, 2), r.downstream, r.service).unwrap();
        write(s, &cer).await.unwrap();
        let answer = read(s).await.unwrap().unwrap();
        assert_eq!(
            check_caps(&answer, false, r.router, r.service).unwrap(),
            (1, 2)
        );
    }
    async fn upstream(listener: TcpListener, r: &Route<'_>, bad_hop: bool, want_request: bool) {
        let (mut s, _) = listener.accept().await.unwrap();
        let cer = read(&mut s).await.unwrap().unwrap();
        let ids = check_caps(&cer, true, r.router, r.service).unwrap();
        write(
            &mut s,
            &capabilities(false, ids, r.upstream, r.service).unwrap(),
        )
        .await
        .unwrap();
        if want_request {
            let raw = read(&mut s).await.unwrap().unwrap();
            let m = Message::parse(&raw).unwrap();
            assert_ne!(m.header.hop_by_hop, 10);
            assert_eq!(m.header.end_to_end, 3);
            assert_eq!(
                base(&m.avps, ROUTE_RECORD).unwrap(),
                r.downstream.host.as_bytes()
            );
            assert_eq!(
                base(&m.avps, AVP_ORIGIN_HOST).unwrap(),
                r.downstream.host.as_bytes()
            );
            write(&mut s, &response(&m, r, bad_hop)).await.unwrap();
        } else {
            assert!(read(&mut s).await.unwrap().is_none());
        }
    }
    async fn success(service: Service<'static>) {
        let upstream_listener = bind_loopback().await.unwrap();
        let downstream_listener = bind_loopback().await.unwrap();
        let r = plan(upstream_listener.local_addr().unwrap(), service);
        let addr = downstream_listener.local_addr().unwrap();
        let route = serve_one(downstream_listener, &r);
        let server = upstream(upstream_listener, &r, false, true);
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            handshake(&mut s, &r).await;
            let bytes = req(&r, 3, None, false);
            s.write_all(&bytes[..3]).await.unwrap();
            tokio::task::yield_now().await;
            s.write_all(&bytes[3..]).await.unwrap();
            let answer = read(&mut s).await.unwrap().unwrap();
            let m = Message::parse(&answer).unwrap();
            assert_eq!(m.header.hop_by_hop, 10);
            assert_eq!(m.header.end_to_end, 3);
            assert_eq!(
                base(&m.avps, AVP_RESULT_CODE).unwrap(),
                2001u32.to_be_bytes()
            );
            assert_eq!(
                base(&m.avps, AVP_ORIGIN_HOST).unwrap(),
                r.upstream.host.as_bytes()
            );
            s.shutdown().await.unwrap();
        };
        let (result, (), ()) = tokio::join!(route, server, client);
        assert_eq!(result.unwrap(), 1);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn s6a_real_socket_route() {
        success(Service::S6a).await;
    }
    #[tokio::test(flavor = "current_thread")]
    async fn gy_real_socket_route() {
        success(Service::Gy {
            context: "data@lab.invalid",
        })
        .await;
    }
    #[tokio::test(flavor = "current_thread")]
    async fn ro_real_socket_route() {
        success(Service::Ro {
            context: "voice@lab.invalid",
        })
        .await;
    }
    #[tokio::test(flavor = "current_thread")]
    async fn correlated_response_mismatch_not_forwarded() {
        let up = bind_loopback().await.unwrap();
        let down = bind_loopback().await.unwrap();
        let r = plan(up.local_addr().unwrap(), Service::S6a);
        let addr = down.local_addr().unwrap();
        let router = serve_one(down, &r);
        let server = upstream(up, &r, true, true);
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            handshake(&mut s, &r).await;
            write(&mut s, &req(&r, 3, None, false)).await.unwrap();
            assert!(read(&mut s).await.unwrap().is_none());
        };
        let (result, (), ()) = tokio::join!(router, server, client);
        assert!(matches!(result, Err(Error::Mismatch)));
    }
    #[tokio::test(flavor = "current_thread")]
    async fn loop_rejected_before_forwarding() {
        let up = bind_loopback().await.unwrap();
        let down = bind_loopback().await.unwrap();
        let r = plan(up.local_addr().unwrap(), Service::S6a);
        let addr = down.local_addr().unwrap();
        let router = serve_one(down, &r);
        let server = upstream(up, &r, false, false);
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            handshake(&mut s, &r).await;
            write(&mut s, &req(&r, 3, Some(b"DRA.LAB.INVALID"), false))
                .await
                .unwrap();
            assert!(read(&mut s).await.unwrap().is_none());
        };
        let (result, (), ()) = tokio::join!(router, server, client);
        assert!(matches!(result, Err(Error::Loop)));
    }
    #[tokio::test(flavor = "current_thread")]
    async fn unknown_realm_not_forwarded() {
        let up = bind_loopback().await.unwrap();
        let down = bind_loopback().await.unwrap();
        let r = plan(up.local_addr().unwrap(), Service::S6a);
        let addr = down.local_addr().unwrap();
        let router = serve_one(down, &r);
        let server = upstream(up, &r, false, false);
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            handshake(&mut s, &r).await;
            write(&mut s, &req(&r, 3, None, true)).await.unwrap();
            assert!(read(&mut s).await.unwrap().is_none());
        };
        let (result, (), ()) = tokio::join!(router, server, client);
        assert!(matches!(result, Err(Error::Policy)));
    }
    #[test]
    fn external_endpoint_and_wrong_service_context_rejected() {
        let r = plan("192.0.2.1:3868".parse().unwrap(), Service::S6a);
        assert!(matches!(r.validate(), Err(Error::Policy)));
        let r = plan(
            "127.0.0.1:3868".parse().unwrap(),
            Service::Gy {
                context: "data@lab.invalid",
            },
        );
        let other = plan(
            r.endpoint,
            Service::Ro {
                context: "voice@lab.invalid",
            },
        );
        let raw = req(&other, 3, None, false);
        assert!(matches!(
            route_request(&Message::parse(&raw).unwrap(), &r),
            Err(Error::Policy)
        ));
    }
    #[test]
    fn roaming_agreement_binds_peer_direction_service_and_tenant() {
        use icell_roaming_policy::{Direction, Plmn, Registry, Request, Service as PolicyService};
        let registry =
            Registry::from_json(include_str!("../../roaming-policy/sample.json")).unwrap();
        let mut r = plan("127.0.0.1:3868".parse().unwrap(), Service::S6a);
        r.downstream.realm = "partner-one.lab.invalid";
        let mut ctx = Request {
            tenant: "host-mvno-a",
            direction: Direction::Outbound,
            home: Plmn::new("001", "01").unwrap(),
            visited: Plmn::new("999", "01").unwrap(),
            partner_realm: "partner-one.lab.invalid",
            service: PolicyService::S6a,
        };
        assert!(authorize_route(&r, &registry, &ctx).is_ok());
        ctx.tenant = "host-mvno-b";
        assert!(matches!(
            authorize_route(&r, &registry, &ctx),
            Err(Error::Policy)
        ));
        ctx.tenant = "host-mvno-a";
        ctx.service = PolicyService::Ro;
        assert!(matches!(
            authorize_route(&r, &registry, &ctx),
            Err(Error::Policy)
        ));
        ctx.service = PolicyService::S6a;
        ctx.direction = Direction::Inbound;
        assert!(matches!(
            authorize_route(&r, &registry, &ctx),
            Err(Error::Policy)
        ));
    }
}
