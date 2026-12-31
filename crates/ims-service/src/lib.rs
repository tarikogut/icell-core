#![forbid(unsafe_code)]
//! Synthetic collocated P/I/S-CSCF roles, strict UDP SIP lab. No public network.
pub mod aka;
pub mod dn;
pub mod pdu;
use icell_hss_diameter::Backend;
use ims_sip::{Message, StartLine};
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, time::timeout};
use zeroize::Zeroizing;
const LIMIT: usize = 32;
const MAX: usize = 8192;

#[derive(Debug)]
pub enum Error {
    Wire(ims_sip::Error),
    Io(io::Error),
    Policy,
    Auth,
    State,
    Capacity,
    Timeout,
    Backend,
    Invalid,
}
impl From<ims_sip::Error> for Error {
    fn from(e: ims_sip::Error) -> Self {
        Self::Wire(e)
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
#[derive(Clone)]
pub struct Subscriber {
    pub public: String,
    pub private: String,
}
pub struct Config {
    pub realm: String,
    pub scscf: String,
    pub subscribers: Vec<Subscriber>,
}
struct Challenge {
    peer: SocketAddr,
    call_id: String,
    cseq: u32,
    contact: String,
    nonce: String,
    xres: Zeroizing<[u8; 8]>,
    deadline: Instant,
}
struct Registration {
    peer: SocketAddr,
    contact: String,
    expires: Instant,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediaBinding {
    pub caller: SocketAddr,
    pub callee: SocketAddr,
    pub payload_type: u8,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum CallState {
    Invite,
    Accepted,
    Confirmed,
    Bye,
    Finished,
}
struct MessageTxn {
    from: String,
    to: String,
    caller_peer: SocketAddr,
    callee_peer: SocketAddr,
    via: String,
    cseq: u32,
    deadline: Instant,
}
#[derive(Clone, PartialEq, Eq)]
enum Offer {
    Rtp(SocketAddr),
    Msrp(String),
}
/// Exact negotiated MSRP paths and identities; only exists for confirmed,
/// live registered participants. Caller creates the loopback TCP endpoint.
pub struct MsrpBinding {
    pub caller: icell_msrp::SessionRoute,
    pub callee: icell_msrp::SessionRoute,
    pub permit: icell_msrp::imdn::SessionPermit,
}
struct Call {
    caller: String,
    callee: String,
    caller_peer: SocketAddr,
    callee_peer: SocketAddr,
    from: String,
    to: String,
    via: String,
    cseq: u32,
    state: CallState,
    caller_offer: Offer,
    callee_offer: Option<Offer>,
    msrp_control: Option<icell_msrp::imdn::SessionControl>,
    deadline: Instant,
}
pub struct Service<B: Backend> {
    socket: UdpSocket,
    virtual_pcscf: Option<SocketAddr>,
    backend: B,
    realm: String,
    scscf: String,
    subscribers: HashMap<String, String>,
    challenges: HashMap<String, Challenge>,
    registrations: HashMap<String, Registration>,
    calls: HashMap<String, Call>,
    messages: HashMap<String, MessageTxn>,
}

fn atom(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !b"<>,\"\\;".contains(&b))
}
fn addr(s: &str) -> Result<&str, Error> {
    let inside = s.strip_prefix('<').ok_or(Error::Invalid)?;
    let (a, suffix) = inside.split_once('>').ok_or(Error::Invalid)?;
    if !a.starts_with("sip:")
        || !atom(a)
        || (!suffix.is_empty() && !suffix.strip_prefix(";tag=").is_some_and(atom))
    {
        return Err(Error::Invalid);
    }
    Ok(a)
}
fn tag(s: &str) -> Option<&str> {
    s.split_once(">;tag=").map(|(_, t)| t)
}
fn one<'a>(m: &Message<'a>, n: &str) -> Result<&'a str, Error> {
    Ok(m.one(n)?)
}
fn opt<'a>(m: &Message<'a>, n: &str) -> Result<Option<&'a str>, Error> {
    match m.one(n) {
        Ok(v) => Ok(Some(v)),
        Err(ims_sip::Error::MissingHeader) => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn method<'a>(m: &Message<'a>) -> Result<(&'a str, &'a str), Error> {
    match m.start() {
        StartLine::Request { method, uri } => Ok((method, uri)),
        _ => Err(Error::Invalid),
    }
}
fn via_source(m: &Message<'_>, peer: SocketAddr) -> Result<(), Error> {
    let via = one(m, "via")?;
    let expected = format!("SIP/2.0/UDP {peer};branch=z9hG4bK");
    if !via.strip_prefix(&expected).is_some_and(atom) {
        return Err(Error::Policy);
    }
    Ok(())
}
fn contact_matches(value: &str, peer: SocketAddr) -> bool {
    addr(value)
        .ok()
        .and_then(|v| v.strip_prefix("sip:"))
        .and_then(|v| v.split_once('@'))
        .is_some_and(|(user, host)| atom(user) && host == peer.to_string())
}
fn is_public(aor: &str, realm: &str) -> bool {
    aor.strip_prefix("sip:")
        .and_then(|a| a.split_once('@'))
        .is_some_and(|(u, h)| atom(u) && h == realm)
}
fn response(
    m: &Message<'_>,
    code: u16,
    reason: &str,
    to: &str,
    extra: &str,
) -> Result<Vec<u8>, Error> {
    let cseq = one(m, "cseq")?;
    Ok(format!("SIP/2.0 {code} {reason}\r\nVia: {}\r\nFrom: {}\r\nTo: {to}\r\nCall-ID: {}\r\nCSeq: {cseq}\r\n{extra}Content-Length: 0\r\n\r\n",
        one(m,"via")?,one(m,"from")?,one(m,"call-id")?).into_bytes())
}
fn body_headers(m: &Message<'_>) -> Result<String, Error> {
    if m.body().is_empty() {
        return Ok("Content-Length: 0\r\n\r\n".into());
    }
    let c = one(m, "content-type")?;
    if !matches!(c, "application/sdp" | "text/plain") {
        return Err(Error::Invalid);
    }
    Ok(format!(
        "Content-Type: {c}\r\nContent-Length: {}\r\n\r\n",
        m.body().len()
    ))
}
fn forward(m: &Message<'_>, via: &str, uri: &str) -> Result<Vec<u8>, Error> {
    let (method, _) = method(m)?;
    let hops = one(m, "max-forwards")?
        .parse::<u32>()
        .map_err(|_| Error::Invalid)?;
    if hops < 1 {
        return Err(Error::Policy);
    }
    let mut w=format!("{method} {uri} SIP/2.0\r\nVia: {via}\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: {}\r\nMax-Forwards: {}\r\n{}",
        one(m,"from")?,one(m,"to")?,one(m,"call-id")?,one(m,"cseq")?,hops-1,body_headers(m)?).into_bytes();
    w.extend_from_slice(m.body());
    Ok(w)
}
fn relay_response(m: &Message<'_>, via: &str) -> Result<Vec<u8>, Error> {
    let StartLine::Response { code, reason } = m.start() else {
        return Err(Error::Invalid);
    };
    let mut w=format!("SIP/2.0 {code} {reason}\r\nVia: {via}\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: {}\r\n{}",
        one(m,"from")?,one(m,"to")?,one(m,"call-id")?,one(m,"cseq")?,body_headers(m)?).into_bytes();
    w.extend_from_slice(m.body());
    Ok(w)
}
/// Narrow synthetic SDP: one loopback IPv4 audio stream, dynamic PT 96,
/// L16/8000/1, no ICE/SRTP/RTCP negotiation or real audio codec.
pub fn media_offer(m: &Message<'_>) -> Result<SocketAddr, Error> {
    media_offer_for(m, Ipv4Addr::LOCALHOST)
}
fn media_offer_for(m: &Message<'_>, expected_ip: Ipv4Addr) -> Result<SocketAddr, Error> {
    if one(m, "content-type")? != "application/sdp" {
        return Err(Error::Invalid);
    }
    let text = std::str::from_utf8(m.body()).map_err(|_| Error::Invalid)?;
    let mut port = None;
    let mut connection = false;
    let mut rtpmap = false;
    for line in text.split("\r\n") {
        if line.contains(['\r', '\n']) {
            return Err(Error::Invalid);
        }
        if let Some(c) = line.strip_prefix("c=") {
            if connection || c != format!("IN IP4 {expected_ip}") {
                return Err(Error::Policy);
            }
            connection = true;
        }
        if let Some(x) = line.strip_prefix("m=audio ") {
            let p = x
                .strip_suffix(" RTP/AVP 96")
                .ok_or(Error::Invalid)?
                .parse::<u16>()
                .map_err(|_| Error::Invalid)?;
            if p < 1024 || port.replace(p).is_some() {
                return Err(Error::Policy);
            }
        } else if line.starts_with("m=") {
            return Err(Error::Invalid);
        }
        if line == "a=rtpmap:96 L16/8000/1" {
            if rtpmap {
                return Err(Error::Invalid);
            }
            rtpmap = true;
        } else if line.starts_with("a=") {
            return Err(Error::Invalid);
        }
    }
    if !connection || !rtpmap {
        return Err(Error::Invalid);
    }
    Ok(SocketAddr::from((expected_ip, port.ok_or(Error::Invalid)?)))
}
/// Single loopback TCP/MSRP text session, offer actpass / answer passive.
/// RFC 4975 path and accept attributes; RFC 6135 bounded setup subset.
/// The active caller initiates the MSRP connection after SIP ACK.
fn msrp_offer(m: &Message<'_>, expected_ip: Ipv4Addr, answer: bool) -> Result<String, Error> {
    if expected_ip != Ipv4Addr::LOCALHOST || one(m, "content-type")? != "application/sdp" {
        return Err(Error::Policy);
    }
    let s = std::str::from_utf8(m.body()).map_err(|_| Error::Invalid)?;
    let mut path = None;
    let mut port = None;
    let mut conn = false;
    let mut types = false;
    let mut wrapped = false;
    let mut setup = false;
    for line in s.split("\r\n") {
        if line.contains(['\r', '\n']) {
            return Err(Error::Invalid);
        }
        if let Some(c) = line.strip_prefix("c=") {
            if conn || c != "IN IP4 127.0.0.1" {
                return Err(Error::Policy);
            }
            conn = true;
        } else if let Some(media) = line.strip_prefix("m=message ") {
            let p = media
                .strip_suffix(" TCP/MSRP *")
                .ok_or(Error::Invalid)?
                .parse::<u16>()
                .map_err(|_| Error::Invalid)?;
            if p < 1024 || port.replace(p).is_some() {
                return Err(Error::Invalid);
            }
        } else if line.starts_with("m=") {
            return Err(Error::Invalid);
        } else if let Some(p) = line.strip_prefix("a=path:") {
            if path.replace(p).is_some() {
                return Err(Error::Invalid);
            }
        } else if line == "a=accept-types:message/cpim" {
            if types {
                return Err(Error::Invalid);
            }
            types = true;
        } else if line == "a=accept-wrapped-types:text/plain message/imdn+xml" {
            if wrapped {
                return Err(Error::Invalid);
            }
            wrapped = true;
        } else if line
            == if answer {
                "a=setup:passive"
            } else {
                "a=setup:actpass"
            }
        {
            if setup {
                return Err(Error::Invalid);
            }
            setup = true;
        } else if line.starts_with("a=") {
            return Err(Error::Invalid);
        }
    }
    if !conn || !types || !wrapped || !setup {
        return Err(Error::Invalid);
    }
    let p = port.ok_or(Error::Invalid)?;
    let route = path.ok_or(Error::Invalid)?;
    let prefix = format!("msrp://127.0.0.1:{p}/");
    let token = route
        .strip_prefix(&prefix)
        .and_then(|r| r.strip_suffix(";tcp"))
        .ok_or(Error::Policy)?;
    if !(4..=64).contains(&token.len())
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._+".contains(&b))
    {
        return Err(Error::Invalid);
    }
    Ok(route.into())
}
fn parse_offer(m: &Message<'_>, ip: Ipv4Addr) -> Result<Offer, Error> {
    if std::str::from_utf8(m.body())
        .map_err(|_| Error::Invalid)?
        .split("\r\n")
        .any(|x| x.starts_with("m=message "))
    {
        Ok(Offer::Msrp(msrp_offer(m, ip, false)?))
    } else {
        Ok(Offer::Rtp(media_offer_for(m, ip)?))
    }
}
impl<B: Backend> Service<B> {
    pub async fn bind(config: Config, backend: B) -> Result<Self, Error> {
        Self::bind_at(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), config, backend).await
    }
    /// Bind a caller-selected IPv4 loopback address; never a public listener.
    pub async fn bind_at(local: SocketAddrV4, config: Config, backend: B) -> Result<Self, Error> {
        if *local.ip() != Ipv4Addr::LOCALHOST || (local.port() != 0 && local.port() < 1024) {
            return Err(Error::Policy);
        }
        if !atom(&config.realm)
            || !config.scscf.strip_prefix("sip:").is_some_and(|h| {
                h.ends_with(&format!(".{}", config.realm))
                    && h.split('.').all(|l| {
                        !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
            })
            || config.subscribers.is_empty()
            || config.subscribers.len() > LIMIT
        {
            return Err(Error::Invalid);
        }
        let mut subscribers = HashMap::new();
        for s in config.subscribers {
            if !is_public(&s.public, &config.realm)
                || !atom(&s.private)
                || !s.private.ends_with(&format!("@{}", config.realm))
                || subscribers.insert(s.public, s.private).is_some()
            {
                return Err(Error::Invalid);
            }
        }
        Ok(Self {
            socket: UdpSocket::bind(local).await?,
            virtual_pcscf: None,
            backend,
            realm: config.realm,
            scscf: config.scscf,
            subscribers,
            challenges: HashMap::new(),
            registrations: HashMap::new(),
            calls: HashMap::new(),
            messages: HashMap::new(),
        })
    }
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.socket.local_addr()?)
    }
    fn prune(&mut self) {
        let now = Instant::now();
        self.challenges.retain(|_, s| s.deadline > now);
        self.registrations.retain(|_, s| s.expires > now);
        self.calls.retain(|_, s| s.deadline > now);
        self.messages.retain(|_, s| s.deadline > now);
    }
    pub fn registered(&self, aor: &str) -> bool {
        self.registrations
            .get(aor)
            .is_some_and(|r| r.expires > Instant::now())
    }
    pub fn media_binding(&self, id: &str) -> Option<MediaBinding> {
        let c = self.calls.get(id)?;
        if c.state != CallState::Confirmed
            || c.deadline <= Instant::now()
            || !self.registered(&c.caller)
            || !self.registered(&c.callee)
        {
            return None;
        }
        let (Offer::Rtp(caller), Some(Offer::Rtp(callee))) = (&c.caller_offer, &c.callee_offer)
        else {
            return None;
        };
        Some(MediaBinding {
            caller: *caller,
            callee: *callee,
            payload_type: 96,
        })
    }
    pub fn msrp_binding(&self, id: &str) -> Option<MsrpBinding> {
        let c = self.calls.get(id)?;
        if c.state != CallState::Confirmed
            || c.deadline <= Instant::now()
            || !self.registered(&c.caller)
            || !self.registered(&c.callee)
        {
            return None;
        }
        let (Offer::Msrp(a), Some(Offer::Msrp(b))) = (&c.caller_offer, &c.callee_offer) else {
            return None;
        };
        let permit = c.msrp_control.as_ref()?.permit();
        if !permit.active() {
            return None;
        }
        Some(MsrpBinding {
            permit,
            caller: icell_msrp::SessionRoute {
                local_path: a.clone(),
                remote_path: b.clone(),
                local_identity: c.caller.clone(),
                remote_identity: c.callee.clone(),
            },
            callee: icell_msrp::SessionRoute {
                local_path: b.clone(),
                remote_path: a.clone(),
                local_identity: c.callee.clone(),
                remote_identity: c.caller.clone(),
            },
        })
    }
    /// One bounded datagram dispatch from trusted synthetic lab peers.
    pub async fn step(&mut self) -> Result<(), Error> {
        let mut buf = [0u8; MAX + 1];
        let (n, peer) = timeout(Duration::from_secs(3), self.socket.recv_from(&mut buf))
            .await
            .map_err(|_| Error::Timeout)??;
        if n > MAX || !peer.ip().is_loopback() {
            return Err(Error::Policy);
        }
        self.prune();
        let m = Message::parse(&buf[..n])?;
        let (destination, wire) = self.dispatch(&m, peer).await?;
        timeout(
            Duration::from_secs(3),
            self.socket.send_to(&wire, destination),
        )
        .await
        .map_err(|_| Error::Timeout)??;
        Ok(())
    }
    fn proxy_via(&self, id: &str, seq: u32) -> Result<String, Error> {
        if !atom(id) {
            return Err(Error::Invalid);
        }
        Ok(format!(
            "SIP/2.0/UDP {};branch=z9hG4bKlab-{id}-{seq}",
            self.virtual_pcscf.unwrap_or(self.local_addr()?)
        ))
    }
    /// P-CSCF: bounded packet and source/Via binding; no user-supplied routes.
    /// I-CSCF: HSS public/private identity lookup and explicit single S-CSCF selection.
    /// S-CSCF: challenge, binding, service authorization and transaction routing.
    async fn dispatch(
        &mut self,
        m: &Message<'_>,
        peer: SocketAddr,
    ) -> Result<(SocketAddr, Vec<u8>), Error> {
        for h in ["route", "record-route", "proxy-authorization"] {
            if opt(m, h)?.is_some() {
                return Err(Error::Policy);
            }
        }
        match m.start() {
            StartLine::Request {
                method: "REGISTER",
                uri,
            } => {
                via_source(m, peer)?;
                self.register(m, peer, uri).await
            }
            StartLine::Request {
                method: "INVITE" | "ACK" | "BYE",
                ..
            } => {
                via_source(m, peer)?;
                self.call_request(m, peer)
            }
            StartLine::Request {
                method: "OPTIONS",
                uri,
            } => {
                via_source(m, peer)?;
                if *uri != format!("sip:{}", self.realm) || !m.body().is_empty() {
                    return Err(Error::Policy);
                }
                let from = addr(one(m, "from")?)?;
                self.caller(from, peer)?;
                let to = one(m, "to")?;
                if tag(to).is_some() {
                    return Err(Error::Policy);
                }
                let to = format!("{to};tag=icscf");
                Ok((peer,response(m,200,"OK",&to,"Allow: REGISTER, INVITE, ACK, BYE, MESSAGE, OPTIONS\r\nAccept: application/sdp, text/plain\r\n")?))
            }
            StartLine::Request {
                method: "MESSAGE", ..
            } => {
                via_source(m, peer)?;
                self.message_request(m, peer)
            }
            StartLine::Response { .. } => {
                if one(m, "cseq")?.split_ascii_whitespace().nth(1) == Some("MESSAGE") {
                    self.message_response(m, peer)
                } else {
                    self.call_response(m, peer)
                }
            }
            _ => Err(Error::Policy),
        }
    }
    async fn register(
        &mut self,
        m: &Message<'_>,
        peer: SocketAddr,
        uri: &str,
    ) -> Result<(SocketAddr, Vec<u8>), Error> {
        if uri != format!("sip:{}", self.realm) || !m.body().is_empty() {
            return Err(Error::Invalid);
        }
        let to = one(m, "to")?;
        let public = addr(to)?;
        let from = one(m, "from")?;
        if addr(from)? != public || tag(from).is_none() || tag(to).is_some() {
            return Err(Error::Policy);
        }
        let private = self.subscribers.get(public).ok_or(Error::Policy)?.clone();
        let contact = one(m, "contact")?;
        if !contact_matches(contact, peer) {
            return Err(Error::Policy);
        }
        let callid = one(m, "call-id")?;
        if !atom(callid) {
            return Err(Error::Invalid);
        }
        let expires = opt(m, "expires")?
            .unwrap_or("300")
            .parse::<u64>()
            .map_err(|_| Error::Invalid)?;
        if !(1..=3600).contains(&expires) {
            return Err(Error::Policy);
        }
        let auth = opt(m, "authorization")?;
        let to_tag = format!("{to};tag=icscf");
        if let Some(value) = auth {
            let pending = self.challenges.remove(public).ok_or(Error::Auth)?;
            if pending.peer != peer
                || pending.call_id != callid
                || pending.contact != contact
                || m.cseq() != pending.cseq.checked_add(1).ok_or(Error::Auth)?
                || pending.deadline <= Instant::now()
            {
                return Err(Error::Auth);
            }
            aka::verify(
                value,
                &private,
                &self.realm,
                &pending.xres,
                &pending.nonce,
                uri,
            )?;
            let prof = self
                .backend
                .assign_server(&private, public, &self.scscf)
                .await
                .map_err(|_| Error::Backend)?;
            if prof.private != private
                || prof.public != public
                || prof.scscf.as_deref() != Some(self.scscf.as_str())
            {
                return Err(Error::Backend);
            }
            self.registrations.insert(
                public.into(),
                Registration {
                    peer,
                    contact: addr(contact)?.into(),
                    expires: Instant::now() + Duration::from_secs(expires),
                },
            );
            return Ok((
                peer,
                response(
                    m,
                    200,
                    "OK",
                    &to_tag,
                    &format!("Contact: {contact}\r\nExpires: {expires}\r\n"),
                )?,
            ));
        }
        if self.challenges.contains_key(public) {
            return Err(Error::State);
        }
        let prof = self
            .backend
            .ims_lookup(&private, public)
            .await
            .map_err(|_| Error::Backend)?;
        if prof.private != private
            || prof.public != public
            || prof.scscf.as_ref().is_some_and(|s| s != &self.scscf)
        {
            return Err(Error::Policy);
        }
        let v = self
            .backend
            .ims_vector(&private, public)
            .await
            .map_err(|_| Error::Backend)?;
        let nonce = aka::nonce(&v.rand, &v.autn);
        self.challenges.insert(
            public.into(),
            Challenge {
                peer,
                call_id: callid.into(),
                cseq: m.cseq(),
                contact: contact.into(),
                nonce: nonce.clone(),
                xres: Zeroizing::new(v.xres),
                deadline: Instant::now() + Duration::from_secs(30),
            },
        );
        Ok((peer,response(m,401,"Unauthorized",&to_tag,&format!("WWW-Authenticate: Digest realm=\"{}\", nonce=\"{nonce}\", algorithm=AKAv1-MD5, qop=\"auth\"\r\n",self.realm))?))
    }
    fn caller(&self, aor: &str, peer: SocketAddr) -> Result<&Registration, Error> {
        let binding = self.registrations.get(aor).ok_or(Error::Policy)?;
        if binding.expires <= Instant::now() || binding.peer != peer {
            return Err(Error::Policy);
        }
        Ok(binding)
    }
    fn call_request(
        &mut self,
        m: &Message<'_>,
        peer: SocketAddr,
    ) -> Result<(SocketAddr, Vec<u8>), Error> {
        let (kind, uri) = method(m)?;
        let from = one(m, "from")?;
        let to = one(m, "to")?;
        let caller = addr(from)?;
        let callee = addr(to)?;
        let id = one(m, "call-id")?;
        if !atom(id) || tag(from).is_none() {
            return Err(Error::Invalid);
        }
        self.caller(caller, peer)?;
        let destination = self.registrations.get(callee).ok_or(Error::Policy)?;
        if caller == callee || destination.expires <= Instant::now() {
            return Err(Error::Policy);
        }
        let dest_peer = destination.peer;
        let dest_contact = destination.contact.clone();
        let registration_deadline = destination
            .expires
            .min(self.registrations.get(caller).ok_or(Error::Policy)?.expires);
        let via = self.proxy_via(id, m.cseq())?;
        match kind {
            "INVITE" => {
                if uri != callee
                    || tag(to).is_some()
                    || self.calls.len() >= LIMIT
                    || self.calls.contains_key(id)
                {
                    return Err(Error::State);
                }
                let std::net::IpAddr::V4(ip) = peer.ip() else {
                    return Err(Error::Policy);
                };
                let media = parse_offer(m, ip)?;
                let msrp_control =
                    matches!(&media, Offer::Msrp(_)).then(icell_msrp::imdn::SessionControl::new);
                if self
                    .calls
                    .values()
                    .any(|c| c.caller_offer == media || c.callee_offer.as_ref() == Some(&media))
                {
                    if matches!(&media, Offer::Msrp(_)) {
                        return Err(Error::State);
                    }
                }
                let wire = forward(m, &via, &dest_contact)?;
                self.calls.insert(
                    id.into(),
                    Call {
                        caller: caller.into(),
                        callee: callee.into(),
                        caller_peer: peer,
                        callee_peer: dest_peer,
                        from: from.into(),
                        to: to.into(),
                        via: one(m, "via")?.into(),
                        cseq: m.cseq(),
                        state: CallState::Invite,
                        caller_offer: media,
                        callee_offer: None,
                        msrp_control,
                        deadline: Instant::now() + Duration::from_secs(30),
                    },
                );
                Ok((dest_peer, wire))
            }
            "ACK" | "BYE" => {
                let c = self.calls.get_mut(id).ok_or(Error::State)?;
                if c.caller != caller
                    || c.callee != callee
                    || c.caller_peer != peer
                    || c.callee_peer != dest_peer
                    || c.from != from
                    || c.to != to
                    || uri != callee
                    || !m.body().is_empty()
                {
                    return Err(Error::Policy);
                }
                let wire = forward(m, &via, &dest_contact)?;
                if kind == "ACK" {
                    if c.state != CallState::Accepted || m.cseq() != c.cseq {
                        return Err(Error::State);
                    }
                    c.state = CallState::Confirmed;
                    c.deadline = Instant::now() + Duration::from_secs(300);
                    if let Some(control) = &c.msrp_control {
                        control.activate_until(c.deadline.min(registration_deadline));
                    }
                } else {
                    if c.state != CallState::Confirmed || m.cseq() <= c.cseq {
                        return Err(Error::State);
                    }
                    c.state = CallState::Bye;
                    if let Some(control) = &c.msrp_control {
                        control.revoke();
                    }
                    c.cseq = m.cseq();
                    c.via = one(m, "via")?.into();
                    c.deadline = Instant::now() + Duration::from_secs(30);
                }
                Ok((dest_peer, wire))
            }
            _ => Err(Error::Policy),
        }
    }
    // Pager-mode text MESSAGE, not SMS-over-IMS RPDU or RCS MSRP.
    fn message_request(
        &mut self,
        m: &Message<'_>,
        peer: SocketAddr,
    ) -> Result<(SocketAddr, Vec<u8>), Error> {
        let (_, uri) = method(m)?;
        let from = one(m, "from")?;
        let to = one(m, "to")?;
        let caller = addr(from)?;
        let callee = addr(to)?;
        let id = one(m, "call-id")?;
        self.caller(caller, peer)?;
        if caller == callee
            || uri != callee
            || !atom(id)
            || tag(from).is_none()
            || tag(to).is_some()
            || self.calls.contains_key(id)
            || self.messages.contains_key(id)
            || self.messages.len() >= LIMIT
            || one(m, "content-type")? != "text/plain"
            || m.body().is_empty()
            || m.body().len() > 512
            || std::str::from_utf8(m.body()).is_err()
        {
            return Err(Error::Policy);
        }
        let route = self.registrations.get(callee).ok_or(Error::Policy)?;
        if route.expires <= Instant::now() {
            return Err(Error::Policy);
        }
        let wire = forward(m, &self.proxy_via(id, m.cseq())?, &route.contact)?;
        let dest = route.peer;
        self.messages.insert(
            id.into(),
            MessageTxn {
                from: from.into(),
                to: to.into(),
                caller_peer: peer,
                callee_peer: dest,
                via: one(m, "via")?.into(),
                cseq: m.cseq(),
                deadline: Instant::now() + Duration::from_secs(30),
            },
        );
        Ok((dest, wire))
    }
    fn message_response(
        &mut self,
        m: &Message<'_>,
        peer: SocketAddr,
    ) -> Result<(SocketAddr, Vec<u8>), Error> {
        let id = one(m, "call-id")?;
        let txn = self.messages.get(id).ok_or(Error::State)?;
        let StartLine::Response { code, .. } = m.start() else {
            return Err(Error::Invalid);
        };
        if !(200..=699).contains(code)
            || peer != txn.callee_peer
            || one(m, "via")? != self.proxy_via(id, txn.cseq)?
            || m.cseq() != txn.cseq
            || one(m, "from")? != txn.from
            || addr(one(m, "to")?)? != addr(&txn.to)?
            || tag(one(m, "to")?).is_none()
            || !m.body().is_empty()
        {
            return Err(Error::Policy);
        }
        let answer = relay_response(m, &txn.via)?;
        let destination = txn.caller_peer;
        self.messages.remove(id);
        Ok((destination, answer))
    }
    fn call_response(
        &mut self,
        m: &Message<'_>,
        peer: SocketAddr,
    ) -> Result<(SocketAddr, Vec<u8>), Error> {
        let StartLine::Response { code, .. } = m.start() else {
            return Err(Error::Invalid);
        };
        let id = one(m, "call-id")?;
        let proxy = self.proxy_via(id, m.cseq())?;
        if one(m, "via")? != proxy {
            return Err(Error::Policy);
        }
        let c = self.calls.get_mut(id).ok_or(Error::State)?;
        let from = one(m, "from")?;
        let to = one(m, "to")?;
        if c.callee_peer != peer
            || from != c.from
            || addr(to)? != c.callee
            || tag(to).is_none()
            || c.cseq != m.cseq()
        {
            return Err(Error::Policy);
        }
        if c.state == CallState::Invite {
            if one(m, "cseq")? != format!("{} INVITE", c.cseq) {
                return Err(Error::State);
            }
            match code {
                100..=199 => {}
                200 => {
                    let std::net::IpAddr::V4(ip) = peer.ip() else {
                        return Err(Error::Policy);
                    };
                    let media = match &c.caller_offer {
                        Offer::Rtp(_) => Offer::Rtp(media_offer_for(m, ip)?),
                        Offer::Msrp(_) => Offer::Msrp(msrp_offer(m, ip, true)?),
                    };
                    if media == c.caller_offer {
                        return Err(Error::Policy);
                    }
                    c.callee_offer = Some(media);
                    c.to = to.into();
                    c.state = CallState::Accepted;
                }
                300..=699 => c.state = CallState::Finished,
                _ => return Err(Error::Invalid),
            }
        } else if c.state == CallState::Bye {
            if one(m, "cseq")? != format!("{} BYE", c.cseq)
                || to != c.to
                || *code != 200
                || !m.body().is_empty()
            {
                return Err(Error::State);
            }
            c.state = CallState::Finished;
        } else {
            return Err(Error::State);
        }
        Ok((c.caller_peer, relay_response(m, &c.via)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use icell_hss_diameter::{BackendError, EpsVector, ImsVector, Profile};
    use std::cell::Cell;
    const REALM: &str = "ims.invalid";
    const SCSCF: &str = "sip:scscf.ims.invalid";
    const A: &str = "sip:alice@ims.invalid";
    const B: &str = "sip:bob@ims.invalid";
    const K: [u8; 16] = [0x11; 16];
    const OPC: [u8; 16] = [0x22; 16];
    struct Hss {
        sqn: Cell<u64>,
    }
    impl Hss {
        fn profile(
            private: &str,
            public: &str,
            scscf: Option<String>,
        ) -> Result<Profile, BackendError> {
            if !matches!(
                (private, public),
                ("alice@ims.invalid", A) | ("bob@ims.invalid", B)
            ) {
                return Err(BackendError::Denied);
            }
            Ok(Profile {
                apn: "ims".into(),
                ambr_up: 1000,
                ambr_down: 1000,
                private: private.into(),
                public: public.into(),
                scscf,
            })
        }
    }
    impl Backend for Hss {
        async fn eps_vector(&self, _: &str, _: &str, _: &str) -> Result<EpsVector, BackendError> {
            Err(BackendError::Denied)
        }
        async fn update_location(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<Profile, BackendError> {
            Err(BackendError::Denied)
        }
        async fn ims_lookup(&self, private: &str, public: &str) -> Result<Profile, BackendError> {
            Self::profile(private, public, None)
        }
        async fn ims_vector(&self, private: &str, public: &str) -> Result<ImsVector, BackendError> {
            Self::profile(private, public, None)?;
            let s = self.sqn.get() + 1;
            self.sqn.set(s);
            let seq = s.to_be_bytes()[2..].try_into().unwrap();
            let rand = [s as u8; 16];
            let amf = [0, 0];
            let m = icell_aka::milenage(&K, &OPC, &rand, &seq, &amf);
            Ok(ImsVector {
                rand,
                autn: icell_aka::autn(&seq, &amf, &m),
                xres: m.res,
                ck: m.ck,
                ik: m.ik,
            })
        }
        async fn assign_server(
            &self,
            private: &str,
            public: &str,
            server: &str,
        ) -> Result<Profile, BackendError> {
            Self::profile(private, public, Some(server.into()))
        }
    }
    fn config() -> Config {
        Config {
            realm: REALM.into(),
            scscf: SCSCF.into(),
            subscribers: vec![
                Subscriber {
                    public: A.into(),
                    private: "alice@ims.invalid".into(),
                },
                Subscriber {
                    public: B.into(),
                    private: "bob@ims.invalid".into(),
                },
            ],
        }
    }
    fn req(
        method: &str,
        target: &str,
        src: SocketAddr,
        from: &str,
        to: &str,
        id: &str,
        cseq: u32,
        extra: &str,
        body: &[u8],
    ) -> Vec<u8> {
        let mut w=format!("{method} {target} SIP/2.0\r\nVia: SIP/2.0/UDP {src};branch=z9hG4bKfixture-{id}-{cseq}\r\nFrom: {from}\r\nTo: {to}\r\nCall-ID: {id}\r\nCSeq: {cseq} {method}\r\nMax-Forwards: 70\r\n{extra}Content-Length: {}\r\n\r\n",body.len()).into_bytes();
        w.extend_from_slice(body);
        w
    }
    fn answer(m: &Message<'_>, to: &str, body: &[u8]) -> Vec<u8> {
        let mut out=format!("SIP/2.0 200 OK\r\nVia: {}\r\nFrom: {}\r\nTo: {to}\r\nCall-ID: {}\r\nCSeq: {}\r\n{}Content-Length: {}\r\n\r\n",
            one(m,"via").unwrap(),one(m,"from").unwrap(),one(m,"call-id").unwrap(),one(m,"cseq").unwrap(),
            if body.is_empty(){""}else{"Content-Type: application/sdp\r\n"},body.len()).into_bytes();
        out.extend_from_slice(body);
        out
    }
    fn sdp(port: u16) -> Vec<u8> {
        format!("v=0\r\no=lab 1 1 IN IP4 127.0.0.1\r\ns=lab\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio {port} RTP/AVP 96\r\na=rtpmap:96 L16/8000/1\r\n").into_bytes()
    }
    async fn socket() -> UdpSocket {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
    }
    async fn read(s: &UdpSocket) -> Vec<u8> {
        let mut b = vec![0; MAX];
        let (n, _) = timeout(Duration::from_secs(2), s.recv_from(&mut b))
            .await
            .unwrap()
            .unwrap();
        b.truncate(n);
        b
    }
    async fn register<B: Backend>(
        service: &mut Service<B>,
        ua: &UdpSocket,
        public: &str,
        private: &str,
        id: &str,
        last: &mut u64,
        wrong: bool,
    ) -> Result<(), Error> {
        let dst = service.local_addr()?;
        let src = ua.local_addr()?;
        let to = format!("<{public}>");
        let from = format!("{to};tag=ua");
        let contact = format!("<sip:ua@{src}>");
        let extra = format!("Contact: {contact}\r\nExpires: 300\r\n");
        ua.send_to(
            &req(
                "REGISTER",
                &format!("sip:{REALM}"),
                src,
                &from,
                &to,
                id,
                1,
                &extra,
                &[],
            ),
            dst,
        )
        .await?;
        service.step().await?;
        let challenge = read(ua).await;
        let m = Message::parse(&challenge)?;
        assert!(matches!(m.start(), StartLine::Response { code: 401, .. }));
        let ch = aka::parse(one(&m, "www-authenticate")?)?;
        let nonce = ch["nonce"];
        let res = aka::verify_autn(&K, &OPC, nonce, last)?;
        let uri = format!("sip:{REALM}");
        let cnonce = "abcdef012345";
        let digest = aka::digest(private, REALM, &res, nonce, cnonce, &uri);
        let value = if wrong {
            "00000000000000000000000000000000"
        } else {
            digest.as_str()
        };
        let auth=format!("{extra}Authorization: Digest username=\"{private}\", realm=\"{REALM}\", nonce=\"{nonce}\", uri=\"{uri}\", algorithm=AKAv1-MD5, qop=auth, nc=00000001, cnonce=\"{cnonce}\", response=\"{value}\"\r\n");
        ua.send_to(
            &req("REGISTER", &uri, src, &from, &to, id, 2, &auth, &[]),
            dst,
        )
        .await?;
        service.step().await?;
        let ok = read(ua).await;
        assert!(matches!(
            Message::parse(&ok)?.start(),
            StartLine::Response { code: 200, .. }
        ));
        Ok(())
    }
    #[tokio::test(flavor = "current_thread")]
    async fn two_real_sip_ua_aka_register_invite_ack_bye() {
        let mut s = Service::bind(config(), Hss { sqn: Cell::new(0) })
            .await
            .unwrap();
        let a = socket().await;
        let b = socket().await;
        register(&mut s, &a, A, "alice@ims.invalid", "reg-a", &mut 0, false)
            .await
            .unwrap();
        register(&mut s, &b, B, "bob@ims.invalid", "reg-b", &mut 0, false)
            .await
            .unwrap();
        assert!(s.registered(A) && s.registered(B));
        dialog(&mut s, &a, &b).await;
    }
    async fn dialog<Bk: Backend>(s: &mut Service<Bk>, a: &UdpSocket, b: &UdpSocket) {
        let src = a.local_addr().unwrap();
        let dst = s.local_addr().unwrap();
        let reserve_a = socket().await;
        let reserve_b = socket().await;
        let media_a = reserve_a.local_addr().unwrap();
        let media_b = reserve_b.local_addr().unwrap();
        drop(reserve_a);
        drop(reserve_b);

        // Capability query advertises implemented methods only (no RCS claims).
        a.send_to(
            &req(
                "OPTIONS",
                &format!("sip:{REALM}"),
                src,
                &format!("<{A}>;tag=alice"),
                &format!("<sip:service@{REALM}>"),
                "opt-1",
                1,
                "",
                &[],
            ),
            dst,
        )
        .await
        .unwrap();
        s.step().await.unwrap();
        let options = read(&a).await;
        let mm = Message::parse(&options).unwrap();
        assert!(matches!(mm.start(), StartLine::Response { code: 200, .. }));
        assert!(one(&mm, "allow").unwrap().contains("MESSAGE"));
        let text_from = format!("<{A}>;tag=alice");
        let text_to = format!("<{B}>");
        a.send_to(
            &req(
                "MESSAGE",
                B,
                src,
                &text_from,
                &text_to,
                "msg-1",
                1,
                "Content-Type: text/plain\r\n",
                b"synthetic message",
            ),
            dst,
        )
        .await
        .unwrap();
        s.step().await.unwrap();
        let msg = read(&b).await;
        let mm = Message::parse(&msg).unwrap();
        assert_eq!(mm.body(), b"synthetic message");
        b.send_to(&answer(&mm, &format!("{text_to};tag=bob"), &[]), dst)
            .await
            .unwrap();
        s.step().await.unwrap();
        assert!(matches!(
            Message::parse(&read(&a).await).unwrap().start(),
            StartLine::Response { code: 200, .. }
        ));

        let from = format!("<{A}>;tag=alice");
        let to = format!("<{B}>");
        let id = "call-1";
        a.send_to(
            &req(
                "INVITE",
                B,
                src,
                &from,
                &to,
                id,
                1,
                "Content-Type: application/sdp\r\n",
                &sdp(media_a.port()),
            ),
            dst,
        )
        .await
        .unwrap();
        s.step().await.unwrap();
        let invite = read(&b).await;
        let m = Message::parse(&invite).unwrap();
        assert!(matches!(
            m.start(),
            StartLine::Request {
                method: "INVITE",
                ..
            }
        ));
        let tagged = format!("{to};tag=bob");
        b.send_to(&answer(&m, &tagged, &sdp(media_b.port())), dst)
            .await
            .unwrap();
        s.step().await.unwrap();
        let accepted = read(&a).await;
        assert!(matches!(
            Message::parse(&accepted).unwrap().start(),
            StartLine::Response { code: 200, .. }
        ));
        assert!(s.media_binding(id).is_none());
        a.send_to(&req("ACK", B, src, &from, &tagged, id, 1, "", &[]), dst)
            .await
            .unwrap();
        s.step().await.unwrap();
        assert!(matches!(
            Message::parse(&read(&b).await).unwrap().start(),
            StartLine::Request { method: "ACK", .. }
        ));
        let binding = s.media_binding(id).unwrap();
        assert_eq!(binding.caller, media_a);
        assert_eq!(binding.callee, media_b);
        // Media endpoints are created using exactly the confirmed SDP binding.
        let (SocketAddr::V4(ma), SocketAddr::V4(mb)) = (binding.caller, binding.callee) else {
            panic!()
        };
        let mut rtp_a = icell_rtp::Endpoint::bind(
            ma,
            icell_rtp::Binding {
                peer: mb,
                local_ssrc: 1,
                remote_ssrc: 2,
                payload_type: binding.payload_type,
                initial_sequence: 1,
            },
        )
        .await
        .unwrap();
        let mut rtp_b = icell_rtp::Endpoint::bind(
            mb,
            icell_rtp::Binding {
                peer: ma,
                local_ssrc: 2,
                remote_ssrc: 1,
                payload_type: binding.payload_type,
                initial_sequence: 1,
            },
        )
        .await
        .unwrap();
        rtp_a
            .send(160, true, &[0x12, 0x34, 0x56, 0x78])
            .await
            .unwrap();
        assert_eq!(
            rtp_b.receive().await.unwrap().payload,
            vec![0x12, 0x34, 0x56, 0x78]
        );
        rtp_b
            .send(320, true, &[0x9a, 0xbc, 0xde, 0xf0])
            .await
            .unwrap();
        assert_eq!(
            rtp_a.receive().await.unwrap().payload,
            vec![0x9a, 0xbc, 0xde, 0xf0]
        );
        a.send_to(&req("BYE", B, src, &from, &tagged, id, 2, "", &[]), dst)
            .await
            .unwrap();
        s.step().await.unwrap();
        assert!(s.media_binding(id).is_none());
        rtp_a.close();
        rtp_b.close();
        assert!(matches!(
            rtp_a.send(480, false, &[1, 2]).await,
            Err(icell_rtp::Error::Closed)
        ));
        let bye = read(&b).await;
        let m = Message::parse(&bye).unwrap();
        b.send_to(&answer(&m, &tagged, &[]), dst).await.unwrap();
        s.step().await.unwrap();
        assert!(matches!(
            Message::parse(&read(&a).await).unwrap().start(),
            StartLine::Response { code: 200, .. }
        ));
    }
    #[tokio::test(flavor = "current_thread")]
    async fn wrong_aka_digest_denied_and_unregistered_call_denied() {
        let mut s = Service::bind(config(), Hss { sqn: Cell::new(0) })
            .await
            .unwrap();
        let a = socket().await;
        assert!(matches!(
            register(&mut s, &a, A, "alice@ims.invalid", "reg-a", &mut 0, true).await,
            Err(Error::Auth)
        ));
        assert!(!s.registered(A));
        let dst = s.local_addr().unwrap();
        a.send_to(
            &req(
                "INVITE",
                B,
                a.local_addr().unwrap(),
                &format!("<{A}>;tag=x"),
                &format!("<{B}>"),
                "bad-call",
                1,
                "Content-Type: application/sdp\r\n",
                &sdp(16000),
            ),
            dst,
        )
        .await
        .unwrap();
        assert!(matches!(s.step().await, Err(Error::Policy)));
    }
    #[test]
    fn digest_vector_matches_independent_known_md5() {
        // Independently generated Python hashlib fixture for binary RES.
        let d = aka::digest(
            "alice@ims.invalid",
            "ims.invalid",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            "bm9uY2U=",
            "abcdef01",
            "sip:ims.invalid",
        );
        assert_eq!(d.as_str(), "a0b018d766ce0fb153eb09522d4cc60b");
        assert!(aka::parse("Digest algorithm=AKAv1-MD5, algorithm=MD5").is_err());
        let m = icell_aka::milenage(&K, &OPC, &[9; 16], &[0, 0, 0, 0, 0, 1], &[0, 0]);
        let n = aka::nonce(&[9; 16], &icell_aka::autn(&[0, 0, 0, 0, 0, 1], &[0, 0], &m));
        let mut sqn = 0;
        assert!(aka::verify_autn(&K, &OPC, &n, &mut sqn).is_ok());
        assert!(aka::verify_autn(&K, &OPC, &n, &mut sqn).is_err());
    }
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires explicitly dedicated temporary local PostgreSQL"]
    async fn postgres_hss_aka_register_on_actual_udp() {
        use icell_hss_pg::{HssRepository, SyntheticSubscriber};
        let url = std::env::var("ICELL_IMS_TEST_PG_URL").expect("dedicated local test PostgreSQL");
        let cfg: tokio_postgres::Config = url.parse().unwrap();
        assert!(cfg.get_hosts().iter().all(|h|matches!(h,tokio_postgres::config::Host::Unix(path) if path.starts_with("/tmp")||path.starts_with("/private/tmp"))));
        assert_eq!(cfg.get_dbname(), Some("postgres"));
        let (client, connection) = cfg.connect(tokio_postgres::NoTls).await.unwrap();
        let task = tokio::spawn(async move {
            let _ = connection.await;
        });
        let repo = HssRepository::new(client);
        repo.migrate().await.unwrap();
        for (imsi, private, public) in [
            ("001010000000001", "alice@ims.invalid", A),
            ("001010000000002", "bob@ims.invalid", B),
        ] {
            repo.insert_synthetic_subscriber(&SyntheticSubscriber {
                imsi: imsi.into(),
                k: K,
                opc: OPC,
                initial_sqn: 1,
                allowed_plmns: vec!["00101".into()],
                apn: "ims".into(),
                ambr_up: 1000,
                ambr_down: 1000,
                ims_private_identity: private.into(),
                ims_public_identity: public.into(),
                ims_enabled: true,
            })
            .await
            .unwrap();
        }
        let mut service = Service::bind(config(), repo.clone()).await.unwrap();
        let a = socket().await;
        let b = socket().await;
        register(
            &mut service,
            &a,
            A,
            "alice@ims.invalid",
            "pg-reg-a",
            &mut 0,
            false,
        )
        .await
        .unwrap();
        register(
            &mut service,
            &b,
            B,
            "bob@ims.invalid",
            "pg-reg-b",
            &mut 0,
            false,
        )
        .await
        .unwrap();
        assert!(service.registered(A) && service.registered(B));
        dialog(&mut service, &a, &b).await;
        for (private, public) in [("alice@ims.invalid", A), ("bob@ims.invalid", B)] {
            let p = repo.lookup_ims(private, public).await.unwrap().unwrap();
            assert_eq!(p.scscf.as_deref(), Some(SCSCF));
        }
        drop(service);
        drop(repo);
        task.await.unwrap();
    }
    #[tokio::test(flavor = "current_thread")]
    async fn configured_bind_rejects_non_loopback_and_serves_selected_port() {
        let bad = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 5060);
        assert!(matches!(
            Service::bind_at(bad, config(), Hss { sqn: Cell::new(0) }).await,
            Err(Error::Policy)
        ));
        let reserved = socket().await;
        let SocketAddr::V4(addr) = reserved.local_addr().unwrap() else {
            panic!()
        };
        drop(reserved);
        let s = Service::bind_at(addr, config(), Hss { sqn: Cell::new(0) })
            .await
            .unwrap();
        assert_eq!(s.local_addr().unwrap(), SocketAddr::V4(addr));
    }
    // Independent synthetic UE SIP packets carried over actual loopback N3 UDP.
    // Active session resources are authorized by the SMF manager test fixture;
    // actual protected NAS PDU authorization is covered separately in smf-session.
    #[tokio::test(flavor = "current_thread")]
    async fn two_pdu_ues_ims_aka_sip_and_rtp_over_actual_gtpu() {
        use icell_gtpu::{Extension, Kind, Packet, PDU_SESSION_CONTAINER};
        use icell_identity::Supi;
        use icell_session::{
            Authorization, DnnPolicy, Manager, RanPeer, Resources, SessionKey, Slice,
        };
        let a = socket().await;
        let b = socket().await;
        let (SocketAddr::V4(ar), SocketAddr::V4(br)) =
            (a.local_addr().unwrap(), b.local_addr().unwrap())
        else {
            panic!()
        };
        let mut manager = Manager::new(Ipv4Addr::new(10, 45, 0, 0), 24, 4).unwrap();
        let mut allocations = Vec::new();
        for (imsi, down) in [("001010000000001", 101), ("001010000000002", 102)] {
            let supi = Supi::from_imsi(imsi).unwrap();
            let key = SessionKey::new(supi.clone(), 1).unwrap();
            let slice = Slice { sst: 1, sd: None };
            let auth =
                Authorization::from_trusted_policy(supi, DnnPolicy::new("ims", slice, 5).unwrap());
            let r = manager.prepare(key.clone(), "ims", slice, &auth).unwrap();
            manager
                .activate(
                    &key,
                    RanPeer {
                        ip: Ipv4Addr::LOCALHOST,
                        teid: down,
                    },
                )
                .unwrap();
            allocations.push((key, r));
        }
        let (ak, aa) = allocations.remove(0);
        let (_bk, bb) = allocations.remove(0);
        let pcscf = SocketAddrV4::new(Ipv4Addr::new(10, 45, 1, 1), 5060);
        let mut access = pdu::Access::bind(
            config(),
            Hss { sqn: Cell::new(0) },
            pcscf,
            vec![
                pdu::Binding {
                    resources: aa,
                    public_identity: A.into(),
                    ran: ar,
                },
                pdu::Binding {
                    resources: bb,
                    public_identity: B.into(),
                    ran: br,
                },
            ],
        )
        .await
        .unwrap();
        let ue_a = SocketAddrV4::new(aa.ue_ipv4, 5060);
        let ue_b = SocketAddrV4::new(bb.ue_ipv4, 5060);
        async fn transmit<Bk: Backend>(
            access: &mut pdu::Access<Bk>,
            manager: &Manager,
            ran: &UdpSocket,
            r: Resources,
            src: SocketAddrV4,
            dst: SocketAddrV4,
            content: &[u8],
        ) -> Result<(), Error> {
            let ip = pdu::udp_packet(src, dst, content)?;
            let qfi = [0x10, r.default_qfi];
            let wire = Packet {
                kind: Kind::GPdu,
                teid: r.upf_teid,
                sequence: None,
                n_pdu: None,
                extensions: vec![Extension {
                    kind: PDU_SESSION_CONTAINER,
                    content: &qfi,
                }],
                payload: &ip,
            }
            .encode()
            .unwrap();
            ran.send_to(&wire, access.local_addr()?).await?;
            access.step(manager).await
        }
        async fn down(ran: &UdpSocket, teid: u32, dest: SocketAddrV4) -> Vec<u8> {
            let raw = read(ran).await;
            let p = Packet::decode(&raw).unwrap();
            assert_eq!(p.teid, teid);
            assert_eq!(&p.payload[16..20], &dest.ip().octets());
            assert_eq!(
                u16::from_be_bytes([p.payload[22], p.payload[23]]),
                dest.port()
            );
            p.payload[28..].to_vec()
        }
        for (ran, r, ue, public, private, down_teid) in [
            (&a, aa, ue_a, A, "alice@ims.invalid", 101),
            (&b, bb, ue_b, B, "bob@ims.invalid", 102),
        ] {
            let to = format!("<{public}>");
            let from = format!("{to};tag=ua");
            let contact = format!("<sip:ua@{ue}>");
            let extra = format!("Contact: {contact}\r\nExpires: 300\r\n");
            let uri = format!("sip:{REALM}");
            let q = req(
                "REGISTER",
                &uri,
                SocketAddr::V4(ue),
                &from,
                &to,
                "reg-pdu",
                1,
                &extra,
                &[],
            );
            transmit(&mut access, &manager, ran, r, ue, pcscf, &q)
                .await
                .unwrap();
            let response = down(ran, down_teid, ue).await;
            let m = Message::parse(&response).unwrap();
            assert!(matches!(m.start(), StartLine::Response { code: 401, .. }));
            let c = aka::parse(one(&m, "www-authenticate").unwrap()).unwrap();
            let nonce = c["nonce"];
            let res = aka::verify_autn(&K, &OPC, nonce, &mut 0).unwrap();
            let cnonce = "abcdef012345";
            let digest = aka::digest(private, REALM, &res, nonce, cnonce, &uri);
            let auth=format!("{extra}Authorization: Digest username=\"{private}\", realm=\"{REALM}\", nonce=\"{nonce}\", uri=\"{uri}\", algorithm=AKAv1-MD5, qop=auth, nc=00000001, cnonce=\"{cnonce}\", response=\"{}\"\r\n",digest.as_str());
            let q = req(
                "REGISTER",
                &uri,
                SocketAddr::V4(ue),
                &from,
                &to,
                "reg-pdu",
                2,
                &auth,
                &[],
            );
            transmit(&mut access, &manager, ran, r, ue, pcscf, &q)
                .await
                .unwrap();
            assert!(matches!(
                Message::parse(&down(ran, down_teid, ue).await)
                    .unwrap()
                    .start(),
                StartLine::Response { code: 200, .. }
            ));
        }
        assert!(access.registered(A) && access.registered(B));
        let from = format!("<{A}>;tag=alice");
        let to = format!("<{B}>");
        let tagged = format!("{to};tag=bob");
        let id = "pdu-call";
        let media_a = SocketAddrV4::new(aa.ue_ipv4, 16000);
        let media_b = SocketAddrV4::new(bb.ue_ipv4, 16002);
        let sd = |ip: Ipv4Addr, port| {
            String::from_utf8(sdp(port))
                .unwrap()
                .replace("127.0.0.1", &ip.to_string())
                .into_bytes()
        };
        let q = req(
            "INVITE",
            B,
            SocketAddr::V4(ue_a),
            &from,
            &to,
            id,
            1,
            "Content-Type: application/sdp\r\n",
            &sd(aa.ue_ipv4, 16000),
        );
        transmit(&mut access, &manager, &a, aa, ue_a, pcscf, &q)
            .await
            .unwrap();
        let invite = down(&b, 102, ue_b).await;
        let m = Message::parse(&invite).unwrap();
        let resp = answer(&m, &tagged, &sd(bb.ue_ipv4, 16002));
        transmit(&mut access, &manager, &b, bb, ue_b, pcscf, &resp)
            .await
            .unwrap();
        assert!(matches!(
            Message::parse(&down(&a, 101, ue_a).await).unwrap().start(),
            StartLine::Response { code: 200, .. }
        ));
        let media = icell_rtp::Packet {
            marker: true,
            payload_type: 96,
            sequence: 1,
            timestamp: 160,
            ssrc: 1,
            payload: &[1, 2, 3, 4],
        }
        .encode()
        .unwrap();
        assert!(
            transmit(&mut access, &manager, &a, aa, media_a, media_b, &media)
                .await
                .is_err()
        );
        let ack = req(
            "ACK",
            B,
            SocketAddr::V4(ue_a),
            &from,
            &tagged,
            id,
            1,
            "",
            &[],
        );
        transmit(&mut access, &manager, &a, aa, ue_a, pcscf, &ack)
            .await
            .unwrap();
        assert!(matches!(
            Message::parse(&down(&b, 102, ue_b).await).unwrap().start(),
            StartLine::Request { method: "ACK", .. }
        ));
        assert_eq!(
            access.media_binding(id).unwrap().caller,
            SocketAddr::V4(media_a)
        );
        transmit(&mut access, &manager, &a, aa, media_a, media_b, &media)
            .await
            .unwrap();
        assert_eq!(
            icell_rtp::Packet::decode(&down(&b, 102, media_b).await)
                .unwrap()
                .payload,
            &[1, 2, 3, 4]
        );
        let back = icell_rtp::Packet {
            marker: true,
            payload_type: 96,
            sequence: 1,
            timestamp: 160,
            ssrc: 2,
            payload: &[9, 8, 7, 6],
        }
        .encode()
        .unwrap();
        transmit(&mut access, &manager, &b, bb, media_b, media_a, &back)
            .await
            .unwrap();
        assert_eq!(
            icell_rtp::Packet::decode(&down(&a, 101, media_a).await)
                .unwrap()
                .payload,
            &[9, 8, 7, 6]
        );
        let bye = req(
            "BYE",
            B,
            SocketAddr::V4(ue_a),
            &from,
            &tagged,
            id,
            2,
            "",
            &[],
        );
        transmit(&mut access, &manager, &a, aa, ue_a, pcscf, &bye)
            .await
            .unwrap();
        let bye_wire = down(&b, 102, ue_b).await;
        let m = Message::parse(&bye_wire).unwrap();
        transmit(
            &mut access,
            &manager,
            &b,
            bb,
            ue_b,
            pcscf,
            &answer(&m, &tagged, &[]),
        )
        .await
        .unwrap();
        assert!(matches!(
            Message::parse(&down(&a, 101, ue_a).await).unwrap().start(),
            StartLine::Response { code: 200, .. }
        ));
        assert!(access.media_binding(id).is_none());
        assert!(
            transmit(&mut access, &manager, &a, aa, media_a, media_b, &media)
                .await
                .is_err()
        );
        manager.release(&ak);
        let options = req(
            "OPTIONS",
            &format!("sip:{REALM}"),
            SocketAddr::V4(ue_a),
            &from,
            &format!("<sip:service@{REALM}>"),
            "opt-pdu",
            1,
            "",
            &[],
        );
        assert!(
            transmit(&mut access, &manager, &a, aa, ue_a, pcscf, &options)
                .await
                .is_err()
        );
    }
    #[tokio::test(flavor = "current_thread")]
    async fn authenticated_sip_sdp_msrp_cpim_and_imdn_actual_clients() {
        use icell_msrp::imdn::{Content, Endpoint, Status};
        use tokio::net::TcpStream;
        let mut s = Service::bind(config(), Hss { sqn: Cell::new(0) })
            .await
            .unwrap();
        let a = socket().await;
        let b = socket().await;
        let src = a.local_addr().unwrap();
        let dst = s.local_addr().unwrap();
        register(
            &mut s,
            &a,
            A,
            "alice@ims.invalid",
            "rcs-reg-a",
            &mut 0,
            false,
        )
        .await
        .unwrap();
        register(&mut s, &b, B, "bob@ims.invalid", "rcs-reg-b", &mut 0, false)
            .await
            .unwrap();
        let listener = icell_msrp::bind_loopback(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let offer_port = socket().await.local_addr().unwrap().port();
        let offer_path = format!("msrp://127.0.0.1:{offer_port}/alice-rcs;tcp");
        let answer_path = format!("msrp://127.0.0.1:{}/bob-rcs;tcp", addr.port());
        let sdp = |port: u16, path: &str, setup: &str| {
            format!("v=0\r\no=lab 1 1 IN IP4 127.0.0.1\r\ns=lab\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=message {port} TCP/MSRP *\r\na=path:{path}\r\na=setup:{setup}\r\na=accept-types:message/cpim\r\na=accept-wrapped-types:text/plain message/imdn+xml\r\n").into_bytes()
        };
        let from = format!("<{A}>;tag=alice");
        let to = format!("<{B}>");
        let tagged = format!("{to};tag=bob");
        let id = "rcs-call";
        a.send_to(
            &req(
                "INVITE",
                B,
                src,
                &from,
                &to,
                id,
                1,
                "Content-Type: application/sdp\r\n",
                &sdp(offer_port, &offer_path, "actpass"),
            ),
            dst,
        )
        .await
        .unwrap();
        s.step().await.unwrap();
        let offer = read(&b).await;
        let m = Message::parse(&offer).unwrap();
        b.send_to(
            &answer(&m, &tagged, &sdp(addr.port(), &answer_path, "passive")),
            dst,
        )
        .await
        .unwrap();
        s.step().await.unwrap();
        assert!(matches!(
            Message::parse(&read(&a).await).unwrap().start(),
            StartLine::Response { code: 200, .. }
        ));
        assert!(s.msrp_binding(id).is_none());
        a.send_to(&req("ACK", B, src, &from, &tagged, id, 1, "", &[]), dst)
            .await
            .unwrap();
        s.step().await.unwrap();
        assert!(matches!(
            Message::parse(&read(&b).await).unwrap().start(),
            StartLine::Request { method: "ACK", .. }
        ));
        let binding = s.msrp_binding(id).unwrap();
        assert_eq!(binding.caller.local_path, offer_path);
        assert_eq!(binding.callee.local_path, answer_path);
        assert!(s.media_binding(id).is_none());
        let caller_permit = binding.permit.clone();
        let callee_permit = binding.permit.clone();
        let retained = binding.permit.clone();
        let receiver = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ep = Endpoint::new_authorized(tcp, binding.callee, callee_permit).unwrap();
            let msg = ep.receive_text().await.unwrap();
            assert!(
                matches!(msg.content,Content::Text{ref text,..} if text=="hello over negotiated MSRP")
            );
            ep.send_report(
                "rcs-tx-rpt",
                "rcs-wire-rpt",
                "rcs-report",
                "rcs-msg-1",
                "2025-01-01T00:00:00Z",
                Status::Delivered,
            )
            .await
            .unwrap();
        };
        let sender = async {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut ep = Endpoint::new_authorized(tcp, binding.caller, caller_permit).unwrap();
            ep.send_text(
                "rcs-tx-1",
                "rcs-wire-1",
                "rcs-msg-1",
                "2025-01-01T00:00:00Z",
                "hello over negotiated MSRP",
            )
            .await
            .unwrap();
            assert_eq!(ep.delivery_status("rcs-msg-1"), None);
            ep.receive_report().await.unwrap();
            assert_eq!(ep.delivery_status("rcs-msg-1"), Some(Status::Delivered));
        };
        tokio::join!(sender, receiver);
        a.send_to(&req("BYE", B, src, &from, &tagged, id, 2, "", &[]), dst)
            .await
            .unwrap();
        s.step().await.unwrap();
        assert!(s.msrp_binding(id).is_none());
        assert!(!retained.active());
        let bye = read(&b).await;
        let m = Message::parse(&bye).unwrap();
        b.send_to(&answer(&m, &tagged, &[]), dst).await.unwrap();
        s.step().await.unwrap();
        assert!(matches!(
            Message::parse(&read(&a).await).unwrap().start(),
            StartLine::Response { code: 200, .. }
        ));
    }
}
