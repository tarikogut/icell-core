//! Loopback-only wholesale SIP origination and signaling CDR profile.
//! Requires a trusted ingress transport identity; never resolves packet URIs.
use ims_sip::{Message, StartLine, MAX_FRAME};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddrV4,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

const MAX_ROUTES: usize = 64;
const MAX_CUSTOMERS: usize = 64;
const WAIT: Duration = Duration::from_secs(2);
const SDP: &str = "v=0\r\no=icell 1 1 IN IP4 127.0.0.1\r\ns=signaling-only\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\na=inactive\r\n";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Customer {
    pub id: String,
    pub ingress: SocketAddrV4,
    pub calling_numbers: Vec<String>,
    pub destination_prefixes: Vec<String>,
    pub sell_micro_per_second: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VendorRoute {
    pub id: String,
    pub endpoint: SocketAddrV4,
    pub destination_prefix: String,
    pub buy_micro_per_second: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidConfig,
    Unauthorized,
    NoRoute,
    InvalidCall,
    Capacity,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Completed,
    Rejected(u16),
    Uncertain,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub vendor: String,
    pub buy_micro_per_second: u64,
    pub outcome: Outcome,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cdr {
    pub customer: String,
    pub calling: String,
    pub called: String,
    pub attempts: Vec<Attempt>,
    pub selected_vendor: Option<String>,
    pub outcome: Outcome,
    /// None means no confirmed release, not a chargeable completed call.
    pub billed_seconds: Option<u64>,
    pub buy_micro: Option<u64>,
    pub sell_micro: Option<u64>,
}
pub struct Router {
    customers: Vec<Customer>,
    routes: Vec<VendorRoute>,
    suppressed: HashMap<String, Instant>,
    sequence: u64,
}
fn valid_number(x: &str) -> bool {
    x.len() >= 2
        && x.len() <= 16
        && x.starts_with('+')
        && x.as_bytes()[1] != b'0'
        && x[1..].bytes().all(|b| b.is_ascii_digit())
}
fn valid_id(x: &str) -> bool {
    !x.is_empty()
        && x.len() <= 64
        && x.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn loopback(x: SocketAddrV4) -> bool {
    x.ip().is_loopback() && x.port() != 0
}
impl Router {
    pub fn new(customers: Vec<Customer>, routes: Vec<VendorRoute>) -> Result<Self, Error> {
        if customers.is_empty()
            || routes.is_empty()
            || customers.len() > MAX_CUSTOMERS
            || routes.len() > MAX_ROUTES
        {
            return Err(Error::InvalidConfig);
        }
        let mut ids = HashSet::new();
        let mut endpoints = HashSet::new();
        for c in &customers {
            if !valid_id(&c.id)
                || !ids.insert(c.id.clone())
                || !loopback(c.ingress)
                || !endpoints.insert(c.ingress)
                || c.calling_numbers.is_empty()
                || c.calling_numbers.len() > 64
                || c.destination_prefixes.is_empty()
                || c.destination_prefixes.len() > 64
                || !c
                    .calling_numbers
                    .iter()
                    .chain(c.destination_prefixes.iter())
                    .all(|x| valid_number(x))
                || c.sell_micro_per_second > 1_000_000_000
            {
                return Err(Error::InvalidConfig);
            }
        }
        ids.clear();
        for r in &routes {
            if !valid_id(&r.id)
                || !ids.insert(r.id.clone())
                || !loopback(r.endpoint)
                || !endpoints.insert(r.endpoint)
                || !valid_number(&r.destination_prefix)
                || r.buy_micro_per_second > 1_000_000_000
            {
                return Err(Error::InvalidConfig);
            }
        }
        Ok(Self {
            customers,
            routes,
            suppressed: HashMap::new(),
            sequence: 0,
        })
    }
    /// ingress is supplied by a trusted transport adapter (not by SIP headers).
    /// This serial test-profile UAC performs a signaling-only INVITE/ACK/BYE.
    pub async fn originate(
        &mut self,
        ingress: SocketAddrV4,
        calling: &str,
        called: &str,
        hold: Duration,
    ) -> Result<Cdr, Error> {
        if !valid_number(calling) || !valid_number(called) || hold > Duration::from_secs(60) {
            return Err(Error::InvalidCall);
        }
        let c = self
            .customers
            .iter()
            .find(|c| {
                c.ingress == ingress
                    && c.calling_numbers.iter().any(|n| n == calling)
                    && c.destination_prefixes.iter().any(|p| called.starts_with(p))
            })
            .ok_or(Error::Unauthorized)?
            .clone();
        let mut routes: Vec<_> = self
            .routes
            .iter()
            .filter(|r| called.starts_with(&r.destination_prefix))
            .cloned()
            .collect();
        // Exact longest-prefix tariff, do not escape to broader prefix on failure.
        let longest = routes
            .iter()
            .map(|r| r.destination_prefix.len())
            .max()
            .ok_or(Error::NoRoute)?;
        routes.retain(|r| {
            r.destination_prefix.len() == longest
                && r.buy_micro_per_second <= c.sell_micro_per_second
        });
        routes
            .sort_by(|a, b| (a.buy_micro_per_second, &a.id).cmp(&(b.buy_micro_per_second, &b.id)));
        self.suppressed.retain(|_, t| *t > Instant::now());
        routes.retain(|r| !self.suppressed.contains_key(&r.id));
        if routes.is_empty() {
            return Err(Error::NoRoute);
        }
        let mut cdr = Cdr {
            customer: c.id,
            calling: calling.into(),
            called: called.into(),
            attempts: vec![],
            selected_vendor: None,
            outcome: Outcome::Uncertain,
            billed_seconds: None,
            buy_micro: None,
            sell_micro: None,
        };
        for route in routes {
            self.sequence = self.sequence.checked_add(1).ok_or(Error::Capacity)?;
            let result = attempt(&route, calling, called, self.sequence, hold).await;
            let outcome = match &result {
                Leg::Done(_) => Outcome::Completed,
                Leg::Rejected(code, _) => Outcome::Rejected(*code),
                Leg::Uncertain => Outcome::Uncertain,
            };
            cdr.attempts.push(Attempt {
                vendor: route.id.clone(),
                buy_micro_per_second: route.buy_micro_per_second,
                outcome: outcome.clone(),
            });
            cdr.outcome = outcome;
            match result {
                Leg::Done(elapsed) => {
                    let secs = ((elapsed.as_millis() + 999) / 1000).max(1) as u64;
                    cdr.selected_vendor = Some(route.id);
                    cdr.billed_seconds = Some(secs);
                    cdr.buy_micro = Some(secs * route.buy_micro_per_second);
                    cdr.sell_micro = Some(secs * c.sell_micro_per_second);
                    break;
                }
                Leg::Rejected(503, retry) => {
                    if retry > 0 {
                        self.suppressed
                            .insert(route.id, Instant::now() + Duration::from_secs(retry));
                    }
                }
                // Never retry a timeout/malformed result or ordinary rejection: possible completed leg.
                Leg::Rejected(_, _) | Leg::Uncertain => break,
            }
        }
        Ok(cdr)
    }
}
enum Leg {
    Done(Duration),
    Rejected(u16, u64),
    Uncertain,
}
struct Dialog {
    uri: String,
    via: String,
    from: String,
    to: String,
    callid: String,
}
impl Dialog {
    fn request(&self, method: &str, seq: u32, tag: &str, branch: &str, body: &str) -> Vec<u8> {
        let content_type = if body.is_empty() {
            ""
        } else {
            "Content-Type: application/sdp\r\n"
        };
        format!("{method} {} SIP/2.0\r\nVia: {}{branch}\r\nMax-Forwards: 10\r\nFrom: {}\r\nTo: {}{tag}\r\nCall-ID: {}\r\nCSeq: {seq} {method}\r\nContact: {}\r\n{content_type}Content-Length: {}\r\n\r\n{body}",
                self.uri,self.via,self.from,self.to,self.callid,self.from.split_once(";tag=").unwrap().0,body.len()).into_bytes()
    }
    fn response(
        &self,
        raw: &[u8],
        method: &str,
        seq: u32,
        branch: &str,
    ) -> Option<(u16, String, u64)> {
        let m = Message::parse(raw).ok()?;
        let code = match m.start() {
            StartLine::Response { code, .. } => *code,
            _ => return None,
        };
        if m.one("via").ok()? != format!("{}{branch}", self.via)
            || m.one("from").ok()? != self.from
            || m.one("call-id").ok()? != self.callid
            || m.one("cseq").ok()? != format!("{seq} {method}")
            || m.values("record-route").next().is_some()
            || m.values("route").next().is_some()
        {
            return None;
        }
        let to = m.one("to").ok()?;
        let tag = to.strip_prefix(&self.to)?;
        if !tag.is_empty() && !tag.strip_prefix(";tag=").is_some_and(valid_id) {
            return None;
        }
        if code >= 200 && tag.is_empty() {
            return None;
        }
        if method == "INVITE" && code == 200 {
            if m.one("contact").ok()? != format!("<{}>", self.uri)
                || m.one("content-type").ok()? != "application/sdp"
                || m.body() != SDP.as_bytes()
            {
                return None;
            }
        } else if !m.body().is_empty() {
            return None;
        }
        let retry = match m.one("retry-after") {
            Ok(x) => x.parse::<u64>().ok().filter(|n| *n <= 3600)?,
            Err(ims_sip::Error::MissingHeader) => 0,
            _ => return None,
        };
        Some((code, tag.into(), retry))
    }
}
async fn read_frame(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    // Bounded, exact CRLF header framing; no pipelined replies in this profile.
    while buf.len() < 16384 {
        buf.push(s.read_u8().await.ok()?);
        if buf.ends_with(b"\r\n\r\n") {
            let text = std::str::from_utf8(&buf).ok()?;
            let mut length = None;
            for line in text.split("\r\n").skip(1) {
                if let Some((n, v)) = line.split_once(':') {
                    if n.trim().eq_ignore_ascii_case("content-length")
                        || n.trim().eq_ignore_ascii_case("l")
                    {
                        if length.is_some() {
                            return None;
                        }
                        let v = v.trim();
                        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                            return None;
                        }
                        length = Some(v.parse::<usize>().ok()?);
                    }
                }
            }
            let n = length?;
            if buf.len().checked_add(n)? > MAX_FRAME {
                return None;
            }
            let at = buf.len();
            buf.resize(at + n, 0);
            s.read_exact(&mut buf[at..]).await.ok()?;
            return Some(buf);
        }
    }
    None
}
async fn final_response(
    s: &mut TcpStream,
    d: &Dialog,
    method: &str,
    seq: u32,
    branch: &str,
) -> Option<(u16, String, u64)> {
    timeout(WAIT, async {
        for _ in 0..16 {
            let raw = read_frame(s).await?;
            let result = d.response(&raw, method, seq, branch)?;
            if result.0 >= 200 {
                return Some(result);
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}
async fn send(s: &mut TcpStream, bytes: &[u8]) -> Option<()> {
    timeout(WAIT, s.write_all(bytes)).await.ok()?.ok()
}
async fn attempt(r: &VendorRoute, caller: &str, called: &str, nonce: u64, hold: Duration) -> Leg {
    let result = async {
        let mut s = timeout(WAIT, TcpStream::connect(r.endpoint))
            .await
            .ok()?
            .ok()?;
        let local = s.local_addr().ok()?;
        // Local TCP transport uniqueness plus monotonic router sequence.
        let key = format!("{}-{nonce}", local.port());
        let d = Dialog {
            uri: format!("sip:{called}@{}", r.endpoint),
            via: format!("SIP/2.0/TCP {local};branch=z9hG4bK-{key}-"),
            from: format!("<sip:{caller}@{local}>;tag={key}"),
            to: format!("<sip:{called}@{}>", r.endpoint),
            callid: format!("{key}@127.0.0.1"),
        };
        send(&mut s, &d.request("INVITE", 1, "", "invite", SDP)).await?;
        let (code, tag, retry) = final_response(&mut s, &d, "INVITE", 1, "invite").await?;
        if code >= 300 {
            send(&mut s, &d.request("ACK", 1, &tag, "invite", "")).await?;
            return Some(Leg::Rejected(code, retry));
        }
        if code != 200 {
            return None;
        }
        send(&mut s, &d.request("ACK", 1, &tag, "ack", "")).await?;
        let start = Instant::now();
        tokio::time::sleep(hold).await;
        let elapsed = start.elapsed();
        send(&mut s, &d.request("BYE", 2, &tag, "bye", "")).await?;
        let (bye, bye_tag, _) = final_response(&mut s, &d, "BYE", 2, "bye").await?;
        if bye != 200 || bye_tag != tag {
            return None;
        }
        Some(Leg::Done(elapsed))
    }
    .await;
    result.unwrap_or(Leg::Uncertain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    async fn listener() -> (TcpListener, SocketAddrV4) {
        let s = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = match s.local_addr().unwrap() {
            std::net::SocketAddr::V4(v) => v,
            _ => panic!(),
        };
        (s, addr)
    }
    fn answer(q: &Message<'_>, code: u16, tag: &str, bad: bool, body: &str) -> Vec<u8> {
        let uri = match q.start() {
            StartLine::Request { uri, .. } => *uri,
            _ => panic!(),
        };
        let to = q.one("to").unwrap();
        let to = if to.contains(";tag=") {
            to.to_owned()
        } else {
            format!("{to};tag={tag}")
        };
        let more = if body.is_empty() {
            String::new()
        } else {
            format!("Contact: <{uri}>\r\nContent-Type: application/sdp\r\n")
        };
        let id = if bad {
            "wrong"
        } else {
            q.one("call-id").unwrap()
        };
        format!("SIP/2.0 {code} Test\r\nVia: {}\r\nFrom: {}\r\nTo: {to}\r\nCall-ID: {id}\r\nCSeq: {}\r\n{}{more}Content-Length: {}\r\n\r\n{body}",q.one("via").unwrap(),q.one("from").unwrap(),q.one("cseq").unwrap(),if code==503{"Retry-After: 60\r\n"}else{""},body.len()).into_bytes()
    }
    async fn peer(s: TcpListener, code: u16, bad: bool) {
        let (mut sock, _) = s.accept().await.unwrap();
        let wire = read_frame(&mut sock).await.unwrap();
        let inv = Message::parse(&wire).unwrap();
        assert!(
            matches!(inv.start(),StartLine::Request{method:"INVITE",uri} if uri.starts_with("sip:+905550001234@"))
        );
        assert!(inv.one("from").unwrap().starts_with("<sip:+905550000001@"));
        assert_eq!(inv.body(), SDP.as_bytes());
        // Fragment response to prove TCP framing does not assume a one-read message.
        let rsp = answer(
            &inv,
            code,
            "test-tag",
            bad,
            if code == 200 { SDP } else { "" },
        );
        sock.write_all(&rsp[..13]).await.unwrap();
        sock.write_all(&rsp[13..]).await.unwrap();
        if bad {
            return;
        }
        let w = read_frame(&mut sock).await.unwrap();
        let ack = Message::parse(&w).unwrap();
        assert!(matches!(
            ack.start(),
            StartLine::Request { method: "ACK", .. }
        ));
        assert_eq!(inv.one("call-id").unwrap(), ack.one("call-id").unwrap());
        assert_eq!(
            ack.one("via").unwrap() == inv.one("via").unwrap(),
            code >= 300
        );
        if code == 200 {
            let w = read_frame(&mut sock).await.unwrap();
            let bye = Message::parse(&w).unwrap();
            assert!(matches!(
                bye.start(),
                StartLine::Request { method: "BYE", .. }
            ));
            assert_eq!(bye.one("to").unwrap(), ack.one("to").unwrap());
            sock.write_all(&answer(&bye, 200, "test-tag", false, ""))
                .await
                .unwrap();
        }
    }
    fn customer() -> Customer {
        Customer {
            id: "customer-a".into(),
            ingress: "127.0.0.1:43401".parse().unwrap(),
            calling_numbers: vec!["+905550000001".into()],
            destination_prefixes: vec!["+90555".into()],
            sell_micro_per_second: 100,
        }
    }
    fn route(id: &str, endpoint: SocketAddrV4, prefix: &str, rate: u64) -> VendorRoute {
        VendorRoute {
            id: id.into(),
            endpoint,
            destination_prefix: prefix.into(),
            buy_micro_per_second: rate,
        }
    }
    async fn call(r: &mut Router) -> Result<Cdr, Error> {
        r.originate(
            customer().ingress,
            "+905550000001",
            "+905550001234",
            Duration::from_millis(10),
        )
        .await
    }
    #[tokio::test]
    async fn actual_tcp_least_cost_503_failover_and_bye_cdr() {
        let (cheap, a) = listener().await;
        let (expensive, b) = listener().await;
        let (broad, c) = listener().await;
        let j = tokio::spawn(peer(cheap, 503, false));
        let k = tokio::spawn(peer(expensive, 200, false));
        let mut r = Router::new(
            vec![customer()],
            vec![
                route("preferred", b, "+90555", 40),
                route("first", a, "+90555", 20),
                route("broad", c, "+90", 1),
            ],
        )
        .unwrap();
        let cdr = call(&mut r).await.unwrap();
        j.await.unwrap();
        k.await.unwrap();
        assert_eq!(
            cdr.attempts
                .iter()
                .map(|x| (&*x.vendor, x.outcome.clone()))
                .collect::<Vec<_>>(),
            vec![
                ("first", Outcome::Rejected(503)),
                ("preferred", Outcome::Completed)
            ]
        );
        assert_eq!(cdr.selected_vendor.as_deref(), Some("preferred"));
        assert_eq!(
            (cdr.billed_seconds, cdr.buy_micro, cdr.sell_micro),
            (Some(1), Some(40), Some(100))
        );
        assert!(r.suppressed.contains_key("first"));
        assert!(timeout(Duration::from_millis(30), broad.accept())
            .await
            .is_err());
    }
    #[tokio::test]
    async fn unauthorized_no_carrier_traffic_and_no_broader_escape() {
        let (l, a) = listener().await;
        let (broad, b) = listener().await;
        let mut r = Router::new(
            vec![customer()],
            vec![
                route("too-costly", a, "+90555", 101),
                route("broad", b, "+90", 1),
            ],
        )
        .unwrap();
        assert_eq!(
            r.originate(
                "127.0.0.1:43400".parse().unwrap(),
                "+905550000001",
                "+905550001234",
                Duration::ZERO
            )
            .await,
            Err(Error::Unauthorized)
        );
        assert_eq!(
            r.originate(
                customer().ingress,
                "+905550000002",
                "+905550001234",
                Duration::ZERO
            )
            .await,
            Err(Error::Unauthorized)
        );
        assert_eq!(
            r.originate(
                customer().ingress,
                "+905550000001",
                "+4412345",
                Duration::ZERO
            )
            .await,
            Err(Error::Unauthorized)
        );
        assert_eq!(call(&mut r).await, Err(Error::NoRoute));
        assert!(timeout(Duration::from_millis(30), l.accept())
            .await
            .is_err());
        assert!(timeout(Duration::from_millis(30), broad.accept())
            .await
            .is_err());
        assert!(matches!(
            Router::new(
                vec![customer()],
                vec![route(
                    "external",
                    "192.0.2.1:5060".parse().unwrap(),
                    "+90",
                    1
                )]
            ),
            Err(Error::InvalidConfig)
        ));
    }
    #[tokio::test]
    async fn mismatched_response_is_uncertain_and_not_retried() {
        let (cheap, a) = listener().await;
        let (next, b) = listener().await;
        let j = tokio::spawn(peer(cheap, 503, true));
        let mut r = Router::new(
            vec![customer()],
            vec![
                route("first", a, "+90555", 20),
                route("next", b, "+90555", 30),
            ],
        )
        .unwrap();
        let c = call(&mut r).await.unwrap();
        j.await.unwrap();
        assert_eq!(c.outcome, Outcome::Uncertain);
        assert_eq!(c.billed_seconds, None);
        assert_eq!(c.attempts.len(), 1);
        assert!(timeout(Duration::from_millis(30), next.accept())
            .await
            .is_err());
    }
    #[tokio::test]
    async fn busy_is_terminal_and_never_charged() {
        let (cheap, a) = listener().await;
        let (next, b) = listener().await;
        let j = tokio::spawn(peer(cheap, 486, false));
        let mut r = Router::new(
            vec![customer()],
            vec![
                route("first", a, "+90555", 20),
                route("next", b, "+90555", 30),
            ],
        )
        .unwrap();
        let c = call(&mut r).await.unwrap();
        j.await.unwrap();
        assert_eq!(c.outcome, Outcome::Rejected(486));
        assert_eq!(c.buy_micro, None);
        assert_eq!(c.attempts.len(), 1);
        assert!(timeout(Duration::from_millis(30), next.accept())
            .await
            .is_err());
    }
}
