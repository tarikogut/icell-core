#![forbid(unsafe_code)]
//! Original strict single-chunk MSRP/CPIM text endpoint, synthetic loopback TCP.
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
pub mod imdn;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
const MAX_HEADERS: usize = 4096;
const MAX_CPIM: usize = 2048;
const MAX_TEXT: usize = 1024;
const MAX_MESSAGES: usize = 32;
const DEADLINE: Duration = Duration::from_secs(3);
#[derive(Debug)]
pub enum Error {
    Malformed,
    Length,
    Unsupported,
    Policy,
    Duplicate,
    Mismatch,
    Timeout,
    Io(io::Error),
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
fn token(s: &str) -> bool {
    (4..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._+".contains(&b))
}
fn uri_path(s: &str) -> Option<u16> {
    let (p, id) = s.strip_prefix("msrp://127.0.0.1:")?.split_once('/')?;
    let p = p.parse::<u16>().ok()?;
    let id = id.strip_suffix(";tcp")?;
    if p < 1024 || !token(id) {
        return None;
    }
    Some(p)
}
fn sip_uri(s: &str) -> bool {
    s.strip_prefix("sip:")
        .and_then(|s| s.split_once('@'))
        .is_some_and(|(u, r)| {
            !u.is_empty()
                && u.len() <= 64
                && u.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
                && r.ends_with(".invalid")
                && r.len() <= 128
                && r.split('.').all(|x| {
                    !x.is_empty() && x.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        })
}
fn ascii(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}
fn header_map<'a>(
    lines: impl IntoIterator<Item = &'a str>,
) -> Result<HashMap<String, &'a str>, Error> {
    let mut m = HashMap::new();
    for line in lines {
        let (name, value) = line.split_once(": ").ok_or(Error::Malformed)?;
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !ascii(value)
            || m.len() >= 16
            || m.insert(name.to_ascii_lowercase(), value).is_some()
        {
            return Err(Error::Malformed);
        }
    }
    Ok(m)
}
fn field<'a>(m: &HashMap<String, &'a str>, k: &str) -> Result<&'a str, Error> {
    m.get(k).copied().ok_or(Error::Malformed)
}
fn range(s: &str) -> Result<usize, Error> {
    let (end, total) = s
        .strip_prefix("1-")
        .ok_or(Error::Unsupported)?
        .split_once('/')
        .ok_or(Error::Malformed)?;
    if end != total || end.is_empty() || !end.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Unsupported);
    }
    let n = end.parse::<usize>().map_err(|_| Error::Length)?;
    if !(1..=MAX_CPIM).contains(&n) {
        return Err(Error::Length);
    }
    Ok(n)
}
/// Exact paths and CPIM participants are supplied by a trusted local service
/// after session negotiation. Paths are correlation identifiers, not passwords.
#[derive(Clone)]
pub struct SessionRoute {
    pub local_path: String,
    pub remote_path: String,
    pub local_identity: String,
    pub remote_identity: String,
}
impl SessionRoute {
    fn validate(&self) -> Result<(), Error> {
        if uri_path(&self.local_path).is_none()
            || uri_path(&self.remote_path).is_none()
            || self.local_path == self.remote_path
            || !sip_uri(&self.local_identity)
            || !sip_uri(&self.remote_identity)
            || self.local_identity == self.remote_identity
        {
            return Err(Error::Policy);
        }
        Ok(())
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Cpim {
    pub from: String,
    pub to: String,
    pub text: String,
}
impl Cpim {
    fn validate(&self) -> Result<(), Error> {
        if !sip_uri(&self.from)
            || !sip_uri(&self.to)
            || self.from == self.to
            || self.text.is_empty()
            || self.text.len() > MAX_TEXT
            || self
                .text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        Ok(format!(
            "From: <{}>\r\nTo: <{}>\r\n\r\nContent-Type: text/plain\r\n\r\n{}",
            self.from, self.to, self.text
        )
        .into_bytes())
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() > MAX_CPIM {
            return Err(Error::Length);
        }
        let s = std::str::from_utf8(raw).map_err(|_| Error::Malformed)?;
        let (headers, rest) = s.split_once("\r\n\r\n").ok_or(Error::Malformed)?;
        let h = header_map(headers.split("\r\n"))?;
        if h.len() != 2 {
            return Err(Error::Unsupported);
        }
        let (mime, text) = rest.split_once("\r\n\r\n").ok_or(Error::Malformed)?;
        if !mime.eq_ignore_ascii_case("Content-Type: text/plain") {
            return Err(Error::Unsupported);
        }
        let address = |k: &str| -> Result<String, Error> {
            let v = field(&h, k)?;
            Ok(v.strip_prefix('<')
                .and_then(|v| v.strip_suffix('>'))
                .ok_or(Error::Malformed)?
                .into())
        };
        let cpim = Self {
            from: address("from")?,
            to: address("to")?,
            text: text.into(),
        };
        cpim.validate()?;
        Ok(cpim)
    }
}
pub struct Send {
    pub transaction_id: String,
    pub message_id: String,
    pub to_path: String,
    pub from_path: String,
    pub cpim: Cpim,
}
impl Send {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if !token(&self.transaction_id)
            || !token(&self.message_id)
            || uri_path(&self.to_path).is_none()
            || uri_path(&self.from_path).is_none()
        {
            return Err(Error::Malformed);
        }
        let body = self.cpim.encode()?;
        let ending = format!("\r\n-------{}$\r\n", self.transaction_id);
        // Reject delimiter-looking data even in a fixed byte-range profile.
        if body.windows(ending.len()).any(|w| w == ending.as_bytes()) {
            return Err(Error::Malformed);
        }
        let n = body.len();
        let mut out=format!("MSRP {} SEND\r\nTo-Path: {}\r\nFrom-Path: {}\r\nMessage-ID: {}\r\nByte-Range: 1-{n}/{n}\r\nContent-Type: message/cpim\r\n\r\n",self.transaction_id,self.to_path,self.from_path,self.message_id).into_bytes();
        out.extend_from_slice(&body);
        out.extend_from_slice(ending.as_bytes());
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        let end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(Error::Malformed)?;
        if end > MAX_HEADERS {
            return Err(Error::Length);
        }
        let h = std::str::from_utf8(&raw[..end]).map_err(|_| Error::Malformed)?;
        let mut lines = h.split("\r\n");
        let tx = lines
            .next()
            .and_then(|x| x.strip_prefix("MSRP "))
            .and_then(|x| x.strip_suffix(" SEND"))
            .ok_or(Error::Malformed)?;
        if !token(tx) {
            return Err(Error::Malformed);
        }
        let fields = header_map(lines)?;
        if fields.len() != 5
            || !field(&fields, "content-type")?.eq_ignore_ascii_case("message/cpim")
        {
            return Err(Error::Unsupported);
        }
        let n = range(field(&fields, "byte-range")?)?;
        let ending = format!("\r\n-------{tx}$\r\n");
        let rest = &raw[end + 4..];
        if rest.len() != n + ending.len() || &rest[n..] != ending.as_bytes() {
            return Err(Error::Length);
        }
        if rest[..n]
            .windows(ending.len())
            .any(|w| w == ending.as_bytes())
        {
            return Err(Error::Malformed);
        }
        let message_id = field(&fields, "message-id")?;
        let to_path = field(&fields, "to-path")?;
        let from_path = field(&fields, "from-path")?;
        if !token(message_id) || uri_path(to_path).is_none() || uri_path(from_path).is_none() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            transaction_id: tx.into(),
            message_id: message_id.into(),
            to_path: to_path.into(),
            from_path: from_path.into(),
            cpim: Cpim::decode(&rest[..n])?,
        })
    }
    pub fn for_route(
        route: &SessionRoute,
        transaction_id: &str,
        message_id: &str,
        text: &str,
    ) -> Self {
        Self {
            transaction_id: transaction_id.into(),
            message_id: message_id.into(),
            to_path: route.remote_path.clone(),
            from_path: route.local_path.clone(),
            cpim: Cpim {
                from: route.local_identity.clone(),
                to: route.remote_identity.clone(),
                text: text.into(),
            },
        }
    }
    fn authorize(&self, route: &SessionRoute) -> Result<(), Error> {
        if self.to_path != route.local_path
            || self.from_path != route.remote_path
            || self.cpim.to != route.local_identity
            || self.cpim.from != route.remote_identity
        {
            return Err(Error::Policy);
        }
        Ok(())
    }
    fn answer(&self) -> Vec<u8> {
        format!(
            "MSRP {} 200 OK\r\nTo-Path: {}\r\nFrom-Path: {}\r\n-------{}$\r\n",
            self.transaction_id, self.from_path, self.to_path, self.transaction_id
        )
        .into_bytes()
    }
}
fn response_ok(raw: &[u8], sent: &Send) -> Result<(), Error> {
    let text = std::str::from_utf8(raw).map_err(|_| Error::Malformed)?;
    let mut lines = text.split("\r\n");
    if lines.next() != Some(format!("MSRP {} 200 OK", sent.transaction_id).as_str()) {
        return Err(Error::Mismatch);
    }
    let mut headers = Vec::new();
    let expected = format!("-------{}$", sent.transaction_id);
    loop {
        let line = lines.next().ok_or(Error::Malformed)?;
        if line == expected {
            break;
        }
        headers.push(line);
    }
    if lines.next() != Some("") || lines.next().is_some() {
        return Err(Error::Malformed);
    }
    let h = header_map(headers)?;
    if h.len() != 2
        || field(&h, "to-path")? != sent.from_path
        || field(&h, "from-path")? != sent.to_path
    {
        return Err(Error::Mismatch);
    }
    Ok(())
}
async fn read_until(s: &mut TcpStream, end: &[u8], limit: usize) -> Result<Option<Vec<u8>>, Error> {
    let mut data = Vec::new();
    while data.len() < limit {
        let mut b = [0];
        if s.read(&mut b).await? == 0 {
            return if data.is_empty() {
                Ok(None)
            } else {
                Err(Error::Length)
            };
        }
        data.push(b[0]);
        if data.ends_with(end) {
            return Ok(Some(data));
        }
    }
    Err(Error::Length)
}
async fn read_send(s: &mut TcpStream) -> Result<Option<Send>, Error> {
    timeout(DEADLINE, async {
        let Some(mut head) = read_until(s, b"\r\n\r\n", MAX_HEADERS).await? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&head[..head.len() - 4]).map_err(|_| Error::Malformed)?;
        let mut lines = text.split("\r\n");
        let tx = lines
            .next()
            .and_then(|x| x.strip_prefix("MSRP "))
            .and_then(|x| x.strip_suffix(" SEND"))
            .ok_or(Error::Malformed)?;
        if !token(tx) {
            return Err(Error::Malformed);
        }
        let h = header_map(lines)?;
        let n = range(field(&h, "byte-range")?)?;
        let suffix = format!("\r\n-------{tx}$\r\n");
        let start = head.len();
        head.resize(start + n + suffix.len(), 0);
        s.read_exact(&mut head[start..]).await?;
        Ok(Some(Send::decode(&head)?))
    })
    .await
    .map_err(|_| Error::Timeout)?
}
pub async fn bind_loopback(addr: SocketAddrV4) -> Result<TcpListener, Error> {
    if *addr.ip() != Ipv4Addr::LOCALHOST {
        return Err(Error::Policy);
    }
    Ok(TcpListener::bind(addr).await?)
}
/// One scoped connection and 32 single-chunk CPIM text messages, accepted
/// identities/path exactly match configured session. No dynamic URI routing.
pub async fn serve_one(listener: TcpListener, route: &SessionRoute) -> Result<Vec<Cpim>, Error> {
    route.validate()?;
    if listener.local_addr()?.ip() != Ipv4Addr::LOCALHOST
        || uri_path(&route.local_path) != Some(listener.local_addr()?.port())
    {
        return Err(Error::Policy);
    }
    let (mut s, peer) = timeout(DEADLINE, listener.accept())
        .await
        .map_err(|_| Error::Timeout)??;
    if peer.ip() != Ipv4Addr::LOCALHOST {
        return Err(Error::Policy);
    }
    let mut accepted = Vec::new();
    let mut transactions = HashSet::new();
    let mut ids = HashSet::new();
    while accepted.len() < MAX_MESSAGES {
        let Some(req) = read_send(&mut s).await? else {
            return Ok(accepted);
        };
        req.authorize(route)?;
        if !transactions.insert(req.transaction_id.clone()) || !ids.insert(req.message_id.clone()) {
            return Err(Error::Duplicate);
        }
        timeout(DEADLINE, s.write_all(&req.answer()))
            .await
            .map_err(|_| Error::Timeout)??;
        accepted.push(req.cpim);
    }
    Ok(accepted)
}
/// Client helper for an already configured loopback MSRP session, no URI DNS.
pub async fn send_one(s: &mut TcpStream, req: &Send) -> Result<(), Error> {
    if s.peer_addr()?.ip() != Ipv4Addr::LOCALHOST {
        return Err(Error::Policy);
    }
    if uri_path(&req.to_path) != Some(s.peer_addr()?.port()) {
        return Err(Error::Policy);
    }
    timeout(DEADLINE, s.write_all(&req.encode()?))
        .await
        .map_err(|_| Error::Timeout)??;
    let ending = format!("-------{}$\r\n", req.transaction_id);
    let raw = timeout(DEADLINE, read_until(s, ending.as_bytes(), MAX_HEADERS))
        .await
        .map_err(|_| Error::Timeout)??
        .ok_or(Error::Mismatch)?;
    response_ok(&raw, req)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn routes(port: u16) -> (SessionRoute, SessionRoute) {
        let a = format!("msrp://127.0.0.1:5555/session-alice;tcp");
        let b = format!("msrp://127.0.0.1:{port}/session-bob;tcp");
        (
            SessionRoute {
                local_path: a.clone(),
                remote_path: b.clone(),
                local_identity: "sip:alice@lab.invalid".into(),
                remote_identity: "sip:bob@lab.invalid".into(),
            },
            SessionRoute {
                local_path: b,
                remote_path: a,
                local_identity: "sip:bob@lab.invalid".into(),
                remote_identity: "sip:alice@lab.invalid".into(),
            },
        )
    }
    #[test]
    fn independent_wire_cpim_and_response() {
        let (a, _) = routes(7777);
        let body=b"From: <sip:alice@lab.invalid>\r\nTo: <sip:bob@lab.invalid>\r\n\r\nContent-Type: text/plain\r\n\r\nhi";
        let n = body.len();
        let mut fixture=format!("MSRP txn123 SEND\r\nTo-Path: {}\r\nFrom-Path: {}\r\nMessage-ID: msg123\r\nByte-Range: 1-{n}/{n}\r\nContent-Type: message/cpim\r\n\r\n",a.remote_path,a.local_path).into_bytes();
        fixture.extend_from_slice(body);
        fixture.extend_from_slice(b"\r\n-------txn123$\r\n");
        let p = Send::decode(&fixture).unwrap();
        assert_eq!(p.cpim.text, "hi");
        assert_eq!(p.encode().unwrap(), fixture);
        let response = format!(
            "MSRP txn123 200 OK\r\nTo-Path: {}\r\nFrom-Path: {}\r\n-------txn123$\r\n",
            a.local_path, a.remote_path
        );
        assert!(response_ok(response.as_bytes(), &p).is_ok());
    }
    #[test]
    fn malformed_range_delimiter_and_cpim_headers() {
        let (a, _) = routes(7777);
        let q = Send::for_route(&a, "tx123", "msg123", "merhaba");
        let wire = q.encode().unwrap();
        for i in 0..wire.len() {
            assert!(Send::decode(&wire[..i]).is_err());
        }
        let s = String::from_utf8(wire).unwrap();
        let bad = s.replace("Byte-Range: 1-", "Byte-Range: 2-");
        assert!(Send::decode(bad.as_bytes()).is_err());
        let bad = s.replace("-------tx123$", "-------tx123+");
        assert!(Send::decode(bad.as_bytes()).is_err());
        let bad = s.replace(
            "Content-Type: message/cpim",
            "Content-Type: message/cpim\r\nMessage-ID: duplicate",
        );
        assert!(Send::decode(bad.as_bytes()).is_err());
        assert!(Cpim::decode(b"From: <sip:alice@lab.invalid>\r\nTo: <sip:bob@lab.invalid>\r\n\r\nContent-Type: image/png\r\n\r\nxyz").is_err());
    }
    #[tokio::test(flavor = "current_thread")]
    async fn actual_tcp_cpim_transfer_fragmented_and_coalesced() {
        let listener = bind_loopback(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (a, b) = routes(addr.port());
        let server = serve_one(listener, &b);
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let p = Send::for_route(&a, "txn001", "msg001", "synthetic text");
            let wire = p.encode().unwrap();
            s.write_all(&wire[..5]).await.unwrap();
            tokio::task::yield_now().await;
            s.write_all(&wire[5..]).await.unwrap();
            let r = read_until(&mut s, b"-------txn001$\r\n", MAX_HEADERS)
                .await
                .unwrap()
                .unwrap();
            response_ok(&r, &p).unwrap();
            let p = Send::for_route(&a, "txn002", "msg002", "second");
            let q = Send::for_route(&a, "txn003", "msg003", "third");
            let mut w = p.encode().unwrap();
            w.extend_from_slice(&q.encode().unwrap());
            s.write_all(&w).await.unwrap();
            let r = read_until(&mut s, b"-------txn002$\r\n", MAX_HEADERS)
                .await
                .unwrap()
                .unwrap();
            response_ok(&r, &p).unwrap();
            let r = read_until(&mut s, b"-------txn003$\r\n", MAX_HEADERS)
                .await
                .unwrap()
                .unwrap();
            response_ok(&r, &q).unwrap();
            s.shutdown().await.unwrap();
        };
        let (r, ()) = tokio::join!(server, client);
        let messages = r.unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0].text, "synthetic text");
        assert_eq!(messages[2].text, "third");
    }
    #[tokio::test(flavor = "current_thread")]
    async fn wrong_identity_denied_and_replay_denied() {
        for duplicate in [false, true] {
            let listener = bind_loopback(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let (a, b) = routes(addr.port());
            let server = serve_one(listener, &b);
            let client = async {
                let mut s = TcpStream::connect(addr).await.unwrap();
                let mut p = Send::for_route(&a, "txn001", "msg001", "payload");
                if duplicate {
                    send_one(&mut s, &p).await.unwrap();
                } else {
                    p.cpim.from = "sip:wrong@lab.invalid".into();
                }
                s.write_all(&p.encode().unwrap()).await.unwrap();
                s.shutdown().await.unwrap();
            };
            let (r, ()) = tokio::join!(server, client);
            if duplicate {
                assert!(matches!(r, Err(Error::Duplicate)));
            } else {
                assert!(matches!(r, Err(Error::Policy)));
            }
        }
    }
}
