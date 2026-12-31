//! Strict RFC 5438 delivery-notification profile on a negotiated MSRP session.
//! No display/processing/group notifications, arbitrary XML, or RCS claim.
use super::*;

const NS: &str = "imdn <urn:ietf:params:imdn>";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Delivered,
    Failed,
}
impl Status {
    fn xml(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Failed => "failed",
        }
    }
}
#[derive(Clone, PartialEq, Eq)]
pub enum Content {
    Text {
        message_id: String,
        datetime: String,
        text: String,
    },
    Report {
        receipt_id: String,
        original_id: String,
        datetime: String,
        status: Status,
    },
}
#[derive(Clone, PartialEq, Eq)]
pub struct Envelope {
    pub from: String,
    pub to: String,
    pub content: Content,
}
fn date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
        || b.iter()
            .enumerate()
            .any(|(i, x)| !matches!(i, 4 | 7 | 10 | 13 | 16 | 19) && !x.is_ascii_digit())
    {
        return false;
    }
    let n = |i| u32::from(b[i] - b'0') * 10 + u32::from(b[i + 1] - b'0');
    (1..=12).contains(&n(5)) && (1..=31).contains(&n(8)) && n(11) < 24 && n(14) < 60 && n(17) < 60
}
fn cpim_headers(s: &str) -> Result<HashMap<&str, &str>, Error> {
    let mut h = HashMap::new();
    for ln in s.split("\r\n") {
        let (k, v) = ln.split_once(": ").ok_or(Error::Malformed)?;
        if !ascii(v) || h.len() >= 8 || h.insert(k, v).is_some() {
            return Err(Error::Malformed);
        }
    }
    Ok(h)
}
fn cpim_value<'a>(h: &HashMap<&str, &'a str>, k: &str) -> Result<&'a str, Error> {
    h.get(k).copied().ok_or(Error::Malformed)
}
fn identity(h: &HashMap<&str, &str>, k: &str) -> Result<String, Error> {
    let v = cpim_value(h, k)?
        .strip_prefix('<')
        .and_then(|v| v.strip_suffix('>'))
        .ok_or(Error::Malformed)?;
    if !sip_uri(v) {
        return Err(Error::Malformed);
    }
    Ok(v.into())
}
fn xml(original: &str, datetime: &str, recipient: &str, status: Status) -> Result<String, Error> {
    if !token(original) || !date(datetime) || !sip_uri(recipient) {
        return Err(Error::Malformed);
    }
    Ok(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><imdn xmlns=\"urn:ietf:params:xml:ns:imdn\"><message-id>{original}</message-id><datetime>{datetime}</datetime><recipient-uri>{recipient}</recipient-uri><delivery-notification><status><{}/></status></delivery-notification></imdn>",status.xml()))
}
// Parse a deliberately exact canonical safe XML subset, not a general XML
// parser. No entities, DOCTYPE, arbitrary namespace aliases or attributes.
fn xml_parse(raw: &str, recipient: &str) -> Result<(String, String, Status), Error> {
    let s=raw.strip_prefix("<?xml version=\"1.0\" encoding=\"UTF-8\"?><imdn xmlns=\"urn:ietf:params:xml:ns:imdn\"><message-id>").ok_or(Error::Unsupported)?;
    let (id, s) = s
        .split_once("</message-id><datetime>")
        .ok_or(Error::Malformed)?;
    let (datetime, s) = s
        .split_once("</datetime><recipient-uri>")
        .ok_or(Error::Malformed)?;
    let (who, s) = s
        .split_once("</recipient-uri><delivery-notification><status>")
        .ok_or(Error::Malformed)?;
    if who != recipient || !token(id) || !date(datetime) {
        return Err(Error::Policy);
    }
    let status = match s {
        "<delivered/></status></delivery-notification></imdn>" => Status::Delivered,
        "<failed/></status></delivery-notification></imdn>" => Status::Failed,
        _ => return Err(Error::Unsupported),
    };
    Ok((id.into(), datetime.into(), status))
}
impl Envelope {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if !sip_uri(&self.from) || !sip_uri(&self.to) || self.from == self.to {
            return Err(Error::Malformed);
        }
        let (id, date_value, extra, mime, body) = match &self.content {
            Content::Text {
                message_id,
                datetime,
                text,
            } => {
                if !token(message_id)
                    || !date(datetime)
                    || text.is_empty()
                    || text.len() > MAX_TEXT
                    || text
                        .chars()
                        .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
                {
                    return Err(Error::Malformed);
                }
                (
                    message_id,
                    datetime,
                    "imdn.Disposition-Notification: positive-delivery, negative-delivery\r\n",
                    "Content-Type: text/plain\r\n",
                    text.clone(),
                )
            }
            Content::Report {
                receipt_id,
                original_id,
                datetime,
                status,
            } => {
                if !token(receipt_id) || !date(datetime) || receipt_id == original_id {
                    return Err(Error::Malformed);
                }
                (
                    receipt_id,
                    datetime,
                    "",
                    "Content-Type: message/imdn+xml\r\nContent-Disposition: notification\r\n",
                    xml(original_id, datetime, &self.from, *status)?,
                )
            }
        };
        let out=format!("From: <{}>\r\nTo: <{}>\r\nNS: {NS}\r\nimdn.Message-ID: {id}\r\nDateTime: {date_value}\r\n{extra}\r\n{mime}Content-Length: {}\r\n\r\n{body}",self.from,self.to,body.len()).into_bytes();
        if out.len() > MAX_CPIM {
            return Err(Error::Length);
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() > MAX_CPIM {
            return Err(Error::Length);
        }
        let s = std::str::from_utf8(raw).map_err(|_| Error::Malformed)?;
        let (h, rest) = s.split_once("\r\n\r\n").ok_or(Error::Malformed)?;
        let h = cpim_headers(h)?;
        let from = identity(&h, "From")?;
        let to = identity(&h, "To")?;
        if from == to || cpim_value(&h, "NS")? != NS {
            return Err(Error::Policy);
        }
        let id = cpim_value(&h, "imdn.Message-ID")?;
        let datetime = cpim_value(&h, "DateTime")?;
        if !token(id) || !date(datetime) {
            return Err(Error::Malformed);
        }
        let (mime, body) = rest.split_once("\r\n\r\n").ok_or(Error::Malformed)?;
        let mime = cpim_headers(mime)?;
        let n = cpim_value(&mime, "Content-Length")?
            .parse::<usize>()
            .map_err(|_| Error::Length)?;
        if n != body.len() {
            return Err(Error::Length);
        }
        let content = match cpim_value(&mime, "Content-Type")? {
            "text/plain" => {
                if h.len() != 6
                    || mime.len() != 2
                    || cpim_value(&h, "imdn.Disposition-Notification")?
                        != "positive-delivery, negative-delivery"
                    || body.is_empty()
                    || body.len() > MAX_TEXT
                    || body
                        .chars()
                        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                {
                    return Err(Error::Unsupported);
                }
                Content::Text {
                    message_id: id.into(),
                    datetime: datetime.into(),
                    text: body.into(),
                }
            }
            "message/imdn+xml" => {
                if h.len() != 5
                    || mime.len() != 3
                    || cpim_value(&mime, "Content-Disposition")? != "notification"
                {
                    return Err(Error::Unsupported);
                }
                let (original_id, dt, status) = xml_parse(body, &from)?;
                if original_id == id || dt != datetime {
                    return Err(Error::Malformed);
                }
                Content::Report {
                    receipt_id: id.into(),
                    original_id,
                    datetime: dt,
                    status,
                }
            }
            _ => return Err(Error::Unsupported),
        };
        Ok(Self { from, to, content })
    }
}
struct Frame {
    transaction: String,
    message_id: String,
    to: String,
    from: String,
    envelope: Envelope,
}
impl Frame {
    fn encode(&self) -> Result<Vec<u8>, Error> {
        if !token(&self.transaction)
            || !token(&self.message_id)
            || uri_path(&self.to).is_none()
            || uri_path(&self.from).is_none()
        {
            return Err(Error::Malformed);
        }
        let body = self.envelope.encode()?;
        let ending = format!("\r\n-------{}$\r\n", self.transaction);
        if body.windows(ending.len()).any(|x| x == ending.as_bytes()) {
            return Err(Error::Malformed);
        }
        let n = body.len();
        let mut w=format!("MSRP {} SEND\r\nTo-Path: {}\r\nFrom-Path: {}\r\nMessage-ID: {}\r\nByte-Range: 1-{n}/{n}\r\nContent-Type: message/cpim\r\n\r\n",self.transaction,self.to,self.from,self.message_id).into_bytes();
        w.extend_from_slice(&body);
        w.extend_from_slice(ending.as_bytes());
        Ok(w)
    }
    fn decode(w: &[u8]) -> Result<Self, Error> {
        let end = w
            .windows(4)
            .position(|x| x == b"\r\n\r\n")
            .ok_or(Error::Malformed)?;
        if end > MAX_HEADERS {
            return Err(Error::Length);
        }
        let mut lines = std::str::from_utf8(&w[..end])
            .map_err(|_| Error::Malformed)?
            .split("\r\n");
        let tx = lines
            .next()
            .and_then(|x| x.strip_prefix("MSRP "))
            .and_then(|x| x.strip_suffix(" SEND"))
            .ok_or(Error::Malformed)?;
        if !token(tx) {
            return Err(Error::Malformed);
        }
        let h = header_map(lines)?;
        if h.len() != 5 || !field(&h, "content-type")?.eq_ignore_ascii_case("message/cpim") {
            return Err(Error::Unsupported);
        }
        let n = range(field(&h, "byte-range")?)?;
        let ending = format!("\r\n-------{tx}$\r\n");
        let rest = &w[end + 4..];
        if rest.len() != n + ending.len() || &rest[n..] != ending.as_bytes() {
            return Err(Error::Length);
        }
        if rest[..n]
            .windows(ending.len())
            .any(|x| x == ending.as_bytes())
        {
            return Err(Error::Malformed);
        }
        let id = field(&h, "message-id")?;
        let to = field(&h, "to-path")?;
        let from = field(&h, "from-path")?;
        if !token(id) || uri_path(to).is_none() || uri_path(from).is_none() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            transaction: tx.into(),
            message_id: id.into(),
            to: to.into(),
            from: from.into(),
            envelope: Envelope::decode(&rest[..n])?,
        })
    }
    fn answer(&self) -> Vec<u8> {
        format!(
            "MSRP {} 200 OK\r\nTo-Path: {}\r\nFrom-Path: {}\r\n-------{}$\r\n",
            self.transaction, self.from, self.to, self.transaction
        )
        .into_bytes()
    }
}
async fn read_frame(s: &mut TcpStream) -> Result<Frame, Error> {
    timeout(DEADLINE, async {
        let mut head = read_until(s, b"\r\n\r\n", MAX_HEADERS)
            .await?
            .ok_or(Error::Length)?;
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
        Frame::decode(&head)
    })
    .await
    .map_err(|_| Error::Timeout)?
}
/// Explicit message lifecycle; MSRP 200 acknowledges a transport transaction,
/// not user delivery. Only the receiving application can emit an IMDN outcome.
/// In-process SIP session authorization; the control handle can activate/revoke,
/// while MSRP endpoints receive only the read-only permit.
pub struct SessionControl(std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>>);
#[derive(Clone)]
pub struct SessionPermit(std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>>);
impl SessionControl {
    pub fn new() -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(None)))
    }
    pub fn permit(&self) -> SessionPermit {
        SessionPermit(self.0.clone())
    }
    pub fn activate_until(&self, deadline: std::time::Instant) {
        if let Ok(mut x) = self.0.lock() {
            *x = Some(deadline);
        }
    }
    pub fn revoke(&self) {
        if let Ok(mut x) = self.0.lock() {
            *x = None;
        }
    }
}
impl Default for SessionControl {
    fn default() -> Self {
        Self::new()
    }
}
impl Drop for SessionControl {
    fn drop(&mut self) {
        self.revoke();
    }
}
impl SessionPermit {
    pub fn active(&self) -> bool {
        self.0
            .lock()
            .ok()
            .and_then(|x| *x)
            .is_some_and(|d| d > std::time::Instant::now())
    }
}
pub struct Endpoint {
    stream: TcpStream,
    route: SessionRoute,
    permit: Option<SessionPermit>,
    sent: HashMap<String, Option<Status>>,
    received: HashMap<String, Option<Status>>,
    wire_ids: HashSet<String>,
    cpim_ids: HashSet<String>,
    transactions: HashSet<String>,
}
impl Endpoint {
    pub fn new(stream: TcpStream, route: SessionRoute) -> Result<Self, Error> {
        Self::new_inner(stream, route, None)
    }
    /// Use this path when MSRP is authorized by a SIP dialog.
    pub fn new_authorized(
        stream: TcpStream,
        route: SessionRoute,
        permit: SessionPermit,
    ) -> Result<Self, Error> {
        if !permit.active() {
            return Err(Error::Policy);
        }
        Self::new_inner(stream, route, Some(permit))
    }
    fn new_inner(
        stream: TcpStream,
        route: SessionRoute,
        permit: Option<SessionPermit>,
    ) -> Result<Self, Error> {
        route.validate()?;
        if stream.local_addr()?.ip() != Ipv4Addr::LOCALHOST
            || stream.peer_addr()?.ip() != Ipv4Addr::LOCALHOST
            || (uri_path(&route.local_path) != Some(stream.local_addr()?.port())
                && uri_path(&route.remote_path) != Some(stream.peer_addr()?.port()))
        {
            return Err(Error::Policy);
        }
        Ok(Self {
            stream,
            route,
            permit,
            sent: HashMap::new(),
            received: HashMap::new(),
            wire_ids: HashSet::new(),
            cpim_ids: HashSet::new(),
            transactions: HashSet::new(),
        })
    }
    pub fn delivery_status(&self, id: &str) -> Option<Status> {
        self.sent.get(id).copied().flatten()
    }
    fn authorize_current(&self) -> Result<(), Error> {
        if self.permit.as_ref().is_some_and(|p| !p.active()) {
            return Err(Error::Policy);
        }
        Ok(())
    }
    fn unique(&mut self, tx: &str, id: &str) -> Result<(), Error> {
        if self.transactions.len() >= MAX_MESSAGES * 2
            || !self.transactions.insert(tx.into())
            || !self.wire_ids.insert(id.into())
        {
            return Err(Error::Duplicate);
        }
        Ok(())
    }
    fn unique_cpim(&mut self, content: &Content) -> Result<(), Error> {
        let id = match content {
            Content::Text { message_id, .. } => message_id,
            Content::Report { receipt_id, .. } => receipt_id,
        };
        if !self.cpim_ids.insert(id.clone()) {
            return Err(Error::Duplicate);
        }
        Ok(())
    }
    async fn send(&mut self, tx: &str, wire_id: &str, content: Content) -> Result<(), Error> {
        self.authorize_current()?;
        let f = Frame {
            transaction: tx.into(),
            message_id: wire_id.into(),
            to: self.route.remote_path.clone(),
            from: self.route.local_path.clone(),
            envelope: Envelope {
                from: self.route.local_identity.clone(),
                to: self.route.remote_identity.clone(),
                content,
            },
        };
        let wire = f.encode()?;
        self.unique(tx, wire_id)?;
        self.unique_cpim(&f.envelope.content)?;
        timeout(DEADLINE, self.stream.write_all(&wire))
            .await
            .map_err(|_| Error::Timeout)??;
        let end = format!("-------{tx}$\r\n");
        let ans = timeout(
            DEADLINE,
            read_until(&mut self.stream, end.as_bytes(), MAX_HEADERS),
        )
        .await
        .map_err(|_| Error::Timeout)??
        .ok_or(Error::Mismatch)?;
        let expected = format!(
            "MSRP {tx} 200 OK\r\nTo-Path: {}\r\nFrom-Path: {}\r\n-------{tx}$\r\n",
            self.route.local_path, self.route.remote_path
        );
        if ans != expected.as_bytes() {
            return Err(Error::Mismatch);
        }
        self.authorize_current()
    }
    async fn incoming(&mut self) -> Result<Frame, Error> {
        self.authorize_current()?;
        let f = read_frame(&mut self.stream).await?;
        self.authorize_current()?;
        if f.to != self.route.local_path
            || f.from != self.route.remote_path
            || f.envelope.to != self.route.local_identity
            || f.envelope.from != self.route.remote_identity
        {
            return Err(Error::Policy);
        }
        self.unique(&f.transaction, &f.message_id)?;
        self.unique_cpim(&f.envelope.content)?;
        Ok(f)
    }
    async fn ack(&mut self, f: &Frame) -> Result<(), Error> {
        self.authorize_current()?;
        timeout(DEADLINE, self.stream.write_all(&f.answer()))
            .await
            .map_err(|_| Error::Timeout)??;
        Ok(())
    }
    pub async fn send_text(
        &mut self,
        tx: &str,
        wire_id: &str,
        id: &str,
        datetime: &str,
        text: &str,
    ) -> Result<(), Error> {
        if self.sent.contains_key(id) || self.sent.len() >= MAX_MESSAGES {
            return Err(Error::Duplicate);
        }
        self.send(
            tx,
            wire_id,
            Content::Text {
                message_id: id.into(),
                datetime: datetime.into(),
                text: text.into(),
            },
        )
        .await?;
        self.sent.insert(id.into(), None);
        Ok(())
    }
    pub async fn receive_text(&mut self) -> Result<Envelope, Error> {
        let f = self.incoming().await?;
        let Content::Text { message_id, .. } = &f.envelope.content else {
            return Err(Error::Mismatch);
        };
        if self.received.contains_key(message_id) || self.received.len() >= MAX_MESSAGES {
            return Err(Error::Duplicate);
        }
        self.ack(&f).await?;
        self.received.insert(message_id.clone(), None);
        Ok(f.envelope)
    }
    /// Caller explicitly confirms application-level outcome. No automatic
    /// delivered report is generated from receipt of a SEND or its 200.
    pub async fn send_report(
        &mut self,
        tx: &str,
        wire_id: &str,
        receipt_id: &str,
        original_id: &str,
        datetime: &str,
        status: Status,
    ) -> Result<(), Error> {
        if self.received.get(original_id) != Some(&None) {
            return Err(Error::Mismatch);
        }
        self.send(
            tx,
            wire_id,
            Content::Report {
                receipt_id: receipt_id.into(),
                original_id: original_id.into(),
                datetime: datetime.into(),
                status,
            },
        )
        .await?;
        self.received.insert(original_id.into(), Some(status));
        Ok(())
    }
    pub async fn receive_report(&mut self) -> Result<Envelope, Error> {
        let f = self.incoming().await?;
        let Content::Report {
            original_id,
            status,
            ..
        } = &f.envelope.content
        else {
            return Err(Error::Mismatch);
        };
        if self.sent.get(original_id) != Some(&None) {
            return Err(Error::Mismatch);
        }
        self.ack(&f).await?;
        self.sent.insert(original_id.clone(), Some(*status));
        Ok(f.envelope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const DATE: &str = "2025-01-01T01:02:03Z";
    fn route(port: u16) -> (SessionRoute, SessionRoute) {
        let a = "msrp://127.0.0.1:5001/active-a;tcp".to_string();
        let b = format!("msrp://127.0.0.1:{port}/passive-b;tcp");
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
    fn cpim_imdn_wire_fields_and_xml_constraints() {
        let e = Envelope {
            from: "sip:bob@lab.invalid".into(),
            to: "sip:alice@lab.invalid".into(),
            content: Content::Report {
                receipt_id: "rec-123".into(),
                original_id: "msg-123".into(),
                datetime: DATE.into(),
                status: Status::Delivered,
            },
        };
        let wire = e.encode().unwrap();
        let text = String::from_utf8(wire.clone()).unwrap();
        assert!(text.contains("Content-Disposition: notification"));
        assert!(text.contains("<message-id>msg-123</message-id>"));
        assert!(text.contains("<delivered/>"));
        assert!(Envelope::decode(&wire).unwrap() == e);
        let bad = text.replace("<delivered/>", "<!ENTITY evil 'x'>");
        assert!(Envelope::decode(bad.as_bytes()).is_err());
        let e = Envelope {
            from: "sip:alice@lab.invalid".into(),
            to: "sip:bob@lab.invalid".into(),
            content: Content::Text {
                message_id: "msg-123".into(),
                datetime: DATE.into(),
                text: "test".into(),
            },
        };
        assert!(Envelope::decode(&e.encode().unwrap()).unwrap() == e);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn real_tcp_delivery_outcome_distinct_from_transport_ack() {
        let listener = bind_loopback(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (a, b) = route(addr.port());
        let receiver = async {
            let (s, _) = listener.accept().await.unwrap();
            let mut ep = Endpoint::new(s, b).unwrap();
            let e = ep.receive_text().await.unwrap();
            assert!(
                matches!(e.content,Content::Text{ref message_id, ref text,..} if message_id=="msg-123"&&text=="synthetic CPIM")
            );
            ep.send_report(
                "tx-rpt1",
                "wire-rpt1",
                "rec-123",
                "msg-123",
                DATE,
                Status::Delivered,
            )
            .await
            .unwrap();
            assert!(ep
                .send_report(
                    "tx-rpt2",
                    "wire-rpt2",
                    "rec-124",
                    "msg-123",
                    DATE,
                    Status::Failed
                )
                .await
                .is_err());
        };
        let sender = async {
            let s = TcpStream::connect(addr).await.unwrap();
            let mut ep = Endpoint::new(s, a).unwrap();
            ep.send_text("tx-1234", "wire-123", "msg-123", DATE, "synthetic CPIM")
                .await
                .unwrap();
            assert_eq!(ep.delivery_status("msg-123"), None);
            let e = ep.receive_report().await.unwrap();
            assert!(matches!(
                e.content,
                Content::Report {
                    status: Status::Delivered,
                    ..
                }
            ));
            assert_eq!(ep.delivery_status("msg-123"), Some(Status::Delivered));
        };
        tokio::join!(sender, receiver);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn wrong_identity_and_duplicate_message_rejected() {
        for replay in [false, true] {
            let listener = bind_loopback(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let (a, b) = route(addr.port());
            let receiver = async {
                let (s, _) = listener.accept().await.unwrap();
                let mut ep = Endpoint::new(s, b).unwrap();
                if replay {
                    ep.receive_text().await.unwrap();
                    assert!(matches!(ep.receive_text().await, Err(Error::Duplicate)));
                } else {
                    assert!(matches!(ep.receive_text().await, Err(Error::Policy)));
                }
            };
            let sender = async {
                let mut s = TcpStream::connect(addr).await.unwrap();
                let mut f = Frame {
                    transaction: "tx-1234".into(),
                    message_id: "wire-123".into(),
                    to: a.remote_path.clone(),
                    from: a.local_path.clone(),
                    envelope: Envelope {
                        from: if replay {
                            a.local_identity.clone()
                        } else {
                            "sip:wrong@lab.invalid".into()
                        },
                        to: a.remote_identity.clone(),
                        content: Content::Text {
                            message_id: "msg-123".into(),
                            datetime: DATE.into(),
                            text: "payload".into(),
                        },
                    },
                };
                s.write_all(&f.encode().unwrap()).await.unwrap();
                if replay {
                    read_until(&mut s, b"-------tx-1234$\r\n", MAX_HEADERS)
                        .await
                        .unwrap()
                        .unwrap();
                    f.transaction = "tx-1235".into();
                    f.message_id = "wire-124".into();
                    s.write_all(&f.encode().unwrap()).await.unwrap();
                }
                s.shutdown().await.unwrap();
            };
            tokio::join!(sender, receiver);
        }
    }
}
