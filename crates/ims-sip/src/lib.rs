//! Strict, transport-independent SIP laboratory subset (RFC 3261).
//! No listener, authentication implementation, core integration, or media.

use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const MAX_FRAME: usize = 65_536;
const MAX_LINE: usize = 4096;
const MAX_HEADERS: usize = 64;
const MAX_TTL: u32 = 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    Incomplete,
    InvalidLine,
    InvalidHeader,
    DuplicateHeader,
    MissingHeader,
    InvalidLength,
    TrailingBytes,
    InvalidCseq,
    InvalidMethod,
    Unsupported,
    WrongState,
    Unauthorized,
    Stale,
    Capacity,
}

#[derive(Clone, PartialEq, Eq)]
pub enum StartLine<'a> {
    Request { method: &'a str, uri: &'a str },
    Response { code: u16, reason: &'a str },
}

pub struct Message<'a> {
    start: StartLine<'a>,
    headers: Vec<(&'a str, &'a str)>,
    body: &'a [u8],
    cseq: u32,
}

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.!%*_+`'~".contains(&b))
}

fn canonical(name: &str) -> &str {
    match name {
        n if n.eq_ignore_ascii_case("v") => "via",
        n if n.eq_ignore_ascii_case("f") => "from",
        n if n.eq_ignore_ascii_case("t") => "to",
        n if n.eq_ignore_ascii_case("i") => "call-id",
        n if n.eq_ignore_ascii_case("l") => "content-length",
        n if n.eq_ignore_ascii_case("m") => "contact",
        n if n.eq_ignore_ascii_case("c") => "content-type",
        _ => name,
    }
}

fn number(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn safe_uri(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !b"<>,\"".contains(&b))
}

fn parse_start(line: &str) -> Result<StartLine<'_>, Error> {
    let mut p = line.splitn(3, ' ');
    let a = p.next().ok_or(Error::InvalidLine)?;
    let b = p.next().ok_or(Error::InvalidLine)?;
    let c = p.next().ok_or(Error::InvalidLine)?;
    if a == "SIP/2.0" {
        if b.len() != 3 {
            return Err(Error::InvalidLine);
        }
        let code = number(b).ok_or(Error::InvalidLine)?;
        if !(100..=699).contains(&code) {
            return Err(Error::InvalidLine);
        }
        Ok(StartLine::Response {
            code: code as u16,
            reason: c,
        })
    } else {
        if !token(a) || !safe_uri(b) || c != "SIP/2.0" {
            return Err(Error::InvalidLine);
        }
        Ok(StartLine::Request { method: a, uri: b })
    }
}

fn header_is(name: &str, target: &str) -> bool {
    canonical(name).eq_ignore_ascii_case(canonical(target))
}

impl<'a> Message<'a> {
    pub fn parse(frame: &'a [u8]) -> Result<Self, Error> {
        if frame.len() > MAX_FRAME {
            return Err(Error::TooLarge);
        }
        let end = frame
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(Error::Incomplete)?;
        let body = &frame[end + 4..];
        let text = std::str::from_utf8(&frame[..end]).map_err(|_| Error::InvalidLine)?;
        let mut lines = text.split("\r\n");
        let first = lines.next().ok_or(Error::Incomplete)?;
        if first.len() > MAX_LINE || !first.bytes().all(|b| (32..=126).contains(&b)) {
            return Err(Error::InvalidLine);
        }
        let start = parse_start(first)?;
        let mut headers = Vec::new();
        for line in lines {
            if headers.len() >= MAX_HEADERS || line.len() > MAX_LINE {
                return Err(Error::TooLarge);
            }
            let (name, value) = line.split_once(':').ok_or(Error::InvalidHeader)?;
            let name = name.trim_end_matches([' ', '\t']);
            // This restricted profile rejects obsolete line folding and non-ASCII values.
            if !token(name) || !value.bytes().all(|b| b == b'\t' || (32..=126).contains(&b)) {
                return Err(Error::InvalidHeader);
            }
            headers.push((name, value.trim_matches([' ', '\t'])));
        }
        let mut message = Self {
            start,
            headers,
            body,
            cseq: 0,
        };
        for name in ["from", "to", "call-id", "cseq"] {
            if message.one(name)?.is_empty() {
                return Err(Error::InvalidHeader);
            }
        }
        if !message.values("via").any(|v| !v.is_empty()) {
            return Err(Error::MissingHeader);
        }
        if message.values("via").any(str::is_empty) {
            return Err(Error::InvalidHeader);
        }
        let size = number(message.one("content-length")?).ok_or(Error::InvalidLength)? as usize;
        if size > MAX_FRAME {
            return Err(Error::TooLarge);
        }
        if size > body.len() {
            return Err(Error::Incomplete);
        }
        if size < body.len() {
            return Err(Error::TrailingBytes);
        }
        // Disallow incompatible transfer encodings and ambiguous framing.
        if message.values("transfer-encoding").next().is_some() {
            return Err(Error::Unsupported);
        }
        let mut seq = message.one("cseq")?.split_ascii_whitespace();
        let n = number(seq.next().ok_or(Error::InvalidCseq)?).ok_or(Error::InvalidCseq)?;
        let method = seq.next().ok_or(Error::InvalidCseq)?;
        if n >= (1 << 31) || !token(method) || seq.next().is_some() {
            return Err(Error::InvalidCseq);
        }
        if let StartLine::Request {
            method: request_method,
            ..
        } = &message.start
        {
            if *request_method != method {
                return Err(Error::InvalidCseq);
            }
            let hops = number(message.one("max-forwards")?).ok_or(Error::InvalidHeader)?;
            if hops > 255 {
                return Err(Error::InvalidHeader);
            }
        }
        if size > 0 && message.one("content-type")?.is_empty() {
            return Err(Error::InvalidHeader);
        }
        message.cseq = n;
        Ok(message)
    }

    pub fn start(&self) -> &StartLine<'a> {
        &self.start
    }
    pub fn body(&self) -> &'a [u8] {
        self.body
    }
    pub fn cseq(&self) -> u32 {
        self.cseq
    }
    pub fn values<'s>(&'s self, name: &'s str) -> impl Iterator<Item = &'a str> + 's {
        self.headers
            .iter()
            .filter_map(move |(n, v)| header_is(n, name).then_some(*v))
    }
    pub fn one(&self, name: &str) -> Result<&'a str, Error> {
        let mut iter = self.values(name);
        let value = iter.next().ok_or(Error::MissingHeader)?;
        if iter.next().is_some() {
            return Err(Error::DuplicateHeader);
        }
        Ok(value)
    }
    fn optional(&self, name: &str) -> Result<Option<&'a str>, Error> {
        match self.one(name) {
            Ok(v) => Ok(Some(v)),
            Err(Error::MissingHeader) => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn require_method(&self, expected: &str) -> Result<(), Error> {
        match &self.start {
            StartLine::Request { method, .. } if *method == expected => Ok(()),
            _ => Err(Error::InvalidMethod),
        }
    }
}

// Narrow unambiguous name-addr profile. No SIP URI normalization, passwords,
// display names, query headers, URI parameters, multiple contacts or wildcards.
fn address(value: &str, contact: bool) -> Result<&str, Error> {
    let (addr, suffix) = if let Some(v) = value.strip_prefix('<') {
        let (addr, suffix) = v.split_once('>').ok_or(Error::InvalidHeader)?;
        (addr, suffix)
    } else {
        (value, "")
    };
    if !suffix.is_empty() && (contact || !suffix.strip_prefix(";tag=").is_some_and(token)) {
        return Err(Error::Unsupported);
    }
    if !safe_uri(addr) || !addr.starts_with("sip:") || addr.bytes().any(|b| b";?%#[]".contains(&b))
    {
        return Err(Error::Unsupported);
    }
    let (user, host) = addr[4..].split_once('@').ok_or(Error::Unsupported)?;
    if !token(user)
        || host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b))
    {
        return Err(Error::Unsupported);
    }
    Ok(addr)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket(u64);

struct PendingRegistration {
    aor: String,
    contact: String,
    ttl: u32,
    call_id: String,
    cseq: u32,
    deadline: Instant,
}

struct Binding {
    contact: String,
    deadline: Instant,
    call_id: String,
    cseq: u32,
}

/// Callers must obtain this result from a trusted external authenticator, not
/// from an Authorization header or other unverified SIP data.
pub enum TrustedRegistration<'a> {
    Denied,
    Authorized { ticket: Ticket, aor: &'a str },
}

/// Single-contact, exact-AOR lab registrar. Tickets are process-local, not bearer
/// credentials. Use the trusted in-process interface, never expose it over SIP.
pub struct Registrar {
    limit: usize,
    next: u64,
    pending: HashMap<u64, PendingRegistration>,
    bindings: HashMap<String, Binding>,
}

impl Registrar {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            next: 1,
            pending: HashMap::new(),
            bindings: HashMap::new(),
        }
    }
    fn prune(&mut self, now: Instant) {
        self.pending.retain(|_, v| v.deadline > now);
        self.bindings.retain(|_, v| v.deadline > now);
    }
    pub fn begin(&mut self, message: &Message<'_>, now: Instant) -> Result<Ticket, Error> {
        message.require_method("REGISTER")?;
        if !message.body().is_empty() {
            return Err(Error::Unsupported);
        }
        let aor = address(message.one("to")?, false)?;
        if address(message.one("from")?, false)? != aor {
            return Err(Error::Unsupported);
        }
        let contact = address(message.one("contact")?, true)?;
        let ttl = match message.optional("expires")? {
            Some(v) => number(v).ok_or(Error::InvalidHeader)?,
            None => 300,
        };
        if ttl > MAX_TTL {
            return Err(Error::Unsupported);
        }
        self.prune(now);
        if self.pending.len() >= self.limit {
            return Err(Error::Capacity);
        }
        let deadline = now
            .checked_add(Duration::from_secs(30))
            .ok_or(Error::Stale)?;
        let id = self.next;
        self.next = self.next.checked_add(1).ok_or(Error::Capacity)?;
        self.pending.insert(
            id,
            PendingRegistration {
                aor: aor.into(),
                contact: contact.into(),
                ttl,
                call_id: message.one("call-id")?.into(),
                cseq: message.cseq(),
                deadline,
            },
        );
        Ok(Ticket(id))
    }
    pub fn complete(
        &mut self,
        ticket: Ticket,
        result: TrustedRegistration<'_>,
        now: Instant,
    ) -> Result<(), Error> {
        self.prune(now);
        let p = self.pending.remove(&ticket.0).ok_or(Error::Stale)?;
        match result {
            TrustedRegistration::Authorized {
                ticket: authenticated,
                aor,
            } if authenticated == ticket && aor == p.aor => {}
            _ => return Err(Error::Unauthorized),
        }
        if let Some(old) = self.bindings.get(&p.aor) {
            if old.call_id == p.call_id && p.cseq <= old.cseq {
                return Err(Error::Stale);
            }
        }
        if p.ttl == 0 {
            if self
                .bindings
                .get(&p.aor)
                .is_some_and(|old| old.contact == p.contact)
            {
                self.bindings.remove(&p.aor);
            }
            return Ok(());
        }
        if !self.bindings.contains_key(&p.aor) && self.bindings.len() >= self.limit {
            return Err(Error::Capacity);
        }
        let deadline = now
            .checked_add(Duration::from_secs(p.ttl.into()))
            .ok_or(Error::Stale)?;
        self.bindings.insert(
            p.aor,
            Binding {
                contact: p.contact,
                deadline,
                call_id: p.call_id,
                cseq: p.cseq,
            },
        );
        Ok(())
    }
    pub fn contact(&mut self, aor: &str, now: Instant) -> Option<&str> {
        self.prune(now);
        self.bindings.get(aor).map(|b| b.contact.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteState {
    Pending,
    Proceeding,
    Accepted,
    Rejected,
    Confirmed,
    Finished,
}

/// Simplified UAS call-control model, not a SIP dialog or transaction layer.
/// The caller performs transaction routing, trusted auth, timeout and cleanup.
pub struct Invite {
    state: InviteState,
    caller: String,
    call_id: String,
    cseq: u32,
}
impl Invite {
    pub fn new(request: &Message<'_>) -> Result<Self, Error> {
        request.require_method("INVITE")?;
        Ok(Self {
            state: InviteState::Pending,
            caller: address(request.one("from")?, false)?.into(),
            call_id: request.one("call-id")?.into(),
            cseq: request.cseq(),
        })
    }
    pub fn state(&self) -> InviteState {
        self.state
    }
    /// Authenticated identity and explicit call authorization from trusted application.
    pub fn authorize(&mut self, aor: &str, permitted: bool) -> Result<(), Error> {
        if self.state != InviteState::Pending {
            return Err(Error::WrongState);
        }
        if !permitted || aor != self.caller {
            self.state = InviteState::Rejected;
            return Err(Error::Unauthorized);
        }
        self.state = InviteState::Proceeding;
        Ok(())
    }
    pub fn respond(&mut self, code: u16) -> Result<(), Error> {
        if self.state != InviteState::Proceeding {
            return Err(Error::WrongState);
        }
        match code {
            100..=199 => {}
            200..=299 => self.state = InviteState::Accepted,
            300..=699 => self.state = InviteState::Rejected,
            _ => return Err(Error::InvalidLine),
        }
        Ok(())
    }
    /// Only an ACK already matched to the transaction/dialog by trusted routing.
    pub fn acknowledge(&mut self, request: &Message<'_>) -> Result<(), Error> {
        request.require_method("ACK")?;
        if request.one("call-id")? != self.call_id
            || request.cseq() != self.cseq
            || address(request.one("from")?, false)? != self.caller
        {
            return Err(Error::Unauthorized);
        }
        self.state = match self.state {
            InviteState::Accepted => InviteState::Confirmed,
            InviteState::Rejected => InviteState::Finished,
            _ => return Err(Error::WrongState),
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(method: &str, seq: u32, extra: &str, body: &[u8]) -> Vec<u8> {
        let mut result = format!(
            "{method} sip:ims.example.invalid SIP/2.0\r\nv: SIP/2.0/TCP ue.invalid;branch=z9hG4bK1\r\nTo: <sip:alice@example.invalid>\r\nFrom: <sip:alice@example.invalid>;tag=one\r\ni: call1@example.invalid\r\nCSeq: {seq} {method}\r\nMax-Forwards: 70\r\n{extra}l: {}\r\n\r\n", body.len()).into_bytes();
        result.extend_from_slice(body);
        result
    }
    fn registration(seq: u32, ttl: u32) -> Vec<u8> {
        request(
            "REGISTER",
            seq,
            &format!("Contact: <sip:alice@ue.invalid>\r\nExpires: {ttl}\r\n"),
            &[],
        )
    }
    fn authorize(reg: &mut Registrar, frame: &[u8], now: Instant) -> Result<(), Error> {
        let parsed = Message::parse(frame)?;
        let ticket = reg.begin(&parsed, now)?;
        reg.complete(
            ticket,
            TrustedRegistration::Authorized {
                ticket,
                aor: "sip:alice@example.invalid",
            },
            now,
        )
    }
    fn error(frame: &[u8]) -> Error {
        Message::parse(frame).err().expect("malformed frame")
    }

    #[test]
    fn valid_request_compact_headers_and_binary_body() {
        let body = b"\x00\xff\r\nxx";
        let f = request("INVITE", 42, "Content-Type: application/sdp\r\n", body);
        let m = Message::parse(&f).unwrap();
        assert!(matches!(
            m.start(),
            StartLine::Request {
                method: "INVITE",
                ..
            }
        ));
        assert_eq!(m.body(), body);
        assert_eq!(m.cseq(), 42);
        assert_eq!(m.one("Call-ID"), Ok("call1@example.invalid"));
    }
    #[test]
    fn valid_response() {
        let f = b"SIP/2.0 200 OK\r\nVia: SIP/2.0/TCP ue.invalid\r\nFrom: <sip:alice@example.invalid>\r\nTo: <sip:alice@example.invalid>\r\nCall-ID: call1\r\nCSeq: 1 REGISTER\r\nContent-Length: 0\r\n\r\n";
        assert!(matches!(
            Message::parse(f).unwrap().start(),
            StartLine::Response {
                code: 200,
                reason: "OK"
            }
        ));
    }
    #[test]
    fn rejects_duplicate_length_alias() {
        let f = request("REGISTER", 1, "CONTENT-LENGTH: 0\r\n", &[]);
        assert_eq!(error(&f), Error::DuplicateHeader);
    }
    #[test]
    fn rejects_duplicate_from_alias() {
        let f = request("REGISTER", 1, "f: attacker\r\n", &[]);
        assert_eq!(error(&f), Error::DuplicateHeader);
    }
    #[test]
    fn rejects_truncated_and_trailing_body() {
        let mut f = request("INVITE", 1, "Content-Type: application/sdp\r\n", b"sdp");
        assert_eq!(error(&f[..f.len() - 1]), Error::Incomplete);
        f.push(b'a');
        assert_eq!(error(&f), Error::TrailingBytes);
    }
    #[test]
    fn rejects_header_folding_and_bare_lf() {
        let f = request("REGISTER", 1, " X: y\r\n", &[]);
        assert_eq!(error(&f), Error::InvalidHeader);
        let f = request("REGISTER", 1, "X: y\nInjected: z\r\n", &[]);
        assert_eq!(error(&f), Error::InvalidHeader);
    }
    #[test]
    fn rejects_mismatched_method_and_bad_status() {
        let f = String::from_utf8(registration(1, 60))
            .unwrap()
            .replace("CSeq: 1 REGISTER", "CSeq: 1 INVITE");
        assert_eq!(error(f.as_bytes()), Error::InvalidCseq);
        let f = b"SIP/2.0 999 nope\r\n\r\n";
        assert_eq!(error(f), Error::InvalidLine);
    }
    #[test]
    fn rejects_missing_content_length_and_invalid_numeric_fields() {
        let f = String::from_utf8(registration(1, 60)).unwrap();
        assert_eq!(
            error(f.replace("l: 0\r\n", "").as_bytes()),
            Error::MissingHeader
        );
        assert_eq!(
            error(f.replace("l: 0", "l: +0").as_bytes()),
            Error::InvalidLength
        );
        assert_eq!(
            error(
                f.replace("Max-Forwards: 70", "Max-Forwards: 999")
                    .as_bytes()
            ),
            Error::InvalidHeader
        );
        assert_eq!(
            error(f.replace("CSeq: 1", "CSeq: 2147483648").as_bytes()),
            Error::InvalidCseq
        );
    }
    #[test]
    fn rejects_excess_header_or_frame_size() {
        let f = request("REGISTER", 1, &"X: y\r\n".repeat(65), &[]);
        assert_eq!(error(&f), Error::TooLarge);
        assert_eq!(error(&vec![b'a'; MAX_FRAME + 1]), Error::TooLarge);
    }
    #[test]
    fn register_requires_trusted_authorization_and_consumes_ticket() {
        let now = Instant::now();
        let mut reg = Registrar::new(2);
        let f = registration(1, 60);
        let m = Message::parse(&f).unwrap();
        let t = reg.begin(&m, now).unwrap();
        assert_eq!(reg.contact("sip:alice@example.invalid", now), None);
        assert_eq!(
            reg.complete(t, TrustedRegistration::Denied, now),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            reg.complete(
                t,
                TrustedRegistration::Authorized {
                    ticket: t,
                    aor: "sip:alice@example.invalid"
                },
                now
            ),
            Err(Error::Stale)
        );
        assert_eq!(authorize(&mut reg, &f, now), Ok(()));
        assert_eq!(
            reg.contact("sip:alice@example.invalid", now),
            Some("sip:alice@ue.invalid")
        );
    }
    #[test]
    fn register_rejects_mismatched_identity_and_ticket() {
        let now = Instant::now();
        let mut reg = Registrar::new(2);
        let f = registration(1, 60);
        let m = Message::parse(&f).unwrap();
        let t = reg.begin(&m, now).unwrap();
        let t2 = reg.begin(&m, now).unwrap();
        assert_eq!(
            reg.complete(
                t,
                TrustedRegistration::Authorized {
                    ticket: t2,
                    aor: "sip:alice@example.invalid"
                },
                now
            ),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            reg.complete(
                t2,
                TrustedRegistration::Authorized {
                    ticket: t2,
                    aor: "sip:bob@example.invalid"
                },
                now
            ),
            Err(Error::Unauthorized)
        );
        assert_eq!(reg.contact("sip:alice@example.invalid", now), None);
    }
    #[test]
    fn register_expiry_refresh_and_unregistration() {
        let now = Instant::now();
        let mut reg = Registrar::new(1);
        authorize(&mut reg, &registration(1, 60), now).unwrap();
        assert_eq!(
            authorize(&mut reg, &registration(1, 60), now),
            Err(Error::Stale)
        );
        authorize(&mut reg, &registration(2, 120), now).unwrap();
        assert!(reg
            .contact("sip:alice@example.invalid", now + Duration::from_secs(60))
            .is_some());
        authorize(&mut reg, &registration(3, 0), now + Duration::from_secs(60)).unwrap();
        assert_eq!(
            reg.contact("sip:alice@example.invalid", now + Duration::from_secs(61)),
            None
        );
        authorize(&mut reg, &registration(4, 3), now + Duration::from_secs(61)).unwrap();
        assert_eq!(
            reg.contact("sip:alice@example.invalid", now + Duration::from_secs(64)),
            None
        );
    }
    #[test]
    fn stale_pending_and_capacity() {
        let now = Instant::now();
        let mut reg = Registrar::new(1);
        let f = registration(1, 60);
        let m = Message::parse(&f).unwrap();
        let t = reg.begin(&m, now).unwrap();
        assert_eq!(reg.begin(&m, now), Err(Error::Capacity));
        assert_eq!(
            reg.complete(
                t,
                TrustedRegistration::Authorized {
                    ticket: t,
                    aor: "sip:alice@example.invalid"
                },
                now + Duration::from_secs(30)
            ),
            Err(Error::Stale)
        );
        assert!(reg.begin(&m, now + Duration::from_secs(30)).is_ok());
    }
    #[test]
    fn invite_authorization_then_provisional_final_and_ack() {
        let f = request("INVITE", 1, "", &[]);
        let req = Message::parse(&f).unwrap();
        let mut call = Invite::new(&req).unwrap();
        assert_eq!(call.respond(200), Err(Error::WrongState));
        call.authorize("sip:alice@example.invalid", true).unwrap();
        call.respond(180).unwrap();
        call.respond(200).unwrap();
        assert_eq!(call.respond(486), Err(Error::WrongState));
        let wrong = request("ACK", 2, "", &[]);
        assert_eq!(
            call.acknowledge(&Message::parse(&wrong).unwrap()),
            Err(Error::Unauthorized)
        );
        let ack = request("ACK", 1, "", &[]);
        call.acknowledge(&Message::parse(&ack).unwrap()).unwrap();
        assert_eq!(call.state(), InviteState::Confirmed);
    }
    #[test]
    fn invite_denied_cannot_be_reauthorized() {
        let f = request("INVITE", 1, "", &[]);
        let mut call = Invite::new(&Message::parse(&f).unwrap()).unwrap();
        assert_eq!(
            call.authorize("sip:bob@example.invalid", true),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            call.authorize("sip:alice@example.invalid", true),
            Err(Error::WrongState)
        );
        assert_eq!(call.respond(200), Err(Error::WrongState));
    }
}
