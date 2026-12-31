#![forbid(unsafe_code)]
//! Original, narrow SMPP 3.4 transceiver wire and loopback session.
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use zeroize::Zeroizing;

pub const MAX_PDU: usize = 1024;
const DEADLINE: Duration = Duration::from_secs(3);
const MAX_REQUESTS: usize = 32;
pub const OK: u32 = 0;
pub const INVALID_BIND_STATE: u32 = 4;
pub const BIND_FAILED: u32 = 13;
pub const SYSTEM_ERROR: u32 = 8;
pub const INVALID_SOURCE: u32 = 10;
pub const INVALID_DESTINATION: u32 = 11;
const RESPONSE: u32 = 0x8000_0000;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Command {
    BindTransceiver = 9,
    SubmitSm = 4,
    DeliverSm = 5,
    EnquireLink = 21,
    Unbind = 6,
}
impl Command {
    fn parse(v: u32) -> Result<(Self, bool), Error> {
        let r = v & RESPONSE != 0;
        let cmd = match v & !RESPONSE {
            9 => Self::BindTransceiver,
            4 => Self::SubmitSm,
            5 => Self::DeliverSm,
            21 => Self::EnquireLink,
            6 => Self::Unbind,
            _ => return Err(Error::Command),
        };
        Ok((cmd, r))
    }
}
#[derive(Debug)]
pub enum Error {
    Length,
    Truncated,
    Command,
    Sequence,
    Status,
    Field,
    Unsupported,
    State,
    Auth,
    Peer,
    Mismatch,
    Timeout,
    Io(io::Error),
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
pub struct Credentials {
    pub system_id: String,
    pub password: Zeroizing<String>,
}
#[derive(Clone, PartialEq, Eq)]
pub struct ShortMessage {
    pub source: String,
    pub destination: String,
    /// 0 = SMSC default alphabet bytes, 4 = octet data, 8 = UCS2 bytes.
    /// No text conversion or segmentation performed here.
    pub data_coding: u8,
    pub payload: Vec<u8>,
}
pub enum Body {
    Bind(Credentials),
    Submit(ShortMessage),
    Deliver(ShortMessage),
    Empty,
    Id(String),
}
pub struct Pdu {
    pub command: Command,
    pub response: bool,
    pub status: u32,
    pub sequence: u32,
    pub body: Body,
}
fn ascii(v: &str, max: usize) -> bool {
    v.len() <= max && v.bytes().all(|b| b.is_ascii_graphic())
}
fn address(v: &str) -> bool {
    !v.is_empty() && v.len() <= 20 && v.bytes().all(|b| b.is_ascii_digit())
}
fn cstr(out: &mut Vec<u8>, v: &str, max: usize) -> Result<(), Error> {
    if !ascii(v, max) {
        return Err(Error::Field);
    }
    out.extend_from_slice(v.as_bytes());
    out.push(0);
    Ok(())
}
struct Cursor<'a> {
    data: &'a [u8],
}
impl<'a> Cursor<'a> {
    fn byte(&mut self) -> Result<u8, Error> {
        let (&b, rest) = self.data.split_first().ok_or(Error::Truncated)?;
        self.data = rest;
        Ok(b)
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.data.len() {
            return Err(Error::Truncated);
        }
        let (x, r) = self.data.split_at(n);
        self.data = r;
        Ok(x)
    }
    fn cstr(&mut self, max: usize) -> Result<&'a str, Error> {
        let n = self
            .data
            .iter()
            .position(|b| *b == 0)
            .ok_or(Error::Truncated)?;
        if n > max {
            return Err(Error::Field);
        }
        let v = self.bytes(n + 1)?;
        let str = std::str::from_utf8(&v[..n]).map_err(|_| Error::Field)?;
        if !ascii(str, max) {
            return Err(Error::Field);
        }
        Ok(str)
    }
    fn exact(&mut self, expected: u8) -> Result<(), Error> {
        if self.byte()? != expected {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
    fn empty(&mut self, max: usize) -> Result<(), Error> {
        if !self.cstr(max)?.is_empty() {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
    fn end(&self) -> Result<(), Error> {
        if !self.data.is_empty() {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
}
pub fn validate_message(m: &ShortMessage) -> Result<(), Error> {
    if !address(&m.source)
        || !address(&m.destination)
        || m.payload.is_empty()
        || m.payload.len() > 254
        || !matches!(m.data_coding, 0 | 4 | 8)
        || m.data_coding == 8 && m.payload.len() % 2 != 0
    {
        return Err(Error::Field);
    }
    Ok(())
}
fn encode_message(m: &ShortMessage, out: &mut Vec<u8>) -> Result<(), Error> {
    validate_message(m)?;
    out.push(0);
    out.extend_from_slice(&[1, 1]);
    cstr(out, &m.source, 20)?;
    out.extend_from_slice(&[1, 1]);
    cstr(out, &m.destination, 20)?;
    // esm_class, protocol_id, priority, schedule(NULL), validity(NULL),
    // registered_delivery, replace_if_present, data_coding, sm_default_msg_id.
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, m.data_coding, 0, m.payload.len() as u8]);
    out.extend_from_slice(&m.payload);
    Ok(())
}
fn decode_message(c: &mut Cursor<'_>) -> Result<ShortMessage, Error> {
    c.empty(5)?;
    c.exact(1)?;
    c.exact(1)?;
    let source = c.cstr(20)?.into();
    c.exact(1)?;
    c.exact(1)?;
    let destination = c.cstr(20)?.into();
    for _ in 0..3 {
        c.exact(0)?;
    }
    c.empty(16)?;
    c.empty(16)?;
    c.exact(0)?;
    c.exact(0)?;
    let data_coding = c.byte()?;
    c.exact(0)?;
    let n = c.byte()? as usize;
    let m = ShortMessage {
        source,
        destination,
        data_coding,
        payload: c.bytes(n)?.to_vec(),
    };
    validate_message(&m)?;
    Ok(m)
}
impl Pdu {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        if !(1..=0x7fff_ffff).contains(&self.sequence) || !self.response && self.status != 0 {
            return Err(Error::Status);
        }
        let mut out = Zeroizing::new(vec![0; 16]);
        if self.response {
            if self.status != OK {
                if !matches!(self.body, Body::Empty) {
                    return Err(Error::Status);
                }
            } else {
                match (self.command, &self.body) {
                    (Command::BindTransceiver | Command::SubmitSm, Body::Id(id))
                        if !id.is_empty() =>
                    {
                        cstr(
                            &mut out,
                            id,
                            if self.command == Command::BindTransceiver {
                                15
                            } else {
                                64
                            },
                        )?
                    }
                    (Command::DeliverSm, Body::Id(id)) if id.is_empty() => out.push(0),
                    (Command::EnquireLink | Command::Unbind, Body::Empty) => {}
                    _ => return Err(Error::Field),
                }
            }
        } else {
            match (self.command, &self.body) {
                (Command::BindTransceiver, Body::Bind(c)) => {
                    if c.system_id.is_empty() || c.password.is_empty() {
                        return Err(Error::Field);
                    }
                    cstr(&mut out, &c.system_id, 15)?;
                    cstr(&mut out, &c.password, 8)?;
                    out.extend_from_slice(&[0, 0x34, 0, 0, 0]);
                }
                (Command::SubmitSm, Body::Submit(m)) | (Command::DeliverSm, Body::Deliver(m)) => {
                    encode_message(m, &mut out)?
                }
                (Command::EnquireLink | Command::Unbind, Body::Empty) => {}
                _ => return Err(Error::Command),
            }
        }
        if out.len() > MAX_PDU {
            return Err(Error::Length);
        }
        let n = out.len() as u32;
        out[..4].copy_from_slice(&n.to_be_bytes());
        let cmd = self.command as u32 | if self.response { RESPONSE } else { 0 };
        out[4..8].copy_from_slice(&cmd.to_be_bytes());
        out[8..12].copy_from_slice(&self.status.to_be_bytes());
        out[12..16].copy_from_slice(&self.sequence.to_be_bytes());
        Ok(out)
    }
    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        if !(16..=MAX_PDU).contains(&wire.len()) {
            return Err(Error::Length);
        }
        let u = |i: usize| u32::from_be_bytes(wire[i..i + 4].try_into().unwrap());
        if u(0) as usize != wire.len() {
            return Err(Error::Length);
        }
        let (command, response) = Command::parse(u(4))?;
        let status = u(8);
        let sequence = u(12);
        if !(1..=0x7fff_ffff).contains(&sequence) {
            return Err(Error::Sequence);
        }
        if !response && status != 0 {
            return Err(Error::Status);
        }
        let mut c = Cursor { data: &wire[16..] };
        let body = if response {
            if status != 0 {
                Body::Empty
            } else {
                match command {
                    Command::BindTransceiver | Command::SubmitSm => {
                        let id = c.cstr(if command == Command::BindTransceiver {
                            15
                        } else {
                            64
                        })?;
                        if id.is_empty() {
                            return Err(Error::Field);
                        }
                        Body::Id(id.into())
                    }
                    Command::DeliverSm => {
                        c.empty(64)?;
                        Body::Id(String::new())
                    }
                    _ => Body::Empty,
                }
            }
        } else {
            match command {
                Command::BindTransceiver => {
                    let system_id = c.cstr(15)?.into();
                    let password = Zeroizing::new(c.cstr(8)?.to_owned());
                    if !ascii(&password, 8) || password.is_empty() || String::is_empty(&system_id) {
                        return Err(Error::Field);
                    }
                    c.empty(12)?;
                    c.exact(0x34)?;
                    c.exact(0)?;
                    c.exact(0)?;
                    c.empty(40)?;
                    Body::Bind(Credentials {
                        system_id,
                        password,
                    })
                }
                Command::SubmitSm => Body::Submit(decode_message(&mut c)?),
                Command::DeliverSm => Body::Deliver(decode_message(&mut c)?),
                _ => Body::Empty,
            }
        };
        c.end()?;
        Ok(Self {
            command,
            response,
            status,
            sequence,
            body,
        })
    }
    pub fn request(command: Command, sequence: u32, body: Body) -> Self {
        Self {
            command,
            response: false,
            status: OK,
            sequence,
            body,
        }
    }
    pub fn reply(&self, status: u32, body: Body) -> Self {
        Self {
            command: self.command,
            response: true,
            status,
            sequence: self.sequence,
            body,
        }
    }
}
pub async fn bind_loopback(local: SocketAddrV4) -> Result<TcpListener, Error> {
    if *local.ip() != Ipv4Addr::LOCALHOST {
        return Err(Error::Peer);
    }
    Ok(TcpListener::bind(local).await?)
}
/// Exact framed read; prefix is bounded before allocation. Password bytes are
/// zeroized on drop. No PDU or credential Debug output.
pub async fn read_pdu(s: &mut TcpStream) -> Result<Option<Pdu>, Error> {
    timeout(DEADLINE, async {
        let mut prefix = [0; 4];
        if s.read(&mut prefix[..1]).await? == 0 {
            return Ok(None);
        }
        s.read_exact(&mut prefix[1..]).await?;
        let n = u32::from_be_bytes(prefix) as usize;
        if !(16..=MAX_PDU).contains(&n) {
            return Err(Error::Length);
        }
        let mut wire = Zeroizing::new(vec![0; n]);
        wire[..4].copy_from_slice(&prefix);
        s.read_exact(&mut wire[4..]).await?;
        Ok(Some(Pdu::decode(&wire)?))
    })
    .await
    .map_err(|_| Error::Timeout)?
}
pub async fn write_pdu(s: &mut TcpStream, pdu: &Pdu) -> Result<(), Error> {
    timeout(DEADLINE, s.write_all(&pdu.encode()?))
        .await
        .map_err(|_| Error::Timeout)??;
    Ok(())
}
pub struct Policy {
    pub system_id: String,
    pub password: Zeroizing<String>,
    pub allowed_source: String,
    pub allowed_destination: String,
    pub smsc_id: String,
}
/// In-process synthetic SMSC one-peer profile; an accepted submission is not
/// a carrier delivery. An independently configured mobile-originated fixture
/// may be delivered once over the bound transceiver connection.
pub fn validate_policy(policy: &Policy, delivery: Option<&ShortMessage>) -> Result<(), Error> {
    if !ascii(&policy.system_id, 15)
        || policy.system_id.is_empty()
        || !ascii(&policy.password, 8)
        || policy.password.is_empty()
        || !ascii(&policy.smsc_id, 15)
        || policy.smsc_id.is_empty()
        || !address(&policy.allowed_source)
        || !address(&policy.allowed_destination)
    {
        return Err(Error::Field);
    }
    if let Some(m) = delivery {
        validate_message(m)?;
        if m.source != policy.allowed_destination || m.destination != policy.allowed_source {
            return Err(Error::Field);
        }
    }
    Ok(())
}
pub async fn serve_one(
    listener: TcpListener,
    policy: &Policy,
    delivery: Option<ShortMessage>,
) -> Result<usize, Error> {
    serve_next(&listener, policy, delivery).await
}
/// Serve another independent transceiver on the same configured listener.
pub async fn serve_next(
    listener: &TcpListener,
    policy: &Policy,
    delivery: Option<ShortMessage>,
) -> Result<usize, Error> {
    serve_next_with_sink(
        listener,
        policy,
        delivery,
        "local-session",
        &mut LocalSink(0),
    )
    .await
}
/// Trusted submission persistence adapter. A stable session reference is
/// supplied by the application, not the SMPP wire; sequence is scoped to it.
#[allow(async_fn_in_trait)]
pub trait SubmissionSink {
    async fn submit(
        &mut self,
        account: &str,
        session_reference: &str,
        sequence: u32,
        message: &ShortMessage,
    ) -> Result<String, Error>;
}
struct LocalSink(usize);
impl SubmissionSink for LocalSink {
    async fn submit(
        &mut self,
        _: &str,
        _: &str,
        _: u32,
        _: &ShortMessage,
    ) -> Result<String, Error> {
        self.0 += 1;
        Ok(format!("local-{}", self.0))
    }
}
/// A successful submit_sm_resp is written only after the trusted backend
/// returns an accepted durable ID. Out of band session correlation is required.
pub async fn serve_next_with_sink<S: SubmissionSink>(
    listener: &TcpListener,
    policy: &Policy,
    delivery: Option<ShortMessage>,
    session_reference: &str,
    sink: &mut S,
) -> Result<usize, Error> {
    if session_reference.is_empty() || !ascii(session_reference, 128) {
        return Err(Error::Field);
    }
    validate_policy(policy, delivery.as_ref())?;
    if listener.local_addr()?.ip() != Ipv4Addr::LOCALHOST {
        return Err(Error::Peer);
    }
    let (mut s, peer) = timeout(DEADLINE, listener.accept())
        .await
        .map_err(|_| Error::Timeout)??;
    if peer.ip() != Ipv4Addr::LOCALHOST {
        return Err(Error::Peer);
    }
    let bind = read_pdu(&mut s).await?.ok_or(Error::State)?;
    if bind.response || bind.command != Command::BindTransceiver {
        write_pdu(&mut s, &bind.reply(INVALID_BIND_STATE, Body::Empty)).await?;
        return Err(Error::State);
    }
    let Body::Bind(c) = &bind.body else {
        return Err(Error::Auth);
    };
    if c.system_id != policy.system_id
        || !bool::from(c.password.as_bytes().ct_eq(policy.password.as_bytes()))
    {
        write_pdu(&mut s, &bind.reply(BIND_FAILED, Body::Empty)).await?;
        return Err(Error::Auth);
    }
    write_pdu(&mut s, &bind.reply(OK, Body::Id(policy.smsc_id.clone()))).await?;
    let mut accepted = 0usize;
    let mut queued = delivery;
    let mut last = bind.sequence;
    for _ in 0..MAX_REQUESTS {
        let Some(p) = read_pdu(&mut s).await? else {
            return Ok(accepted);
        };
        if p.response || p.sequence <= last {
            return Err(Error::Sequence);
        }
        last = p.sequence;
        match &p.body {
            Body::Submit(m) if p.command == Command::SubmitSm => {
                let status = if m.source != policy.allowed_source {
                    INVALID_SOURCE
                } else if m.destination != policy.allowed_destination {
                    INVALID_DESTINATION
                } else {
                    OK
                };
                if status != OK {
                    write_pdu(&mut s, &p.reply(status, Body::Empty)).await?;
                    continue;
                }
                let message_id = match sink
                    .submit(&policy.system_id, session_reference, p.sequence, m)
                    .await
                {
                    Ok(id) if !id.is_empty() && ascii(&id, 64) => id,
                    _ => {
                        write_pdu(&mut s, &p.reply(SYSTEM_ERROR, Body::Empty)).await?;
                        continue;
                    }
                };
                accepted += 1;
                write_pdu(&mut s, &p.reply(OK, Body::Id(message_id))).await?;
                if let Some(mo) = queued.take() {
                    let d = Pdu::request(Command::DeliverSm, 0x7000_0001, Body::Deliver(mo));
                    write_pdu(&mut s, &d).await?;
                    let answer = read_pdu(&mut s).await?.ok_or(Error::Mismatch)?;
                    if !answer.response
                        || answer.command != Command::DeliverSm
                        || answer.sequence != d.sequence
                        || answer.status != OK
                    {
                        return Err(Error::Mismatch);
                    }
                }
            }
            Body::Empty if p.command == Command::EnquireLink => {
                write_pdu(&mut s, &p.reply(OK, Body::Empty)).await?
            }
            Body::Empty if p.command == Command::Unbind => {
                write_pdu(&mut s, &p.reply(OK, Body::Empty)).await?;
                return Ok(accepted);
            }
            _ => {
                write_pdu(&mut s, &p.reply(INVALID_BIND_STATE, Body::Empty)).await?;
                return Err(Error::State);
            }
        }
    }
    Ok(accepted)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn creds(password: &str) -> Body {
        Body::Bind(Credentials {
            system_id: "esme".into(),
            password: Zeroizing::new(password.into()),
        })
    }
    fn message() -> ShortMessage {
        ShortMessage {
            source: "0010001".into(),
            destination: "0010002".into(),
            data_coding: 4,
            payload: vec![1, 2, 3, 4],
        }
    }
    fn policy() -> Policy {
        Policy {
            system_id: "esme".into(),
            password: Zeroizing::new("test123".into()),
            allowed_source: "0010001".into(),
            allowed_destination: "0010002".into(),
            smsc_id: "icell".into(),
        }
    }
    #[test]
    fn independent_wire_bind_and_enquire() {
        let wire = [
            0, 0, 0, 34, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 1, b'e', b's', b'm', b'e', 0, b't', b'e',
            b's', b't', b'1', b'2', b'3', 0, 0, 0x34, 0, 0, 0,
        ];
        // Header length is total byte count, including the 16-octet header.
        let mut v = wire.to_vec();
        let len = v.len() as u32;
        v[..4].copy_from_slice(&len.to_be_bytes());
        let p = Pdu::decode(&v).unwrap();
        assert_eq!(p.command, Command::BindTransceiver);
        assert_eq!(&*p.encode().unwrap(), &v);
        let e = [0, 0, 0, 16, 0, 0, 0, 21, 0, 0, 0, 0, 0, 0, 0, 3];
        let p = Pdu::decode(&e).unwrap();
        assert_eq!(p.command, Command::EnquireLink);
        assert_eq!(&*p.encode().unwrap(), &e);
    }
    #[test]
    fn submit_bounded_and_malformed_fields() {
        let p = Pdu::request(Command::SubmitSm, 2, Body::Submit(message()));
        let wire = p.encode().unwrap();
        let decoded = Pdu::decode(&wire).unwrap();
        assert!(matches!(decoded.body,Body::Submit(m) if m==message()));
        for i in 0..wire.len() {
            assert!(Pdu::decode(&wire[..i]).is_err());
        }
        let mut bad = wire.to_vec();
        bad[11] = 1;
        assert!(matches!(Pdu::decode(&bad), Err(Error::Status)));
        let mut huge = message();
        huge.payload = vec![0; 255];
        assert!(Pdu::request(Command::SubmitSm, 2, Body::Submit(huge))
            .encode()
            .is_err());
        let mut odd = message();
        odd.data_coding = 8;
        odd.payload.push(0);
        assert!(Pdu::request(Command::SubmitSm, 2, Body::Submit(odd))
            .encode()
            .is_err());
        let mut bad = wire.to_vec();
        bad.push(0);
        let len = bad.len() as u32;
        bad[..4].copy_from_slice(&len.to_be_bytes());
        assert!(matches!(Pdu::decode(&bad), Err(Error::Unsupported)));
    }
    async fn response(s: &mut TcpStream, cmd: Command, sequence: u32, status: u32) -> Pdu {
        let r = read_pdu(s).await.unwrap().unwrap();
        assert!(r.response);
        assert_eq!(r.command, cmd);
        assert_eq!(r.sequence, sequence);
        assert_eq!(r.status, status);
        r
    }
    #[tokio::test(flavor = "current_thread")]
    async fn actual_tcp_bind_submit_deliver_enquire_unbind() {
        let socket = bind_loopback(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = socket.local_addr().unwrap();
        let p = policy();
        let mut mo = message();
        std::mem::swap(&mut mo.source, &mut mo.destination);
        mo.payload = vec![9, 8, 7];
        let expected = mo.clone();
        let server = serve_one(socket, &p, Some(mo));
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let bind = Pdu::request(Command::BindTransceiver, 1, creds("test123"))
                .encode()
                .unwrap();
            s.write_all(&bind[..2]).await.unwrap();
            tokio::task::yield_now().await;
            s.write_all(&bind[2..]).await.unwrap();
            response(&mut s, Command::BindTransceiver, 1, OK).await;
            let mut wrong = message();
            wrong.destination = "0019999".into();
            write_pdu(
                &mut s,
                &Pdu::request(Command::SubmitSm, 2, Body::Submit(wrong)),
            )
            .await
            .unwrap();
            response(&mut s, Command::SubmitSm, 2, INVALID_DESTINATION).await;
            write_pdu(
                &mut s,
                &Pdu::request(Command::SubmitSm, 3, Body::Submit(message())),
            )
            .await
            .unwrap();
            let accepted = response(&mut s, Command::SubmitSm, 3, OK).await;
            assert!(matches!(accepted.body,Body::Id(ref id) if id=="local-1"));
            let delivered = read_pdu(&mut s).await.unwrap().unwrap();
            assert!(!delivered.response);
            assert_eq!(delivered.command, Command::DeliverSm);
            assert!(matches!(&delivered.body,Body::Deliver(m) if m==&expected));
            write_pdu(&mut s, &delivered.reply(OK, Body::Id(String::new())))
                .await
                .unwrap();
            let q = Pdu::request(Command::EnquireLink, 4, Body::Empty)
                .encode()
                .unwrap();
            let u = Pdu::request(Command::Unbind, 5, Body::Empty)
                .encode()
                .unwrap();
            let mut combined = q.to_vec();
            combined.extend_from_slice(&u);
            s.write_all(&combined).await.unwrap();
            response(&mut s, Command::EnquireLink, 4, OK).await;
            response(&mut s, Command::Unbind, 5, OK).await;
        };
        let (result, ()) = tokio::join!(server, client);
        assert_eq!(result.unwrap(), 1);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn wrong_credentials_and_prebind_submit_denied() {
        for before in [false, true] {
            let socket = bind_loopback(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let addr = socket.local_addr().unwrap();
            let p = policy();
            let server = serve_one(socket, &p, None);
            let client = async {
                let mut s = TcpStream::connect(addr).await.unwrap();
                if before {
                    write_pdu(
                        &mut s,
                        &Pdu::request(Command::SubmitSm, 1, Body::Submit(message())),
                    )
                    .await
                    .unwrap();
                    response(&mut s, Command::SubmitSm, 1, INVALID_BIND_STATE).await;
                } else {
                    write_pdu(
                        &mut s,
                        &Pdu::request(Command::BindTransceiver, 1, creds("wrong")),
                    )
                    .await
                    .unwrap();
                    response(&mut s, Command::BindTransceiver, 1, BIND_FAILED).await;
                }
            };
            let (result, ()) = tokio::join!(server, client);
            assert!(result.is_err());
        }
    }
    #[tokio::test(flavor = "current_thread")]
    async fn rejects_oversize_stream_prefix() {
        let listener = bind_loopback(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = async {
            let (mut s, _) = listener.accept().await.unwrap();
            assert!(matches!(read_pdu(&mut s).await, Err(Error::Length)));
        };
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(&0xffff_ffffu32.to_be_bytes()).await.unwrap();
        };
        tokio::join!(server, client);
    }
}
