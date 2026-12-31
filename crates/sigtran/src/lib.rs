//! RFC4666 bounded single-context M3UA, plus a private synthetic SCCP UDT
//! echo service. Deliberately no global title, TCAP/MAP, or carrier traffic.
#![forbid(unsafe_code)]
use std::fmt;
const MAX: usize = 1024;
const RC: u16 = 0x0006;
const TRAFFIC: u16 = 0x000b;
const PROTO: u16 = 0x0210;
const SSN: u8 = 0xfd;
const PING: &[u8] = b"ICELL-LAB-PING";
const PONG: &[u8] = b"ICELL-LAB-PONG";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Wire,
    Unsupported,
    Scope,
    State,
    Stream,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    Ping,
    Pong,
}
impl Body {
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::Ping => PING,
            Self::Pong => PONG,
        }
    }
    fn parse(b: &[u8]) -> Result<Self> {
        if b == PING {
            Ok(Self::Ping)
        } else if b == PONG {
            Ok(Self::Pong)
        } else {
            Err(Error::Unsupported)
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Udt {
    pub called: u16,
    pub calling: u16,
    pub body: Body,
}
fn pc(p: u16) -> Result<u16> {
    if (1..=0x3fff).contains(&p) {
        Ok(p)
    } else {
        Err(Error::Scope)
    }
}
impl Udt {
    pub fn encode(self) -> Result<Vec<u8>> {
        let a = pc(self.called)?.to_le_bytes();
        let b = pc(self.calling)?.to_le_bytes();
        let mut out = vec![
            0x09,
            0,
            3,
            7,
            11,
            4,
            0x43,
            a[0],
            a[1],
            SSN,
            4,
            0x43,
            b[0],
            b[1],
            SSN,
            self.body.bytes().len() as u8,
        ];
        out.extend(self.body.bytes());
        Ok(out)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 16
            || b[..7] != [9, 0, 3, 7, 11, 4, 0x43]
            || b[9] != SSN
            || b[10..12] != [4, 0x43]
            || b[14] != SSN
            || b.len() != 16 + usize::from(b[15])
        {
            return Err(Error::Wire);
        }
        Ok(Self {
            called: pc(u16::from_le_bytes([b[7], b[8]]))?,
            calling: pc(u16::from_le_bytes([b[12], b[13]]))?,
            body: Body::parse(&b[16..])?,
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message {
    Up,
    UpAck,
    Active { context: u32 },
    ActiveAck { context: u32 },
    Data { context: u32, sls: u8, udt: Udt },
}
fn num(b: &[u8]) -> Result<u32> {
    Ok(u32::from_be_bytes(b.try_into().map_err(|_| Error::Wire)?))
}
fn tlv(out: &mut Vec<u8>, tag: u16, value: &[u8]) {
    out.extend(tag.to_be_bytes());
    out.extend(((4 + value.len()) as u16).to_be_bytes());
    out.extend(value);
    out.resize((out.len() + 3) & !3, 0);
}
fn param<'a>(rest: &mut &'a [u8]) -> Result<(u16, &'a [u8])> {
    if rest.len() < 4 {
        return Err(Error::Wire);
    }
    let tag = u16::from_be_bytes([rest[0], rest[1]]);
    let n = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
    let padded = (n + 3) & !3;
    if n < 4 || padded > rest.len() || rest[n..padded].iter().any(|x| *x != 0) {
        return Err(Error::Wire);
    }
    let value = &rest[4..n];
    *rest = &rest[padded..];
    Ok((tag, value))
}
fn context(v: u32) -> Result<u32> {
    if v == 0 { Err(Error::Scope) } else { Ok(v) }
}
impl Message {
    pub fn encode(self) -> Result<Vec<u8>> {
        let mut b = vec![1, 0, 0, 0, 0, 0, 0, 0];
        let (class, typ) = match self {
            Self::Up => (3, 1),
            Self::UpAck => (3, 4),
            Self::Active { context: c } | Self::ActiveAck { context: c } => {
                tlv(&mut b, TRAFFIC, &1u32.to_be_bytes());
                tlv(&mut b, RC, &context(c)?.to_be_bytes());
                (
                    4,
                    if matches!(self, Self::Active { .. }) {
                        1
                    } else {
                        3
                    },
                )
            }
            Self::Data {
                context: c,
                sls,
                udt,
            } => {
                if sls > 15 {
                    return Err(Error::Wire);
                }
                tlv(&mut b, RC, &context(c)?.to_be_bytes());
                let mut p = Vec::new();
                p.extend(u32::from(udt.calling).to_be_bytes());
                p.extend(u32::from(udt.called).to_be_bytes());
                p.extend([3, 2, 0, sls]);
                p.extend(udt.encode()?);
                tlv(&mut b, PROTO, &p);
                (1, 1)
            }
        };
        b[2] = class;
        b[3] = typ;
        let len = b.len() as u32;
        b[4..8].copy_from_slice(&len.to_be_bytes());
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 8
            || b.len() > MAX
            || b[..2] != [1, 0]
            || num(&b[4..8])? as usize != b.len()
            || b.len() % 4 != 0
        {
            return Err(Error::Wire);
        }
        let mut rest = &b[8..];
        match (b[2], b[3]) {
            (3, 1) | (3, 4) if rest.is_empty() => {
                Ok(if b[3] == 1 { Self::Up } else { Self::UpAck })
            }
            (4, 1) | (4, 3) => {
                let mut c = None;
                let mut mode = false;
                while !rest.is_empty() {
                    match param(&mut rest)? {
                        (RC, v) if c.is_none() => c = Some(context(num(v)?)?),
                        (TRAFFIC, v) if !mode && num(v)? == 1 => mode = true,
                        _ => return Err(Error::Unsupported),
                    }
                }
                let context = c.ok_or(Error::Scope)?;
                Ok(if b[3] == 1 {
                    Self::Active { context }
                } else {
                    Self::ActiveAck { context }
                })
            }
            (1, 1) => {
                let mut c = None;
                let mut p = None;
                while !rest.is_empty() {
                    match param(&mut rest)? {
                        (RC, v) if c.is_none() => c = Some(context(num(v)?)?),
                        (PROTO, v) if p.is_none() => p = Some(v),
                        _ => return Err(Error::Unsupported),
                    }
                }
                let p = p.ok_or(Error::Wire)?;
                if p.len() < 12 || p[8..11] != [3, 2, 0] || p[11] > 15 {
                    return Err(Error::Scope);
                }
                let udt = Udt::decode(&p[12..])?;
                if num(&p[..4])? != u32::from(udt.calling)
                    || num(&p[4..8])? != u32::from(udt.called)
                {
                    return Err(Error::Scope);
                }
                Ok(Self::Data {
                    context: c.ok_or(Error::Scope)?,
                    sls: p[11],
                    udt,
                })
            }
            _ => Err(Error::Unsupported),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Down,
    Inactive,
    Active,
}
/// Scope configured explicitly. No dynamic route registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub context: u32,
    pub local_pc: u16,
    pub peer_pc: u16,
}
impl Route {
    pub fn new(context_id: u32, local_pc: u16, peer_pc: u16) -> Result<Self> {
        context(context_id)?;
        pc(local_pc)?;
        pc(peer_pc)?;
        if local_pc == peer_pc {
            return Err(Error::Scope);
        }
        Ok(Self {
            context: context_id,
            local_pc,
            peer_pc,
        })
    }
}
pub struct Gateway {
    route: Route,
    state: State,
}
impl Gateway {
    pub fn new(route: Route) -> Result<Self> {
        Route::new(route.context, route.local_pc, route.peer_pc)?;
        Ok(Self {
            route,
            state: State::Down,
        })
    }
    pub fn state(&self) -> State {
        self.state
    }
    pub fn receive(&mut self, stream: u16, wire: &[u8]) -> Result<Vec<u8>> {
        let msg = Message::decode(wire)?;
        let (reply, next) = match msg {
            Message::Up if stream == 0 => match self.state {
                State::Down | State::Inactive => (Message::UpAck, State::Inactive),
                State::Active => return Err(Error::State),
            },
            Message::Active { context } if stream == 0 => {
                if context != self.route.context {
                    return Err(Error::Scope);
                }
                if self.state == State::Down {
                    return Err(Error::State);
                }
                (Message::ActiveAck { context }, State::Active)
            }
            Message::Data { context, sls, udt } if stream == 1 => {
                if self.state != State::Active {
                    return Err(Error::State);
                }
                if context != self.route.context
                    || udt.called != self.route.local_pc
                    || udt.calling != self.route.peer_pc
                    || udt.body != Body::Ping
                {
                    return Err(Error::Scope);
                }
                (
                    Message::Data {
                        context,
                        sls,
                        udt: Udt {
                            called: udt.calling,
                            calling: udt.called,
                            body: Body::Pong,
                        },
                    },
                    State::Active,
                )
            }
            Message::Up | Message::Active { .. } | Message::Data { .. } => {
                return Err(Error::Stream);
            }
            _ => return Err(Error::Unsupported),
        };
        let out = reply.encode()?;
        self.state = next;
        Ok(out)
    }
}
/// Serves exactly three authorized messages on one loopback SCTP association.
/// The transport rejects non-loopback and non-M3UA PPID.
#[cfg(target_os = "linux")]
pub fn serve_once(listener: &ran_transport::linux::Listener, route: Route) -> std::io::Result<()> {
    let mut peer = listener.accept()?;
    let mut gateway = Gateway::new(route).map_err(std::io::Error::other)?;
    for _ in 0..3 {
        let record = peer.recv()?;
        let reply = gateway
            .receive(record.stream, &record.payload)
            .map_err(std::io::Error::other)?;
        peer.send(record.stream, &reply)?;
    }
    Ok(())
}
