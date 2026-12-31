//! Bounded 5GS SMS over NAS, MO SMS-SUBMIT only. All users and destinations
//! supplied by an explicitly trusted registration policy, no carrier access.
#![forbid(unsafe_code)]
use icell_nas_security::NasSecurity;
use icell_smpp::ShortMessage;
use icell_smsc::Repository;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Wire,
    Unsupported,
    Scope,
    State,
    Security,
    Conflict,
    Queue,
}
pub type Result<T> = std::result::Result<T, Error>;
const MAX_CP: usize = 260;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Uplink,
    Downlink,
}
#[derive(Clone, PartialEq, Eq)]
pub enum Cp {
    Data { ti: u8, rp: Vec<u8> },
    Ack { ti: u8 },
    Error { ti: u8, cause: u8 },
}
fn unwrap_lv(rest: &mut &[u8]) -> Result<Vec<u8>> {
    let (len, tail) = rest.split_first().ok_or(Error::Wire)?;
    let (v, r) = tail.split_at_checked(*len as usize).ok_or(Error::Wire)?;
    *rest = r;
    Ok(v.to_vec())
}
impl Cp {
    pub fn decode(dir: Direction, packet: &[u8]) -> Result<Self> {
        if packet.len() < 8
            || packet.len() > MAX_CP + 6
            || packet[..2] != [0x7e, 0]
            || packet[2] != if dir == Direction::Uplink { 0x67 } else { 0x68 }
            || packet[3] != 2
        {
            return Err(Error::Wire);
        }
        let n = u16::from_be_bytes([packet[4], packet[5]]) as usize;
        if packet.len() != 6 + n || n < 2 {
            return Err(Error::Wire);
        }
        let cp = &packet[6..];
        let ti = cp[0] >> 4 & 7;
        let flag = if dir == Direction::Uplink { 0 } else { 0x80 };
        if cp[0] & 0x8f != flag | 9 || ti == 7 {
            return Err(Error::Unsupported);
        }
        match cp[1] {
            1 => {
                let mut rest = &cp[2..];
                let rp = unwrap_lv(&mut rest)?;
                if rp.len() < 2 || !rest.is_empty() {
                    return Err(Error::Wire);
                }
                Ok(Self::Data { ti, rp })
            }
            4 if cp.len() == 2 => Ok(Self::Ack { ti }),
            0x10 if cp.len() == 3 && cp[2] != 0 => Ok(Self::Error { ti, cause: cp[2] }),
            _ => Err(Error::Unsupported),
        }
    }
    pub fn encode(&self, dir: Direction) -> Result<Vec<u8>> {
        let ti = match self {
            Self::Data { ti, .. } | Self::Ack { ti } | Self::Error { ti, .. } => *ti,
        };
        if ti > 6 {
            return Err(Error::Unsupported);
        }
        let mut cp = vec![(ti << 4) | 9 | if dir == Direction::Downlink { 0x80 } else { 0 }];
        match self {
            Self::Data { rp, .. } => {
                if !(2..=255).contains(&rp.len()) {
                    return Err(Error::Wire);
                }
                cp.extend([1, rp.len() as u8]);
                cp.extend(rp);
            }
            Self::Ack { .. } => cp.push(4),
            Self::Error { cause, .. } => {
                if *cause == 0 {
                    return Err(Error::Wire);
                }
                cp.extend([0x10, *cause]);
            }
        }
        let mut out = vec![
            0x7e,
            0,
            if dir == Direction::Uplink { 0x67 } else { 0x68 },
            2,
        ];
        out.extend((cp.len() as u16).to_be_bytes());
        out.extend(cp);
        Ok(out)
    }
}
fn dialing(d: &str) -> bool {
    (5..=20).contains(&d.len()) && d.starts_with("001") && d.bytes().all(|b| b.is_ascii_digit())
}
fn bcd(toa: u8, b: &[u8], digits: Option<usize>) -> Result<String> {
    if toa != 0x81 || b.is_empty() || b.len() > 10 {
        return Err(Error::Unsupported);
    }
    let mut out = String::new();
    for (i, x) in b.iter().enumerate() {
        for (j, digit) in [x & 15, x >> 4].into_iter().enumerate() {
            if digit == 15 && i == b.len() - 1 && j == 1 {
                break;
            }
            if digit > 9 {
                return Err(Error::Wire);
            }
            out.push((b'0' + digit) as char);
        }
    }
    if digits.is_some_and(|n| n != out.len()) || !dialing(&out) {
        return Err(Error::Scope);
    }
    Ok(out)
}
#[derive(Clone, PartialEq, Eq)]
pub struct Submit {
    pub rp_ref: u8,
    pub tp_ref: u8,
    pub smsc: String,
    pub destination: String,
    pub ucs2: Vec<u8>,
}
impl Submit {
    pub fn decode_rp(rp: &[u8]) -> Result<Self> {
        if rp.len() < 5 || rp.len() > 255 || rp[0] != 0 {
            return Err(Error::Unsupported);
        }
        let rp_ref = rp[1];
        let mut tail = &rp[2..];
        if !unwrap_lv(&mut tail)?.is_empty() {
            return Err(Error::Scope);
        } // no user originator spoof
        let da = unwrap_lv(&mut tail)?;
        let (toa, addr) = da.split_first().ok_or(Error::Wire)?;
        let smsc = bcd(*toa, addr, None)?;
        let tp = unwrap_lv(&mut tail)?;
        if !tail.is_empty() {
            return Err(Error::Wire);
        }
        if tp.len() < 8 || tp[0] != 1 {
            return Err(Error::Unsupported);
        } // SUBMIT, no VP, SRR, UDHI
        let tp_ref = tp[1];
        let digits = tp[2] as usize;
        if !(5..=20).contains(&digits) {
            return Err(Error::Scope);
        }
        let end = 4 + digits.div_ceil(2);
        if tp.len() < end + 3 {
            return Err(Error::Wire);
        }
        let destination = bcd(tp[3], &tp[4..end], Some(digits))?;
        if tp[end..end + 2] != [0, 8] {
            return Err(Error::Unsupported);
        } // PID=0 UCS2 DCS
        let udl = tp[end + 2] as usize;
        if udl == 0 || udl > 140 || udl % 2 != 0 || tp.len() != end + 3 + udl {
            return Err(Error::Wire);
        }
        let ucs2 = tp[end + 3..].to_vec();
        if ucs2
            .chunks_exact(2)
            .any(|b| (0xd800..=0xdfff).contains(&u16::from_be_bytes([b[0], b[1]])))
        {
            return Err(Error::Unsupported);
        }
        Ok(Self {
            rp_ref,
            tp_ref,
            smsc,
            destination,
            ucs2,
        })
    }
}
#[derive(Clone)]
pub struct Scope {
    account: String,
    registration: String,
    source: String,
    smsc: String,
    destination: String,
}
fn atom(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
impl Scope {
    /// Only call after authenticated AMF registration and SMS authorization.
    pub fn new(
        account: String,
        registration: String,
        source: String,
        smsc: String,
        destination: String,
    ) -> Result<Self> {
        if !atom(&account, 15)
            || !atom(&registration, 48)
            || !dialing(&source)
            || !dialing(&smsc)
            || !dialing(&destination)
            || source == destination
        {
            return Err(Error::Scope);
        }
        Ok(Self {
            account,
            registration,
            source,
            smsc,
            destination,
        })
    }
    fn reference(&self, procedure: &str) -> Result<String> {
        if !atom(procedure, 64) {
            return Err(Error::Scope);
        }
        Ok(format!("nas:{}:{}", self.registration, procedure))
    }
}
#[derive(Clone)]
struct Pending {
    procedure: String,
    ti: u8,
    rp: Vec<u8>,
    id: i64,
    complete: bool,
}
pub struct Reply {
    pub queue_id: i64,
    pub protected: Vec<Vec<u8>>,
    pub complete: bool,
}
pub struct Smsf {
    scope: Scope,
    pending: Option<Pending>,
}
impl Smsf {
    pub fn new(scope: Scope) -> Self {
        Self {
            scope,
            pending: None,
        }
    }
    /// AMF owns the already-authenticated NAS security context and its counters.
    /// Stable procedure ID is supplied independently by trusted AMF, not UE.
    /// No CP/RP success acknowledgement is emitted before queue commit.
    pub async fn receive(
        &mut self,
        nas: &mut NasSecurity,
        repo: &mut Repository,
        procedure: &str,
        packet: &[u8],
    ) -> Result<Reply> {
        let reference = self.scope.reference(procedure)?;
        let plain = nas.unprotect(packet).map_err(|_| Error::Security)?;
        match Cp::decode(Direction::Uplink, &plain)? {
            Cp::Data { ti, rp } => {
                if let Some(p) = &self.pending {
                    if p.procedure == procedure {
                        if p.ti != ti || p.rp != rp {
                            return Err(Error::Conflict);
                        }
                    } else if !p.complete {
                        return Err(Error::State);
                    }
                }
                let m = Submit::decode_rp(&rp)?;
                if m.smsc != self.scope.smsc || m.destination != self.scope.destination {
                    return Err(Error::Scope);
                }
                let msg = ShortMessage {
                    source: self.scope.source.clone(),
                    destination: m.destination,
                    data_coding: 8,
                    payload: m.ucs2,
                };
                let id = repo
                    .enqueue_with_context(&self.scope.account, &reference, &msg, Some(&plain))
                    .await
                    .map_err(|e| match e {
                        icell_smsc::Error::Conflict => Error::Conflict,
                        _ => Error::Queue,
                    })?;
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.procedure == procedure && p.id != id)
                {
                    return Err(Error::Conflict);
                }
                let ack = Cp::Ack { ti }.encode(Direction::Downlink)?;
                let rp_ack = Cp::Data {
                    ti,
                    rp: vec![3, m.rp_ref],
                }
                .encode(Direction::Downlink)?;
                let protected = vec![
                    nas.protect(&ack).map_err(|_| Error::Security)?,
                    nas.protect(&rp_ack).map_err(|_| Error::Security)?,
                ];
                self.pending = Some(Pending {
                    procedure: procedure.into(),
                    ti,
                    rp,
                    id,
                    complete: false,
                });
                Ok(Reply {
                    queue_id: id,
                    protected,
                    complete: false,
                })
            }
            Cp::Ack { ti } => {
                let p = self.pending.as_mut().ok_or(Error::State)?;
                if p.procedure != procedure || p.ti != ti {
                    return Err(Error::Scope);
                }
                p.complete = true;
                Ok(Reply {
                    queue_id: p.id,
                    protected: vec![],
                    complete: true,
                })
            }
            Cp::Error { ti, .. } => {
                let p = self.pending.as_mut().ok_or(Error::State)?;
                if p.procedure != procedure || p.ti != ti {
                    return Err(Error::Scope);
                }
                // A CP error is not evidence of handset delivery or a failed queue.
                p.complete = true;
                Err(Error::State)
            }
        }
    }
}
