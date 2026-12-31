#![forbid(unsafe_code)]
//! Policy-correlated QER overlay; not a replacement for PFCP base PDR/FAR state.
use icell_pcf_client::{
    AuthorizedPolicy, DefaultPolicy, PolicyBinding, PolicyDelta, VoiceChange, VoicePolicy,
};
use icell_pfcp::Header;
use icell_pfcp_session::{Cause, Interface, ResponseBody, SessionResponse, SessionTable};
use icell_session::Resources;
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
};
const CREATE: u16 = 7;
const UPDATE: u16 = 14;
const REMOVE: u16 = 18;
const ID: u16 = 109;
const GATE: u16 = 25;
const MBR: u16 = 26;
const GBR: u16 = 27;
const QFI: u16 = 124;
const MAX: usize = 512;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Wire,
    Unauthorized,
    UnknownSession,
    InvalidPolicy,
    Conflict,
    Capacity,
    GateClosed,
    RateExceeded,
    WrongQfi,
    WrongFlow,
    Clock,
    Io,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Uplink,
    Downlink,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub ul_kbps: u64,
    pub dl_kbps: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Qer {
    pub id: u32,
    pub qfi: u8,
    pub ul_open: bool,
    pub dl_open: bool,
    pub mbr: Rate,
    pub gbr: Option<Rate>,
}
impl Qer {
    fn valid(&self) -> bool {
        self.id != 0
            && (1..=63).contains(&self.qfi)
            && [self.mbr.ul_kbps, self.mbr.dl_kbps]
                .iter()
                .all(|x| (1..=(1u64 << 40) - 1).contains(x))
            && self.gbr.is_none_or(|g| {
                g.ul_kbps > 0
                    && g.dl_kbps > 0
                    && g.ul_kbps <= self.mbr.ul_kbps
                    && g.dl_kbps <= self.mbr.dl_kbps
            })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Create(Qer),
    Update(Qer),
    Remove(u32),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Modification {
    pub up_seid: u64,
    pub sequence: u32,
    pub operations: Vec<Operation>,
}
fn ie(out: &mut Vec<u8>, typ: u16, value: &[u8]) {
    out.extend(typ.to_be_bytes());
    out.extend((value.len() as u16).to_be_bytes());
    out.extend(value)
}
fn ies(mut b: &[u8]) -> Result<Vec<(u16, &[u8])>, Error> {
    let mut out = Vec::new();
    while !b.is_empty() {
        if b.len() < 4 || out.len() >= 8 {
            return Err(Error::Wire);
        }
        let t = u16::from_be_bytes([b[0], b[1]]);
        let n = u16::from_be_bytes([b[2], b[3]]) as usize;
        let v = b.get(4..4 + n).ok_or(Error::Wire)?;
        out.push((t, v));
        b = &b[4 + n..];
    }
    Ok(out)
}
fn one<'a>(a: &[(u16, &'a [u8])], t: u16) -> Result<&'a [u8], Error> {
    let mut i = a.iter().filter(|(k, _)| *k == t);
    let v = i.next().ok_or(Error::Wire)?.1;
    if i.next().is_some() {
        return Err(Error::Wire);
    }
    Ok(v)
}
fn put_rate(r: Rate) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(&r.ul_kbps.to_be_bytes()[3..]);
    b.extend(&r.dl_kbps.to_be_bytes()[3..]);
    b
}
fn read_rate(b: &[u8]) -> Result<Rate, Error> {
    if b.len() != 10 {
        return Err(Error::Wire);
    }
    let mut ul = [0; 8];
    ul[3..].copy_from_slice(&b[..5]);
    let mut dl = [0; 8];
    dl[3..].copy_from_slice(&b[5..]);
    Ok(Rate {
        ul_kbps: u64::from_be_bytes(ul),
        dl_kbps: u64::from_be_bytes(dl),
    })
}
fn qer_data(q: Qer) -> Result<Vec<u8>, Error> {
    if !q.valid() {
        return Err(Error::InvalidPolicy);
    }
    let mut b = Vec::new();
    ie(&mut b, ID, &q.id.to_be_bytes());
    ie(
        &mut b,
        GATE,
        &[((!q.ul_open as u8) << 2) | (!q.dl_open as u8)],
    );
    ie(&mut b, MBR, &put_rate(q.mbr));
    if let Some(g) = q.gbr {
        ie(&mut b, GBR, &put_rate(g));
    }
    ie(&mut b, QFI, &[q.qfi]);
    Ok(b)
}
fn qer_decode(b: &[u8]) -> Result<Qer, Error> {
    let a = ies(b)?;
    if a.iter()
        .any(|(t, _)| ![ID, GATE, MBR, GBR, QFI].contains(t))
        || !(4..=5).contains(&a.len())
    {
        return Err(Error::Wire);
    }
    let id = u32::from_be_bytes(one(&a, ID)?.try_into().map_err(|_| Error::Wire)?);
    let [gate] = one(&a, GATE)? else {
        return Err(Error::Wire);
    };
    let [qfi] = one(&a, QFI)? else {
        return Err(Error::Wire);
    };
    if gate & 0xf0 != 0 || gate & 3 > 1 || (gate >> 2) & 3 > 1 {
        return Err(Error::Wire);
    }
    let q = Qer {
        id,
        qfi: *qfi,
        ul_open: gate & 4 == 0,
        dl_open: gate & 1 == 0,
        mbr: read_rate(one(&a, MBR)?)?,
        gbr: if a.iter().any(|(t, _)| *t == GBR) {
            Some(read_rate(one(&a, GBR)?)?)
        } else {
            None
        },
    };
    if !q.valid() {
        return Err(Error::InvalidPolicy);
    }
    Ok(q)
}
impl Modification {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.up_seid == 0 || self.operations.is_empty() || self.operations.len() > 2 {
            return Err(Error::Wire);
        }
        let mut body = Vec::new();
        for op in &self.operations {
            match op {
                Operation::Create(q) => ie(&mut body, CREATE, &qer_data(*q)?),
                Operation::Update(q) => ie(&mut body, UPDATE, &qer_data(*q)?),
                Operation::Remove(id) => {
                    if *id == 0 {
                        return Err(Error::Wire);
                    }
                    let mut b = Vec::new();
                    ie(&mut b, ID, &id.to_be_bytes());
                    ie(&mut body, REMOVE, &b);
                }
            }
        }
        Header {
            message_type: 52,
            seid: Some(self.up_seid),
            sequence: self.sequence,
            priority: None,
        }
        .encode(&body)
        .map_err(|_| Error::Wire)
    }
    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        if wire.len() > MAX {
            return Err(Error::Wire);
        }
        let (h, b) = Header::decode(wire).map_err(|_| Error::Wire)?;
        if h.message_type != 52 || h.priority.is_some() || h.seid.unwrap_or(0) == 0 {
            return Err(Error::Wire);
        }
        let mut ops = Vec::new();
        for (t, v) in ies(b)? {
            ops.push(match t {
                CREATE => Operation::Create(qer_decode(v)?),
                UPDATE => Operation::Update(qer_decode(v)?),
                REMOVE => {
                    let a = ies(v)?;
                    if a.len() != 1 {
                        return Err(Error::Wire);
                    }
                    let id = u32::from_be_bytes(one(&a, ID)?.try_into().map_err(|_| Error::Wire)?);
                    if id == 0 {
                        return Err(Error::Wire);
                    }
                    Operation::Remove(id)
                }
                _ => return Err(Error::Wire),
            })
        }
        if ops.is_empty() || ops.len() > 2 {
            return Err(Error::Wire);
        }
        Ok(Self {
            up_seid: h.seid.unwrap(),
            sequence: h.sequence,
            operations: ops,
        })
    }
}
fn kbps(bps: u32) -> u64 {
    u64::from(bps) / 1000
} // floor: never exceed authorized rate
fn default_qer(qfi: u8, d: DefaultPolicy) -> Qer {
    Qer {
        id: 1,
        qfi,
        ul_open: true,
        dl_open: true,
        mbr: Rate {
            ul_kbps: kbps(d.ambr_ul_bps),
            dl_kbps: kbps(d.ambr_dl_bps),
        },
        gbr: None,
    }
}
fn voice_qer(v: &VoicePolicy, qfi: u8) -> Qer {
    Qer {
        id: 2,
        qfi,
        ul_open: true,
        dl_open: true,
        mbr: Rate {
            ul_kbps: kbps(v.mbr_ul_bps),
            dl_kbps: kbps(v.mbr_dl_bps),
        },
        gbr: Some(Rate {
            ul_kbps: kbps(v.gbr_ul_bps),
            dl_kbps: kbps(v.gbr_dl_bps),
        }),
    }
}
#[derive(Clone)]
struct Bucket {
    credit: u128,
    last: u64,
}
impl Bucket {
    fn new() -> Self {
        Self { credit: 0, last: 0 }
    }
    fn allow(&mut self, rate: u64, bytes: usize, now: u64) -> Result<(), Error> {
        if now < self.last {
            return Err(Error::Clock);
        }
        // credit in bit-milliseconds; one-second bounded burst and no fractional loss.
        let bps = u128::from(rate) * 1000;
        let cap = bps * 1000;
        let elapsed = u128::from(now - self.last);
        self.credit = (self.credit + elapsed * bps).min(cap);
        self.last = now;
        let cost = (bytes as u128) * 8 * 1000;
        if cost > self.credit {
            return Err(Error::RateExceeded);
        }
        self.credit -= cost;
        Ok(())
    }
}
#[derive(Clone)]
struct Installed {
    qer: Qer,
    ul: Bucket,
    dl: Bucket,
}
impl Installed {
    fn new(qer: Qer) -> Self {
        Self {
            qer,
            ul: Bucket::new(),
            dl: Bucket::new(),
        }
    }
}
struct Bound {
    binding: PolicyBinding,
    ue: Ipv4Addr,
    teid: u32,
    default_qfi: u8,
    voice_qfi: u8,
    default: DefaultPolicy,
    voice: Option<VoicePolicy>,
    retired: Option<VoicePolicy>,
    qers: BTreeMap<u32, Installed>,
}
pub struct Enforcer {
    peer: SocketAddrV4,
    sessions: BTreeMap<u64, Bound>,
    replays: BTreeMap<u32, (Vec<u8>, Vec<u8>)>,
}
impl Enforcer {
    pub fn new(peer: SocketAddrV4) -> Result<Self, Error> {
        if !peer.ip().is_loopback() || peer.port() == 0 {
            return Err(Error::Unauthorized);
        }
        Ok(Self {
            peer,
            sessions: BTreeMap::new(),
            replays: BTreeMap::new(),
        })
    }
    /// Bind only an already-established PFCP session, matching SMF allocation UE,
    // TEID and default QFI. This overlay deliberately leaves base PDR/FAR intact.
    pub fn bind(
        &mut self,
        base: &SessionTable,
        seid: u64,
        res: Resources,
        authorized: &AuthorizedPolicy,
    ) -> Result<(), Error> {
        let default = authorized.decision();
        if self.sessions.len() >= 256 {
            return Err(Error::Capacity);
        }
        if self.sessions.contains_key(&seid) {
            return Err(Error::Conflict);
        }
        if res.default_five_qi != default.five_qi
            || !(1..=62).contains(&res.default_qfi)
            || !default_qer(res.default_qfi, default).valid()
        {
            return Err(Error::InvalidPolicy);
        }
        let session = base.session(seid).ok_or(Error::UnknownSession)?;
        if !session.rules.pdrs.iter().any(|p| {
            p.pdi.source == Interface::Access
                && p.pdi.ue.ipv4() == res.ue_ipv4
                && p.pdi.fteid.is_some_and(|t| t.teid == res.upf_teid)
                && p.pdi.qfi == Some(res.default_qfi)
        }) {
            return Err(Error::Unauthorized);
        }
        self.sessions.insert(
            seid,
            Bound {
                binding: authorized.binding(),
                ue: res.ue_ipv4,
                teid: res.upf_teid,
                default_qfi: res.default_qfi,
                voice_qfi: res.default_qfi + 1,
                default,
                voice: None,
                retired: None,
                qers: BTreeMap::new(),
            },
        );
        Ok(())
    }
    /// Stage verified PCF default/AF decision, return standard QER management request.
    /// Changes become enforceable only after the accepted QER transaction. Revocation
    /// immediately denies the old flow, even if PFCP transmission/response fails.
    pub fn plan(
        &mut self,
        seid: u64,
        sequence: u32,
        delta: PolicyDelta,
    ) -> Result<Modification, Error> {
        let s = self.sessions.get_mut(&seid).ok_or(Error::UnknownSession)?;
        if delta.binding() != Some(&s.binding) {
            return Err(Error::Unauthorized);
        }
        if delta.default.five_qi != s.default.five_qi {
            return Err(Error::InvalidPolicy);
        }
        let default = default_qer(s.default_qfi, delta.default);
        if !default.valid() {
            return Err(Error::InvalidPolicy);
        }
        let mut operations = vec![if s.qers.contains_key(&1) {
            Operation::Update(default)
        } else {
            Operation::Create(default)
        }];
        match delta.voice {
            VoiceChange::Install(v) => {
                if delta.default.five_qi != 5 || !voice_qer(&v, s.voice_qfi).valid() {
                    return Err(Error::InvalidPolicy);
                }
                let q = voice_qer(&v, s.voice_qfi);
                if s.voice.as_ref().is_some_and(|old| old != &v) {
                    s.retired = s.voice.take();
                }
                s.voice = Some(v);
                operations.push(if s.qers.contains_key(&2) {
                    Operation::Update(q)
                } else {
                    Operation::Create(q)
                });
            }
            VoiceChange::Remove => {
                if s.voice.is_some() {
                    s.retired = s.voice.take();
                }
                if s.qers.contains_key(&2) {
                    operations.push(Operation::Remove(2));
                }
            }
            VoiceChange::Unchanged => {}
        }
        s.default = delta.default;
        Ok(Modification {
            up_seid: seid,
            sequence,
            operations,
        })
    }
    pub fn handle(
        &mut self,
        base: &SessionTable,
        peer: SocketAddrV4,
        wire: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if peer != self.peer {
            return Err(Error::Unauthorized);
        }
        let m = Modification::decode(wire)?;
        let pfcp = base.session(m.up_seid).ok_or(Error::UnknownSession)?;
        if let Some((old, response)) = self.replays.get(&m.sequence) {
            if old == wire {
                return Ok(response.clone());
            }
            return Err(Error::Conflict);
        }
        if self.replays.len() >= 1024 {
            return Err(Error::Capacity);
        }
        let s = self
            .sessions
            .get_mut(&m.up_seid)
            .ok_or(Error::UnknownSession)?;
        let mut next = s.qers.clone();
        let mut seen = Vec::new();
        for op in m.operations {
            let id = match op {
                Operation::Create(q) | Operation::Update(q) => q.id,
                Operation::Remove(id) => id,
            };
            if seen.contains(&id) {
                return Err(Error::Conflict);
            }
            seen.push(id);
            match op {
                Operation::Create(q) | Operation::Update(q) => {
                    let expected = if q.id == 1 {
                        default_qer(s.default_qfi, s.default)
                    } else if q.id == 2 {
                        voice_qer(s.voice.as_ref().ok_or(Error::Unauthorized)?, s.voice_qfi)
                    } else {
                        return Err(Error::Unauthorized);
                    };
                    if q.qfi != expected.qfi || q.mbr != expected.mbr || q.gbr != expected.gbr {
                        return Err(Error::Unauthorized);
                    }
                    let exists = next.contains_key(&id);
                    if exists != matches!(op, Operation::Update(_)) {
                        return Err(Error::Conflict);
                    }
                    // Identical update preserves token state; changed rate resets credit rather than minting burst.
                    if !next.get(&id).is_some_and(|i| i.qer == q) {
                        next.insert(id, Installed::new(q));
                    }
                }
                Operation::Remove(id) => {
                    if id != 2 || s.voice.is_some() || next.remove(&id).is_none() {
                        return Err(Error::Unauthorized);
                    }
                }
            }
        }
        let out = SessionResponse {
            sequence: m.sequence,
            body: ResponseBody::Modified {
                cp_seid: pfcp.cp.seid,
                cause: Cause::Accepted,
            },
        }
        .encode()
        .map_err(|_| Error::Wire)?;
        s.qers = next;
        self.replays
            .insert(m.sequence, (wire.to_vec(), out.clone()));
        Ok(out)
    }
    /// One actual loopback PFCP datagram transaction; caller configures read timeout.
    pub fn serve_one(&mut self, base: &SessionTable, socket: &UdpSocket) -> Result<(), Error> {
        if !socket
            .local_addr()
            .map_err(|_| Error::Io)?
            .ip()
            .is_loopback()
        {
            return Err(Error::Unauthorized);
        }
        let mut b = [0; MAX + 1];
        let (n, src) = socket.recv_from(&mut b).map_err(|_| Error::Io)?;
        let SocketAddr::V4(src) = src else {
            return Err(Error::Unauthorized);
        };
        let response = self.handle(base, src, &b[..n])?;
        socket.send_to(&response, src).map_err(|_| Error::Io)?;
        Ok(())
    }
    pub fn remove(&mut self, seid: u64) {
        self.sessions.remove(&seid);
    }
    /// Gate validated N3 uplink: QFI is taken from GTP-U PDU Session Container,
    // not caller metadata. Same base TEID and UE address mandatory.
    pub fn uplink(
        &mut self,
        base: &SessionTable,
        seid: u64,
        wire: &[u8],
        now_ms: u64,
    ) -> Result<(), Error> {
        let p = icell_gtpu::Packet::decode(wire).map_err(|_| Error::Wire)?;
        if p.kind != icell_gtpu::Kind::GPdu {
            return Err(Error::Wire);
        }
        let s = self.sessions.get(&seid).ok_or(Error::UnknownSession)?;
        if p.teid != s.teid {
            return Err(Error::Unauthorized);
        }
        let mut info = p
            .extensions
            .iter()
            .filter_map(|e| e.session_info().ok().flatten());
        let v = info.next().ok_or(Error::WrongQfi)?;
        if info.next().is_some() || v.direction != icell_gtpu::Direction::Uplink {
            return Err(Error::WrongQfi);
        }
        self.admit_inner(base, seid, v.qfi, Direction::Uplink, p.payload, now_ms)
    }
    /// Gate decoded inner IPv4 packet for exact installed flow, QFI and direction.
    pub fn admit_inner(
        &mut self,
        base: &SessionTable,
        seid: u64,
        qfi: u8,
        direction: Direction,
        packet: &[u8],
        now: u64,
    ) -> Result<(), Error> {
        let pfcp = base.session(seid).ok_or(Error::UnknownSession)?;
        let s = self.sessions.get_mut(&seid).ok_or(Error::UnknownSession)?;
        if !pfcp.rules.pdrs.iter().any(|p| {
            p.pdi.source == Interface::Access
                && p.pdi.ue.ipv4() == s.ue
                && p.pdi.fteid.is_some_and(|t| t.teid == s.teid)
                && p.pdi.qfi == Some(s.default_qfi)
        }) {
            return Err(Error::Unauthorized);
        }
        let (src, dst, udp) = ip_packet(packet)?;
        let ue_ok = if direction == Direction::Uplink {
            src == s.ue
        } else {
            dst == s.ue
        };
        if !ue_ok {
            return Err(Error::Unauthorized);
        }
        let matches = |v: &VoicePolicy| match (direction, udp) {
            (Direction::Uplink, Some((_, d))) => dst == v.remote_media && d == v.udp_port,
            (Direction::Downlink, Some((p, _))) => src == v.remote_media && p == v.udp_port,
            _ => false,
        };
        let (id, expected) = if qfi == s.voice_qfi {
            let v = s.voice.as_ref().ok_or(Error::WrongQfi)?;
            if !matches(v) {
                return Err(Error::WrongFlow);
            }
            (2, voice_qer(v, qfi))
        } else if qfi == s.default_qfi {
            if s.voice.as_ref().is_some_and(matches) || s.retired.as_ref().is_some_and(matches) {
                return Err(Error::WrongFlow);
            }
            (1, default_qer(qfi, s.default))
        } else {
            return Err(Error::WrongQfi);
        };
        let installed = s.qers.get_mut(&id).ok_or(Error::GateClosed)?;
        if installed.qer.mbr != expected.mbr
            || installed.qer.gbr != expected.gbr
            || installed.qer.qfi != expected.qfi
        {
            return Err(Error::GateClosed);
        }
        let (open, rate, bucket) = match direction {
            Direction::Uplink => (
                installed.qer.ul_open,
                installed.qer.mbr.ul_kbps,
                &mut installed.ul,
            ),
            Direction::Downlink => (
                installed.qer.dl_open,
                installed.qer.mbr.dl_kbps,
                &mut installed.dl,
            ),
        };
        if !open {
            return Err(Error::GateClosed);
        }
        bucket.allow(rate, packet.len(), now)
    }
}
fn ip_packet(p: &[u8]) -> Result<(Ipv4Addr, Ipv4Addr, Option<(u16, u16)>), Error> {
    if p.len() < 20
        || p[0] != 0x45
        || p.len() != u16::from_be_bytes([p[2], p[3]]) as usize
        || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0
    {
        return Err(Error::Wire);
    }
    let src = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
    let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
    let udp = if p[9] == 17 {
        if p.len() < 28 || u16::from_be_bytes([p[24], p[25]]) as usize != p.len() - 20 {
            return Err(Error::Wire);
        }
        Some((
            u16::from_be_bytes([p[20], p[21]]),
            u16::from_be_bytes([p[22], p[23]]),
        ))
    } else {
        None
    };
    Ok((src, dst, udp))
}
#[cfg(test)]
mod tests {
    use super::*;
    use icell_identity::Supi;
    use icell_pcf::{serve, Plmn, PolicyEngine, Profile, SmfAuth, Snssai, VoiceGrant};
    use icell_pcf_client::{PcfClient, SessionRequest};
    use icell_pfcp_session::{
        Action, FSeid, FTeid, Far, Pdi, Pdr, PeerPolicy, RequestBody, Rules,
        SessionRequest as N4Request, UeAddress,
    };
    use icell_session::{Manager, SessionKey, Slice};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    const TOKEN: &str = "synthetic_policy_smf_secret_1234567";
    fn plmn() -> Plmn {
        Plmn {
            mcc: "001".into(),
            mnc: "01".into(),
        }
    }
    fn udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, n: usize) -> Vec<u8> {
        let mut p = vec![0; n];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(n as u16).to_be_bytes());
        p[9] = 17;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&((n - 20) as u16).to_be_bytes());
        p
    }
    fn gtpu(res: Resources, p: &[u8], qfi: u8) -> Vec<u8> {
        let bytes = [0x10, qfi];
        icell_gtpu::Packet {
            kind: icell_gtpu::Kind::GPdu,
            teid: res.upf_teid,
            sequence: None,
            n_pdu: None,
            extensions: vec![icell_gtpu::Extension {
                kind: icell_gtpu::PDU_SESSION_CONTAINER,
                content: &bytes,
            }],
            payload: p,
        }
        .encode()
        .unwrap()
    }
    fn transaction(
        enforcer: &mut Enforcer,
        base: &SessionTable,
        cp: &UdpSocket,
        up: &UdpSocket,
        m: Modification,
    ) {
        let wire = m.encode().unwrap();
        assert_eq!(Modification::decode(&wire).unwrap(), m);
        cp.send_to(&wire, up.local_addr().unwrap()).unwrap();
        enforcer.serve_one(base, up).unwrap();
        let mut b = [0; 512];
        let (n, _) = cp.recv_from(&mut b).unwrap();
        let r = SessionResponse::decode(&b[..n]).unwrap();
        assert_eq!(r.sequence, m.sequence);
        assert!(matches!(
            r.body,
            ResponseBody::Modified {
                cause: Cause::Accepted,
                ..
            }
        ));
    }
    #[tokio::test]
    async fn actual_pcf_af_smf_pfcp_udp_and_qfi_gate_lifecycle() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let core = Arc::new(Mutex::new(PolicyEngine::new()));
        let subscriber = Supi::from_imsi("001010000000001").unwrap();
        let supi = format!("imsi-{}", subscriber.imsi());
        core.lock()
            .unwrap()
            .provision(Profile {
                supi: supi.clone(),
                dnn: "ims".into(),
                slice: Snssai { sst: 1, sd: None },
                home: plmn(),
                visited: vec![],
                ambr_ul: 16000,
                ambr_dl: 16000,
                roaming_ambr_ul: 16000,
                roaming_ambr_dl: 16000,
                ims: true,
                voice: true,
                voice_roaming: false,
            })
            .unwrap();
        let server = tokio::spawn(serve(listener, core.clone(), SmfAuth::new(TOKEN).unwrap()));
        let mut client = PcfClient::connect(addr, TOKEN, "127.0.0.1:8989".parse().unwrap())
            .await
            .unwrap();
        let mut manager = Manager::new("10.45.0.0".parse().unwrap(), 28, 1).unwrap();
        let (mut grant, res) = client
            .authorize_and_prepare(
                &mut manager,
                SessionRequest {
                    key: SessionKey::new(subscriber, 1).unwrap(),
                    dnn: "ims".into(),
                    slice: Slice { sst: 1, sd: None },
                    serving_plmn: plmn(),
                },
            )
            .await
            .unwrap();
        assert_eq!(res.default_five_qi, 5);
        let cp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let up = UdpSocket::bind("127.0.0.1:0").unwrap();
        cp.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        up.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let SocketAddr::V4(peer) = cp.local_addr().unwrap() else {
            panic!()
        };
        let local = Ipv4Addr::LOCALHOST;
        let mut base = SessionTable::new(
            local,
            PeerPolicy {
                cp_peer: peer,
                allowed_ue: vec![res.ue_ipv4],
                local_tunnels: vec![local],
                remote_tunnels: vec![local],
            },
            2,
            32,
        )
        .unwrap();
        let establish = N4Request {
            sequence: 1,
            body: RequestBody::Establish {
                node: local,
                cp: FSeid {
                    seid: 101,
                    ipv4: local,
                },
                rules: Rules {
                    pdrs: vec![Pdr {
                        id: 1,
                        precedence: 100,
                        pdi: Pdi {
                            source: Interface::Access,
                            fteid: Some(FTeid {
                                teid: res.upf_teid,
                                ipv4: local,
                            }),
                            ue: UeAddress::Source(res.ue_ipv4),
                            qfi: Some(res.default_qfi),
                        },
                        outer_removal: true,
                        far_id: 1,
                    }],
                    fars: vec![Far {
                        id: 1,
                        action: Action::Forward {
                            destination: Interface::Core,
                            outer: None,
                        },
                    }],
                },
            },
        };
        let bytes = base.handle(peer, &establish.encode().unwrap()).unwrap();
        let decoded = SessionResponse::decode(&bytes).unwrap();
        let ResponseBody::Established {
            cause: Cause::Accepted,
            up: Some(f),
            ..
        } = decoded.body
        else {
            panic!()
        };
        let seid = f.seid;
        let mut enforce = Enforcer::new(peer).unwrap();
        enforce.bind(&base, seid, res, &grant).unwrap();
        let mut other = client
            .authorize(SessionRequest {
                key: SessionKey::new(Supi::from_imsi("001010000000001").unwrap(), 2).unwrap(),
                dnn: "ims".into(),
                slice: Slice { sst: 1, sd: None },
                serving_plmn: plmn(),
            })
            .await
            .unwrap();
        let unrelated = client.refresh(&mut other).await.unwrap();
        assert_eq!(enforce.plan(seid, 99, unrelated), Err(Error::Unauthorized));
        client.delete(other).await.unwrap();
        let initial = client.refresh(&mut grant).await.unwrap();
        let request = enforce.plan(seid, 2, initial).unwrap();
        transaction(&mut enforce, &base, &cp, &up, request);
        let generic = udp(res.ue_ipv4, "192.0.2.20".parse().unwrap(), 5000, 5001, 1200);
        let wire = gtpu(res, &generic, 1);
        assert!(enforce.uplink(&base, seid, &wire, 1000).is_ok());
        assert_eq!(
            enforce.uplink(&base, seid, &wire, 1000),
            Err(Error::RateExceeded)
        );
        let media_ip = "192.0.2.10".parse().unwrap();
        let id = grant.reference().rsplit('/').next().unwrap().to_owned();
        let media = udp(res.ue_ipv4, media_ip, 5000, 4000, 200);
        let voice_wire = gtpu(res, &media, 2);
        assert_eq!(
            enforce.uplink(&base, seid, &voice_wire, 1100),
            Err(Error::WrongQfi)
        );
        core.lock()
            .unwrap()
            .authorize_voice(
                &id,
                &supi,
                VoiceGrant {
                    remote_media: media_ip,
                    udp_port: 4000,
                    gbr_ul: 64000,
                    gbr_dl: 64000,
                },
            )
            .unwrap();
        let delta = client.refresh(&mut grant).await.unwrap();
        assert!(matches!(delta.voice, VoiceChange::Install(_)));
        let req = enforce.plan(seid, 3, delta).unwrap();
        assert_eq!(
            enforce.uplink(&base, seid, &voice_wire, 2000),
            Err(Error::GateClosed)
        );
        transaction(&mut enforce, &base, &cp, &up, req);
        assert!(enforce.uplink(&base, seid, &voice_wire, 2000).is_ok());
        assert_eq!(
            enforce.uplink(&base, seid, &gtpu(res, &media, 1), 2000),
            Err(Error::WrongFlow)
        );
        assert_eq!(
            enforce.uplink(&base, seid, &gtpu(res, &generic, 2), 2000),
            Err(Error::WrongFlow)
        );
        let down = udp(media_ip, res.ue_ipv4, 4000, 5000, 200);
        assert!(enforce
            .admit_inner(&base, seid, 2, Direction::Downlink, &down, 2000)
            .is_ok());
        for _ in 0..39 {
            assert!(enforce.uplink(&base, seid, &voice_wire, 2000).is_ok())
        }
        assert_eq!(
            enforce.uplink(&base, seid, &voice_wire, 2000),
            Err(Error::RateExceeded)
        );
        core.lock().unwrap().revoke_voice(&id, &supi).unwrap();
        let delta = client.refresh(&mut grant).await.unwrap();
        assert_eq!(delta.voice, VoiceChange::Remove);
        let req = enforce.plan(seid, 4, delta).unwrap();
        assert_eq!(
            enforce.uplink(&base, seid, &voice_wire, 2001),
            Err(Error::WrongQfi)
        );
        transaction(&mut enforce, &base, &cp, &up, req);
        assert_eq!(
            client.refresh(&mut grant).await.unwrap().voice,
            VoiceChange::Remove
        );
        assert_eq!(
            enforce.uplink(&base, seid, &gtpu(res, &media, 1), 3000),
            Err(Error::WrongFlow)
        );
        assert!(enforce.uplink(&base, seid, &wire, 3000).is_ok());
        let delete = N4Request {
            sequence: 5,
            body: RequestBody::Delete { up_seid: seid },
        };
        base.handle(peer, &delete.encode().unwrap()).unwrap();
        assert_eq!(
            enforce.uplink(&base, seid, &wire, 4000),
            Err(Error::UnknownSession)
        );
        enforce.remove(seid);
        client.release(&mut manager, grant).await.unwrap();
        server.abort();
    }
    #[test]
    fn qer_wire_fixture_and_malformed() {
        let q = Qer {
            id: 2,
            qfi: 2,
            ul_open: true,
            dl_open: false,
            mbr: Rate {
                ul_kbps: 64,
                dl_kbps: 64,
            },
            gbr: Some(Rate {
                ul_kbps: 32,
                dl_kbps: 32,
            }),
        };
        let m = Modification {
            up_seid: 1,
            sequence: 2,
            operations: vec![Operation::Create(q)],
        };
        let b = m.encode().unwrap();
        assert_eq!(&b[0..4], &[0x21, 52, 0, 62]);
        assert_eq!(&b[16..24], &[0, 7, 0, 46, 0, 109, 0, 4]);
        assert_eq!(Modification::decode(&b).unwrap(), m);
        let mut bad = b;
        bad.pop();
        assert!(Modification::decode(&bad).is_err());
    }
}
