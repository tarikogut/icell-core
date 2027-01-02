//! Persistent isolated IPv4 UPF service; strict N4/N3 and local IP-packet adapter.
//! No host packet routes or Internet forwarding.
#![forbid(unsafe_code)]
pub mod association;
pub mod client;
mod local_usage;
use association::{Association, Body};
use icell_gtpu::{Direction, Extension, Kind, PDU_SESSION_CONTAINER, Packet};
use icell_pfcp::{Header, Heartbeat, HeartbeatKind};
use icell_pfcp_session as pfcp;
pub use local_usage::{Limits, Usage};
use local_usage::{Meter, Traffic};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const MAX_INNER: usize = 1500;
const MAX_GTP: usize = MAX_INNER + 16;
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Wire,
    Unauthorized,
    State,
    Correlation,
    Rejected,
    RecoveryChanged,
    MalformedIp,
    Limit,
    Codec(pfcp::Error),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UPF: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<pfcp::Error> for Error {
    fn from(e: pfcp::Error) -> Self {
        Self::Codec(e)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub n4_bind: SocketAddrV4,
    pub cp_peer: SocketAddrV4,
    pub n3_bind: SocketAddrV4,
    pub ran_peer: SocketAddrV4,
    /// Explicit isolated packet-adapter transport, not standardized N6 UDP framing.
    pub dn_bind: SocketAddrV4,
    pub dn_peer: SocketAddrV4,
    pub allowed_ue: Vec<Ipv4Addr>,
    pub dn_ipv4: Ipv4Addr,
    pub max_sessions: usize,
    pub max_transactions: usize,
    pub peer_timeout_ms: u64,
    pub recovery_timestamp: u32,
    /// Optional process-lifetime local limits per authorized UE. Not PFCP QER/URR.
    #[serde(default)]
    pub local_limits: Vec<Limits>,
}
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    pub accepted_n4: u64,
    pub rejected_n4: u64,
    pub uplink: u64,
    pub downlink: u64,
    pub rejected_data: u64,
}
pub struct Daemon {
    cfg: Config,
    n4: UdpSocket,
    n3: UdpSocket,
    dn: UdpSocket,
    state: pfcp::SessionTable,
    installed: BTreeSet<u64>,
    peer_recovery: Option<u32>,
    last_seen: Option<Instant>,
    setup_cache: Option<(Vec<u8>, Vec<u8>)>,
    counters: Counters,
    meters: BTreeMap<Ipv4Addr, Meter>,
    sip_signaling_only: bool,
}
fn is_local(a: SocketAddrV4) -> bool {
    a.ip().is_loopback() && a.port() != 0
}
fn inner_peer(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_documentation()
}
fn addr(socket: &UdpSocket) -> Result<SocketAddrV4, Error> {
    match socket.local_addr()? {
        SocketAddr::V4(a) => Ok(a),
        _ => Err(Error::Unauthorized),
    }
}
impl Daemon {
    pub fn bind(cfg: Config) -> Result<Self, Error> {
        Self::bind_profile(cfg, false)
    }
    /// Explicit private synthetic IMS signaling profile. No live addresses,
    /// media path or arbitrary destinations/ports. Separate IMS DN peer parses SIP.
    pub fn bind_private_sip_signaling(cfg: Config) -> Result<Self, Error> {
        if !cfg!(target_os = "linux")
            || std::fs::read_to_string("/proc/net/route")
                .map_err(|_| Error::Unauthorized)?
                .lines()
                .count()
                != 1
            || !sip_scope(&cfg)
        {
            return Err(Error::Unauthorized);
        }
        Self::bind_profile(cfg, true)
    }
    fn bind_profile(cfg: Config, sip_signaling_only: bool) -> Result<Self, Error> {
        if !cfg.n4_bind.ip().is_loopback()
            || !cfg.n3_bind.ip().is_loopback()
            || !cfg.dn_bind.ip().is_loopback()
            || !is_local(cfg.cp_peer)
            || !is_local(cfg.ran_peer)
            || !is_local(cfg.dn_peer)
            || !inner_peer(cfg.dn_ipv4)
            || cfg.allowed_ue.contains(&cfg.dn_ipv4)
            || !(1000..=120_000).contains(&cfg.peer_timeout_ms)
            || cfg.allowed_ue.iter().any(|ip| !ip.is_private())
            || cfg.allowed_ue.len() > 4096
            || cfg.allowed_ue.iter().collect::<BTreeSet<_>>().len() != cfg.allowed_ue.len()
        {
            return Err(Error::Unauthorized);
        }
        let mut meters: BTreeMap<_, _> = cfg
            .allowed_ue
            .iter()
            .copied()
            .map(|ip| (ip, Meter::new(None)))
            .collect();
        let mut configured = BTreeSet::new();
        for limits in &cfg.local_limits {
            if !configured.insert(limits.ue) || !limits.valid() {
                return Err(Error::Unauthorized);
            }
            let entry = meters.get_mut(&limits.ue).ok_or(Error::Unauthorized)?;
            *entry = Meter::new(Some(*limits));
        }
        let n4 = UdpSocket::bind(cfg.n4_bind)?;
        let n3 = UdpSocket::bind(cfg.n3_bind)?;
        let dn = UdpSocket::bind(cfg.dn_bind)?;
        for socket in [&n4, &n3, &dn] {
            socket.set_nonblocking(true)?;
        }
        if addr(&n4)? == cfg.cp_peer || addr(&n3)? == cfg.ran_peer || addr(&dn)? == cfg.dn_peer {
            return Err(Error::Unauthorized);
        }
        let state = Self::table(&cfg, *addr(&n4)?.ip(), *addr(&n3)?.ip())?;
        Ok(Self {
            cfg,
            n4,
            n3,
            dn,
            state,
            installed: BTreeSet::new(),
            peer_recovery: None,
            last_seen: None,
            setup_cache: None,
            counters: Counters::default(),
            meters,
            sip_signaling_only,
        })
    }
    fn table(
        cfg: &Config,
        node: Ipv4Addr,
        local_n3: Ipv4Addr,
    ) -> Result<pfcp::SessionTable, Error> {
        Ok(pfcp::SessionTable::new(
            node,
            pfcp::PeerPolicy {
                cp_peer: cfg.cp_peer,
                allowed_ue: cfg.allowed_ue.clone(),
                local_tunnels: vec![local_n3],
                remote_tunnels: vec![*cfg.ran_peer.ip()],
            },
            cfg.max_sessions,
            cfg.max_transactions,
        )?)
    }
    pub fn addresses(&self) -> Result<(SocketAddrV4, SocketAddrV4, SocketAddrV4), Error> {
        Ok((addr(&self.n4)?, addr(&self.n3)?, addr(&self.dn)?))
    }
    pub fn counters(&self) -> Counters {
        self.counters
    }
    pub fn usage(&self, ue: Ipv4Addr) -> Option<Usage> {
        self.meters.get(&ue).map(Meter::usage)
    }
    pub fn usage_snapshot(&self) -> impl Iterator<Item = (Ipv4Addr, Usage)> + '_ {
        self.meters.iter().map(|(&ip, meter)| (ip, meter.usage()))
    }
    pub fn session_count(&self) -> usize {
        self.state.len()
    }
    fn reset(&mut self) -> Result<(), Error> {
        self.state = Self::table(&self.cfg, *addr(&self.n4)?.ip(), *addr(&self.n3)?.ip())?;
        self.installed.clear();
        self.peer_recovery = None;
        self.last_seen = None;
        self.setup_cache = None;
        Ok(())
    }
    fn expire(&mut self) -> Result<(), Error> {
        if self
            .last_seen
            .is_some_and(|t| t.elapsed() >= Duration::from_millis(self.cfg.peer_timeout_ms))
        {
            self.reset()?;
        }
        Ok(())
    }
    pub fn handle_n4(&mut self, source: SocketAddrV4, wire: &[u8]) -> Result<Vec<u8>, Error> {
        self.expire()?;
        if source != self.cfg.cp_peer {
            return Err(Error::Unauthorized);
        }
        let (h, _) = Header::decode(wire).map_err(|_| Error::Wire)?;
        match h.message_type {
            association::SETUP_REQUEST => {
                if let Some((old, response)) = &self.setup_cache {
                    if old == wire {
                        return Ok(response.clone());
                    }
                }
                let a = Association::decode(wire)?;
                let Body::SetupRequest { node, recovery } = a.body else {
                    return Err(Error::Wire);
                };
                if node != *source.ip() {
                    return Err(Error::Unauthorized);
                }
                // New association replaces all previous sessions per 29.244.
                self.reset()?;
                self.peer_recovery = Some(recovery);
                self.last_seen = Some(Instant::now());
                let response = Association {
                    sequence: h.sequence,
                    body: Body::SetupResponse {
                        node: *addr(&self.n4)?.ip(),
                        cause: 1,
                        recovery: self.cfg.recovery_timestamp,
                    },
                }
                .encode()?;
                self.setup_cache = Some((wire.to_vec(), response.clone()));
                Ok(response)
            }
            1 => {
                let heartbeat = Heartbeat::decode(wire).map_err(|_| Error::Wire)?;
                if heartbeat.kind != HeartbeatKind::Request {
                    return Err(Error::Wire);
                }
                if self
                    .peer_recovery
                    .is_some_and(|old| old != heartbeat.recovery_timestamp)
                {
                    self.reset()?;
                }
                if self.peer_recovery.is_some() {
                    self.last_seen = Some(Instant::now());
                }
                heartbeat
                    .response(self.cfg.recovery_timestamp)
                    .and_then(|x| x.encode())
                    .map_err(|_| Error::Wire)
            }
            association::RELEASE_REQUEST => {
                let a = Association::decode(wire)?;
                let Body::ReleaseRequest { node } = a.body else {
                    return Err(Error::Wire);
                };
                if node != *source.ip() {
                    return Err(Error::Unauthorized);
                }
                self.reset()?;
                Association {
                    sequence: h.sequence,
                    body: Body::ReleaseResponse {
                        node: *addr(&self.n4)?.ip(),
                        cause: 1,
                    },
                }
                .encode()
            }
            50 | 52 | 54 => {
                if self.peer_recovery.is_none() {
                    return Err(Error::State);
                }
                let req = pfcp::SessionRequest::decode(wire)?;
                let bytes = self.state.handle(source, wire)?;
                let response = pfcp::SessionResponse::decode(&bytes)?;
                match (&req.body, &response.body) {
                    (
                        pfcp::RequestBody::Establish { .. },
                        pfcp::ResponseBody::Established {
                            cause: pfcp::Cause::Accepted,
                            up: Some(up),
                            ..
                        },
                    ) => {
                        if self.state.session(up.seid).is_some() {
                            self.installed.insert(up.seid);
                        }
                    }
                    (
                        pfcp::RequestBody::Delete { up_seid },
                        pfcp::ResponseBody::Deleted {
                            cause: pfcp::Cause::Accepted,
                            ..
                        },
                    ) => {
                        self.installed.remove(up_seid);
                    }
                    _ => {}
                }
                self.last_seen = Some(Instant::now());
                Ok(bytes)
            }
            _ => Err(Error::Wire),
        }
    }
    fn association_alive(&self) -> bool {
        self.peer_recovery.is_some()
            && self
                .last_seen
                .is_some_and(|t| t.elapsed() < Duration::from_millis(self.cfg.peer_timeout_ms))
    }
    fn forwarding(&self, pdr: &pfcp::Pdr, rules: &pfcp::Rules) -> Result<pfcp::Action, Error> {
        Ok(rules
            .fars
            .iter()
            .find(|f| f.id == pdr.far_id)
            .ok_or(Error::State)?
            .action
            .clone())
    }
    pub fn uplink(&self, source: SocketAddrV4, wire: &[u8]) -> Result<Vec<u8>, Error> {
        if source != self.cfg.ran_peer || !self.association_alive() {
            return Err(Error::Unauthorized);
        }
        let p = Packet::decode(wire).map_err(|_| Error::Wire)?;
        if p.kind != Kind::GPdu
            || p.sequence.is_some()
            || p.n_pdu.is_some()
            || p.extensions.len() != 1
            || p.extensions[0].kind != PDU_SESSION_CONTAINER
            || p.encode().map_err(|_| Error::Wire)? != wire
        {
            return Err(Error::Wire);
        }
        let info = p.extensions[0]
            .session_info()
            .map_err(|_| Error::Wire)?
            .ok_or(Error::Wire)?;
        if info.direction != Direction::Uplink || info.reflective_qos {
            return Err(Error::Unauthorized);
        }
        let (src, dst) = ipv4(p.payload)?;
        if self.sip_signaling_only {
            validate_private_sip(p.payload, true)?;
        }
        if dst != self.cfg.dn_ipv4 {
            return Err(Error::Unauthorized);
        }
        let local_n3 = *addr(&self.n3)?.ip();
        for id in &self.installed {
            let s = self.state.session(*id).ok_or(Error::State)?;
            for pdr in &s.rules.pdrs {
                if pdr.pdi.source == pfcp::Interface::Access
                    && pdr.pdi.ue == pfcp::UeAddress::Source(src)
                    && pdr.pdi.fteid
                        == Some(pfcp::FTeid {
                            teid: p.teid,
                            ipv4: local_n3,
                        })
                    && pdr.pdi.qfi == Some(info.qfi)
                    && pdr.outer_removal
                {
                    if self.forwarding(pdr, &s.rules)?
                        != (pfcp::Action::Forward {
                            destination: pfcp::Interface::Core,
                            outer: None,
                        })
                    {
                        return Err(Error::Unauthorized);
                    }
                    return Ok(p.payload.to_vec());
                }
            }
        }
        Err(Error::Unauthorized)
    }
    pub fn downlink(&self, source: SocketAddrV4, inner: &[u8]) -> Result<Vec<u8>, Error> {
        if source != self.cfg.dn_peer || !self.association_alive() {
            return Err(Error::Unauthorized);
        }
        let (src, dst) = ipv4(inner)?;
        if self.sip_signaling_only {
            validate_private_sip(inner, false)?;
        }
        if src != self.cfg.dn_ipv4 {
            return Err(Error::Unauthorized);
        }
        for id in &self.installed {
            let s = self.state.session(*id).ok_or(Error::State)?;
            for pdr in &s.rules.pdrs {
                if pdr.pdi.source != pfcp::Interface::Core
                    || pdr.pdi.ue != pfcp::UeAddress::Destination(dst)
                    || pdr.pdi.fteid.is_some()
                    || pdr.outer_removal
                {
                    continue;
                }
                let qfi = pdr.pdi.qfi.ok_or(Error::State)?;
                let pfcp::Action::Forward {
                    destination: pfcp::Interface::Access,
                    outer: Some(outer),
                } = self.forwarding(pdr, &s.rules)?
                else {
                    return Err(Error::Unauthorized);
                };
                if outer.ipv4 != *self.cfg.ran_peer.ip() {
                    return Err(Error::Unauthorized);
                }
                let content = [0, qfi];
                return Packet {
                    kind: Kind::GPdu,
                    teid: outer.teid,
                    sequence: None,
                    n_pdu: None,
                    extensions: vec![Extension {
                        kind: PDU_SESSION_CONTAINER,
                        content: &content,
                    }],
                    payload: inner,
                }
                .encode()
                .map_err(|_| Error::Wire);
            }
        }
        Err(Error::Unauthorized)
    }
    /// Process at most one datagram per plane, so malicious traffic on one
    /// plane cannot starve the other. Rejected requests never leave a socket.
    pub fn poll(&mut self) -> Result<bool, Error> {
        self.expire()?;
        let mut work = false;
        let mut buf = [0u8; pfcp::MAX_SESSION_PACKET + 1];
        if let Some((n, src)) = read(&self.n4, &mut buf)? {
            work = true;
            match self.handle_n4(src, &buf[..n]) {
                Ok(reply) => {
                    if self.n4.send_to(&reply, src)? != reply.len() {
                        return Err(Error::Wire);
                    }
                    self.counters.accepted_n4 += 1;
                }
                Err(_) => {
                    self.counters.rejected_n4 += 1;
                }
            }
        }
        let mut buf = [0u8; MAX_GTP + 1];
        if let Some((n, src)) = read(&self.n3, &mut buf)? {
            work = true;
            match self.uplink(src, &buf[..n]) {
                Ok(inner) => {
                    let (ue, _) = ipv4(&inner)?;
                    let meter = self.meters.get_mut(&ue).ok_or(Error::State)?;
                    if meter.admit(inner.len(), Instant::now()) {
                        if self.dn.send_to(&inner, self.cfg.dn_peer)? != inner.len() {
                            return Err(Error::Wire);
                        }
                        meter.sent(Traffic::Uplink, inner.len());
                        self.counters.uplink = self.counters.uplink.saturating_add(1);
                    } else {
                        self.counters.rejected_data = self.counters.rejected_data.saturating_add(1);
                    }
                }
                Err(_) => {
                    self.counters.rejected_data += 1;
                }
            }
        }
        let mut buf = [0u8; MAX_INNER + 1];
        if let Some((n, src)) = read(&self.dn, &mut buf)? {
            work = true;
            match self.downlink(src, &buf[..n]) {
                Ok(wire) => {
                    let (_, ue) = ipv4(&buf[..n])?;
                    let meter = self.meters.get_mut(&ue).ok_or(Error::State)?;
                    if meter.admit(n, Instant::now()) {
                        if self.n3.send_to(&wire, self.cfg.ran_peer)? != wire.len() {
                            return Err(Error::Wire);
                        }
                        meter.sent(Traffic::Downlink, n);
                        self.counters.downlink = self.counters.downlink.saturating_add(1);
                    } else {
                        self.counters.rejected_data = self.counters.rejected_data.saturating_add(1);
                    }
                }
                Err(_) => {
                    self.counters.rejected_data += 1;
                }
            }
        }
        Ok(work)
    }
    pub fn serve(&mut self, stop: &AtomicBool) -> Result<(), Error> {
        while !stop.load(Ordering::Acquire) {
            if !self.poll()? {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        self.reset()
    }
}
fn read(socket: &UdpSocket, buf: &mut [u8]) -> Result<Option<(usize, SocketAddrV4)>, Error> {
    match socket.recv_from(buf) {
        Ok((n, SocketAddr::V4(src))) => Ok(Some((n, src))),
        Ok(_) => Err(Error::Unauthorized),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn ipv4(bytes: &[u8]) -> Result<(Ipv4Addr, Ipv4Addr), Error> {
    if !(20..=MAX_INNER).contains(&bytes.len())
        || bytes[0] != 0x45
        || usize::from(u16::from_be_bytes([bytes[2], bytes[3]])) != bytes.len()
        || u16::from_be_bytes([bytes[6], bytes[7]]) & 0xbfff != 0
        || bytes[8] == 0
    {
        return Err(Error::MalformedIp);
    }
    let mut sum: u32 = bytes[..20]
        .chunks_exact(2)
        .map(|b| u32::from(u16::from_be_bytes([b[0], b[1]])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    if sum != 65535 {
        return Err(Error::MalformedIp);
    }
    Ok((
        Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]),
        Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]),
    ))
}

const SIP_UE_A: Ipv4Addr = Ipv4Addr::new(10, 45, 0, 2);
const SIP_UE_B: Ipv4Addr = Ipv4Addr::new(10, 45, 0, 3);
const SIP_PCSCF: Ipv4Addr = Ipv4Addr::new(10, 45, 1, 1);
fn sip_scope(c: &Config) -> bool {
    c.n4_bind == SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), 8805)
        && c.cp_peer == SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8805)
        && c.n3_bind == SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), 2152)
        && c.ran_peer == SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 3), 2152)
        && c.dn_bind == SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 4), 9890)
        && c.dn_peer == SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 5), 9890)
        && c.dn_ipv4 == SIP_PCSCF
        && c.allowed_ue.len() == 2
        && c.allowed_ue.contains(&SIP_UE_A)
        && c.allowed_ue.contains(&SIP_UE_B)
        && c.max_sessions == 2
        && c.max_transactions == 64
        && c.local_limits.is_empty()
}
/// Strict IPv4 UDP signaling-only packet profile (RFC 768 checksum over
/// IPv4 pseudoheader). Existing N3/4 PDR, TEID, QFI and peer checks still apply.
fn validate_private_sip(bytes: &[u8], uplink: bool) -> Result<(), Error> {
    let (src, dst) = ipv4(bytes)?;
    let valid = if uplink {
        [SIP_UE_A, SIP_UE_B].contains(&src) && dst == SIP_PCSCF
    } else {
        src == SIP_PCSCF && [SIP_UE_A, SIP_UE_B].contains(&dst)
    };
    if !valid || bytes.len() < 29 || bytes[9] != 17 {
        return Err(Error::Unauthorized);
    }
    let udp = &bytes[20..];
    let port = 5060u16.to_be_bytes();
    if udp[..2] != port
        || udp[2..4] != port
        || usize::from(u16::from_be_bytes([udp[4], udp[5]])) != udp.len()
        || udp[6..8] == [0, 0]
    {
        return Err(Error::Unauthorized);
    }
    let mut sum = 0u32;
    for chunk in bytes[12..20].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    sum += 17 + udp.len() as u32;
    for chunk in udp.chunks(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    if sum != 65535 {
        return Err(Error::MalformedIp);
    }
    Ok(())
}
#[cfg(test)]
mod private_sip_tests {
    use super::*;
    fn checksum(bytes: &[u8]) -> u16 {
        let mut sum: u32 = bytes
            .chunks(2)
            .map(|b| u32::from(u16::from_be_bytes([b[0], *b.get(1).unwrap_or(&0)])))
            .sum();
        while sum >> 16 != 0 {
            sum = (sum & 65535) + (sum >> 16);
        }
        !(sum as u16)
    }
    fn packet(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0; 28 + body.len()];
        p[0] = 0x45;
        let len = p.len() as u16;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[6] = 0x40;
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20..22].copy_from_slice(&sp.to_be_bytes());
        p[22..24].copy_from_slice(&dp.to_be_bytes());
        let ul = (8 + body.len()) as u16;
        p[24..26].copy_from_slice(&ul.to_be_bytes());
        p[28..].copy_from_slice(body);
        let mut pseudo = Vec::from(&p[12..20]);
        pseudo.extend([0, 17]);
        pseudo.extend(ul.to_be_bytes());
        pseudo.extend(&p[20..]);
        let c = checksum(&pseudo);
        p[26..28].copy_from_slice(&(if c == 0 { 65535 } else { c }).to_be_bytes());
        let c = checksum(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p
    }
    #[test]
    fn exact_private_sip_ipv4_udp_both_directions_and_denials() {
        let body = b"REGISTER sip:synthetic.invalid SIP/2.0\r\n\r\n";
        for ue in [SIP_UE_A, SIP_UE_B] {
            let up = packet(ue, SIP_PCSCF, 5060, 5060, body);
            let down = packet(SIP_PCSCF, ue, 5060, 5060, b"SIP/2.0 200 OK\r\n\r\n");
            assert!(validate_private_sip(&up, true).is_ok());
            assert!(validate_private_sip(&down, false).is_ok());
            assert!(validate_private_sip(&up, false).is_err());
            assert!(validate_private_sip(&down, true).is_err());
            let mut bad = up.clone();
            bad[26] = 0;
            bad[27] = 0;
            assert!(validate_private_sip(&bad, true).is_err());
            let mut bad = up.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(validate_private_sip(&bad, true).is_err());
            let mut bad = up.clone();
            bad[25] ^= 1;
            assert!(validate_private_sip(&bad, true).is_err());
            assert!(
                validate_private_sip(&packet(ue, SIP_PCSCF, 17000, 17000, body), true).is_err()
            );
            assert!(validate_private_sip(&packet(ue, SIP_PCSCF, 6000, 5060, body), true).is_err());
            assert!(
                validate_private_sip(
                    &packet(ue, Ipv4Addr::new(192, 0, 2, 5), 5060, 5060, body),
                    true
                )
                .is_err()
            );
        }
        assert!(
            validate_private_sip(
                &packet(Ipv4Addr::new(10, 45, 0, 4), SIP_PCSCF, 5060, 5060, body),
                true
            )
            .is_err()
        );
    }
    #[test]
    fn scope_exact_and_no_public_or_media_adapter() {
        let base = include_str!("../../amf-multi/fixtures/upf-sip-signaling.json");
        let cfg: Config = serde_json::from_str(base).unwrap();
        assert!(sip_scope(&cfg));
        let mut c = cfg.clone();
        c.dn_ipv4 = Ipv4Addr::new(192, 0, 2, 5);
        assert!(!sip_scope(&c));
        let mut c = cfg.clone();
        c.dn_peer.set_port(17000);
        assert!(!sip_scope(&c));
        let mut c = cfg.clone();
        c.allowed_ue.push(Ipv4Addr::new(10, 45, 0, 4));
        assert!(!sip_scope(&c));
        let mut c = cfg;
        c.max_sessions = 3;
        assert!(!sip_scope(&c));
    }
}
