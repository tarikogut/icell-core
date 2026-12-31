//! One allocated IPv4 EPC bearer on actual loopback UDP S11/S8-C and
//! S1-U/S8-U sockets, no arbitrary routing or production peers.
use crate::{Error, Result};
use icell_gtpu::{Kind, Packet as UserPacket};
use icell_gtpv2c::{
    s11::{Phase, SgwSession},
    EstablishedS8, Fteid, Ie, MessageType, Packet,
};
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    time::{Duration, Instant},
};

#[derive(Clone)]
pub struct GatewayProfile {
    pub imsi: String,
    pub apn: String,
    pub mme_ip: Ipv4Addr,
    pub enb: SocketAddrV4,
    pub s11: SocketAddrV4,
    pub pgw_s8c: SocketAddrV4,
    pub s1u: SocketAddrV4,
    pub sg_s8u: SocketAddrV4,
    pub pg_s8u: SocketAddrV4,
    pub ue: Ipv4Addr,
    pub gateway: Ipv4Addr,
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub created: bool,
    pub modified: bool,
    pub deleted: bool,
    pub echoes: u32,
}
pub struct Gateway {
    p: GatewayProfile,
    s11: UdpSocket,
    pgc: UdpSocket,
    sgc: UdpSocket,
    s1u: UdpSocket,
    sgu: UdpSocket,
    pgu: UdpSocket,
}
fn g<T>(r: icell_gtpv2c::Result<T>) -> Result<T> {
    r.map_err(|_| Error::Bearer)
}
fn bind(a: SocketAddrV4) -> Result<UdpSocket> {
    if !a.ip().is_loopback() {
        return Err(Error::Config);
    }
    let s = UdpSocket::bind(a).map_err(|_| Error::Bearer)?;
    s.set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|_| Error::Bearer)?;
    s.set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| Error::Bearer)?;
    Ok(s)
}
fn address(s: &UdpSocket) -> Result<SocketAddrV4> {
    match s.local_addr().map_err(|_| Error::Bearer)? {
        SocketAddr::V4(a) => Ok(a),
        _ => Err(Error::Config),
    }
}
fn send(s: &UdpSocket, a: SocketAddrV4, p: &Packet) -> Result<()> {
    let b = g(p.encode())?;
    if s.send_to(&b, a).map_err(|_| Error::Bearer)? != b.len() {
        return Err(Error::Bearer);
    }
    Ok(())
}
fn recv(s: &UdpSocket) -> Result<Option<(Packet, SocketAddrV4)>> {
    let mut b = [0; icell_gtpv2c::MAX_PACKET + 1];
    match s.recv_from(&mut b) {
        Ok((n, SocketAddr::V4(a))) => Ok(Some((g(Packet::decode(&b[..n]))?, a))),
        Ok(_) => Err(Error::Scope),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Ok(None)
        }
        Err(_) => Err(Error::Bearer),
    }
}
fn wait_pkt(s: &UdpSocket, peer: SocketAddrV4, deadline: Instant) -> Result<Packet> {
    while Instant::now() < deadline {
        if let Some((p, a)) = recv(s)? {
            if a != peer {
                return Err(Error::Scope);
            }
            return Ok(p);
        }
    }
    Err(Error::Bearer)
}
fn f(interface_type: u8, teid: u32, ip: Ipv4Addr) -> Fteid {
    Fteid {
        interface_type,
        teid,
        ipv4: ip.octets(),
    }
}
fn teid() -> Result<u32> {
    let mut b = [0; 4];
    getrandom::getrandom(&mut b).map_err(|_| Error::RandomUnavailable)?;
    Ok(u32::from_be_bytes(b).max(1))
}
fn ie(p: &Packet, k: u8, i: u8) -> Result<&Ie> {
    p.ie(k, i).ok_or(Error::Bearer)
}
fn child(g: &[Ie], k: u8, i: u8) -> Result<&Ie> {
    g.iter()
        .find(|x| x.kind == k && x.instance == i)
        .ok_or(Error::Bearer)
}
impl Gateway {
    pub fn bind(mut p: GatewayProfile) -> Result<Self> {
        if !p.mme_ip.is_loopback()
            || !p.enb.ip().is_loopback()
            || p.enb.port() == 0
            || (!p.imsi.starts_with("001") && !p.imsi.starts_with("999"))
            || p.ue == p.gateway
            || !p.ue.is_private()
            || !p.gateway.is_private()
        {
            return Err(Error::Config);
        }
        let s11 = bind(p.s11)?;
        p.s11 = address(&s11)?;
        let pgc = bind(p.pgw_s8c)?;
        p.pgw_s8c = address(&pgc)?;
        let sgc = bind(SocketAddrV4::new(*p.sg_s8u.ip(), 0))?;
        let s1u = bind(p.s1u)?;
        p.s1u = address(&s1u)?;
        let sgu = bind(p.sg_s8u)?;
        p.sg_s8u = address(&sgu)?;
        let pgu = bind(p.pg_s8u)?;
        p.pg_s8u = address(&pgu)?;
        Ok(Self {
            p,
            s11,
            pgc,
            sgc,
            s1u,
            sgu,
            pgu,
        })
    }
    pub fn profile(&self) -> &GatewayProfile {
        &self.p
    }
    /// PGW allocation runs on a separate actual S8-C and S8-U socket.
    /// SGW only relays data after accepted S11 Modify Bearer. Closed after
    /// matching S8 Delete response and S11 Delete, with bounded lifetime.
    pub fn run(self, lifetime: Duration) -> Result<Stats> {
        if lifetime > Duration::from_secs(120) || lifetime.is_zero() {
            return Err(Error::Config);
        }
        let end = Instant::now() + lifetime;
        let pgp = self.p.clone();
        let sgc_addr = address(&self.sgc)?;
        std::thread::scope(|scope| {
            let pg = scope.spawn(move || pgw(self.pgc, self.pgu, pgp, sgc_addr, end));
            let sg = sgw(self.p, self.s11, self.sgc, self.s1u, self.sgu, end);
            let pg = pg.join().map_err(|_| Error::Bearer)?;
            let mut stats = sg?;
            stats.echoes = pg?;
            Ok(stats)
        })
    }
}
fn pgw(
    control: UdpSocket,
    user: UdpSocket,
    p: GatewayProfile,
    sg: SocketAddrV4,
    end: Instant,
) -> Result<u32> {
    let req = wait_pkt(&control, sg, end)?;
    g(req.validate_s8())?;
    if req.message_type != MessageType::CreateSessionRequest
        || g(ie(&req, 1, 0)?.as_imsi())? != p.imsi
        || g(ie(&req, 71, 0)?.as_apn())? != p.apn
    {
        return Err(Error::Scope);
    }
    let sc = g(ie(&req, 87, 0)?.as_fteid())?;
    let group = g(ie(&req, 93, 0)?.children())?;
    let sg_user = g(child(&group, 87, 2)?.as_fteid())?;
    if sg_user.ipv4 != p.sg_s8u.ip().octets() || sc.ipv4 != sg.ip().octets() {
        return Err(Error::Scope);
    }
    let ebi = g(child(&group, 73, 0)?.as_ebi())?;
    let pc = f(7, teid()?, *p.pgw_s8c.ip());
    let pu = f(5, teid()?, *p.pg_s8u.ip());
    let resp = Packet {
        message_type: MessageType::CreateSessionResponse,
        teid: sc.teid,
        sequence: req.sequence,
        ies: vec![
            g(Ie::cause(16))?,
            g(Ie::fteid(1, pc))?,
            g(Ie::paa_ipv4(p.ue.octets()))?,
            g(Ie::apn_restriction(0))?,
            g(Ie::bearer(vec![
                g(Ie::ebi(ebi))?,
                g(Ie::cause(16))?,
                g(Ie::fteid(2, pu))?,
                g(Ie::charging_id(1))?,
            ]))?,
        ],
    };
    g(resp.validate_s8())?;
    send(&control, sg, &resp)?;
    let mut echoes = 0u32;
    while Instant::now() < end {
        if let Some((d, a)) = recv(&control)? {
            g(d.validate_s8())?;
            if a != sg
                || d.message_type != MessageType::DeleteSessionRequest
                || d.teid != pc.teid
                || g(ie(&d, 73, 0)?.as_ebi())? != ebi
            {
                return Err(Error::Scope);
            }
            send(
                &control,
                sg,
                &Packet {
                    message_type: MessageType::DeleteSessionResponse,
                    teid: sc.teid,
                    sequence: d.sequence,
                    ies: vec![g(Ie::cause(16))?],
                },
            )?;
            return Ok(echoes);
        }
        if let Some((wire, src)) = recv_user(&user)? {
            if src != p.sg_s8u {
                continue;
            }
            if let Ok(payload) = inner(&wire, pu.teid) {
                if let Ok(reply) = echo(payload, p.ue, p.gateway) {
                    send_user(&user, p.sg_s8u, sg_user.teid, &reply)?;
                    echoes = echoes.saturating_add(1);
                }
            }
        }
    }
    Err(Error::Bearer)
}
fn sgw(
    p: GatewayProfile,
    s11: UdpSocket,
    sgc: UdpSocket,
    s1u: UdpSocket,
    sgu: UdpSocket,
    end: Instant,
) -> Result<Stats> {
    let mut stats = Stats::default();
    let (req, mme) = loop {
        if Instant::now() >= end {
            return Err(Error::Bearer);
        }
        if let Some((pdu, src)) = recv(&s11)? {
            break (pdu, src);
        }
    };
    g(req.validate_s11())?;
    if *mme.ip() != p.mme_ip
        || req.message_type != MessageType::CreateSessionRequest
        || g(ie(&req, 1, 0)?.as_imsi())? != p.imsi
        || g(ie(&req, 71, 0)?.as_apn())? != p.apn
        || g(ie(&req, 87, 1)?.as_fteid())?.ipv4 != p.pgw_s8c.ip().octets()
    {
        return Err(Error::Scope);
    }
    let mc = g(ie(&req, 87, 0)?.as_fteid())?;
    if mc.ipv4 != mme.ip().octets() {
        return Err(Error::Scope);
    }
    let sc = f(6, teid()?, *address(&sgc)?.ip());
    let su = f(4, teid()?, *p.sg_s8u.ip());
    let mut ies = req
        .ies
        .iter()
        .filter(|i| i.kind != 87 && i.kind != 93)
        .cloned()
        .collect::<Vec<_>>();
    ies.push(g(Ie::fteid(0, sc))?);
    let mut group = g(ie(&req, 93, 0)?.children())?;
    group.push(g(Ie::fteid(2, su))?);
    ies.push(g(Ie::bearer(group))?);
    let req8 = Packet {
        message_type: MessageType::CreateSessionRequest,
        teid: 0,
        sequence: 1,
        ies,
    };
    g(req8.validate_s8())?;
    send(&sgc, p.pgw_s8c, &req8)?;
    let resp8 = wait_pkt(&sgc, p.pgw_s8c, end)?;
    let s8 = g(EstablishedS8::from_exchange(&req8, &resp8))?;
    let control = f(11, teid()?, *p.s11.ip());
    let user = f(1, teid()?, *p.s1u.ip());
    let mut session = g(SgwSession::new(&p.imsi, &p.apn, control, user, s8))?;
    let response = g(session.create(&req))?;
    send(&s11, mme, &response)?;
    stats.created = true;
    while Instant::now() < end {
        if let Some((r, src)) = recv(&s11)? {
            if src != mme {
                return Err(Error::Scope);
            }
            match r.message_type {
                MessageType::ModifyBearerRequest => {
                    let group = g(ie(&r, 93, 0)?.children())?;
                    let enb = g(child(&group, 87, 0)?.as_fteid())?;
                    if enb.ipv4 != p.enb.ip().octets() {
                        return Err(Error::Scope);
                    }
                    // Discard any user-plane datagrams queued before activation. A
                    // packet arriving before this boundary is never authorized.
                    s1u.set_nonblocking(true).map_err(|_| Error::Bearer)?;
                    let mut drain = [0; 2049];
                    let mut cleared = false;
                    for _ in 0..64 {
                        match s1u.recv_from(&mut drain) {
                            Ok(_) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                cleared = true;
                                break;
                            }
                            Err(_) => return Err(Error::Bearer),
                        }
                    }
                    s1u.set_nonblocking(false).map_err(|_| Error::Bearer)?;
                    if !cleared {
                        return Err(Error::Scope);
                    }
                    let response = g(session.modify(&r))?;
                    send(&s11, mme, &response)?;
                    stats.modified = true;
                }
                MessageType::DeleteSessionRequest => {
                    g(session.begin_delete(&r))?;
                    let d8 = Packet {
                        message_type: MessageType::DeleteSessionRequest,
                        teid: s8.pgw_control.teid,
                        sequence: 2,
                        ies: vec![g(Ie::ebi(s8.ebi))?],
                    };
                    send(&sgc, p.pgw_s8c, &d8)?;
                    let r8 = wait_pkt(&sgc, p.pgw_s8c, end)?;
                    let response = g(session.finish_delete(&d8, &r8))?;
                    send(&s11, mme, &response)?;
                    stats.deleted = true;
                    return Ok(stats);
                }
                _ => return Err(Error::Scope),
            }
        }
        if session.phase() == Phase::Active {
            if let Some((wire, src)) = recv_user(&s1u)? {
                if src == p.enb {
                    if let Ok(payload) = inner(&wire, user.teid) {
                        if valid_ipv4(payload, p.ue, p.gateway) {
                            send_user(&sgu, p.pg_s8u, s8.pgw_user.teid, payload)?;
                        }
                    }
                }
            }
            if let Some((wire, src)) = recv_user(&sgu)? {
                if src == p.pg_s8u {
                    if let Ok(payload) = inner(&wire, s8.sgw_user.teid) {
                        if valid_ipv4(payload, p.gateway, p.ue) {
                            let enb = session.enb_user().ok_or(Error::Bearer)?;
                            send_user(&s1u, p.enb, enb.teid, payload)?;
                        }
                    }
                }
            }
        }
    }
    Err(Error::Bearer)
}
fn recv_user(s: &UdpSocket) -> Result<Option<(Vec<u8>, SocketAddrV4)>> {
    let mut b = [0; 2049];
    match s.recv_from(&mut b) {
        Ok((n, SocketAddr::V4(a))) if n <= 2048 => Ok(Some((b[..n].to_vec(), a))),
        Ok(_) => Ok(None),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Ok(None)
        }
        Err(_) => Err(Error::Bearer),
    }
}
fn inner(wire: &[u8], teid: u32) -> Result<&[u8]> {
    let p = UserPacket::decode(wire).map_err(|_| Error::Bearer)?;
    if p.kind != Kind::GPdu || p.teid != teid || p.n_pdu.is_some() || !p.extensions.is_empty() {
        return Err(Error::Scope);
    }
    Ok(p.payload)
}
fn send_user(s: &UdpSocket, a: SocketAddrV4, teid: u32, payload: &[u8]) -> Result<()> {
    let b = UserPacket {
        kind: Kind::GPdu,
        teid,
        sequence: None,
        n_pdu: None,
        extensions: vec![],
        payload,
    }
    .encode()
    .map_err(|_| Error::Bearer)?;
    if s.send_to(&b, a).map_err(|_| Error::Bearer)? != b.len() {
        return Err(Error::Bearer);
    }
    Ok(())
}
fn checksum(b: &[u8]) -> u16 {
    let mut sum = b
        .chunks(2)
        .map(|v| u32::from(u16::from_be_bytes([v[0], *v.get(1).unwrap_or(&0)])))
        .sum::<u32>();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
fn valid_ipv4(b: &[u8], from: Ipv4Addr, to: Ipv4Addr) -> bool {
    b.len() >= 28
        && b.len() <= 1500
        && b[0] == 0x45
        && b[9] == 1
        && u16::from_be_bytes([b[2], b[3]]) as usize == b.len()
        && u16::from_be_bytes([b[6], b[7]]) & 0x3fff == 0
        && b[8] > 0
        && b[12..16] == from.octets()
        && b[16..20] == to.octets()
        && checksum(&b[..20]) == 0
        && checksum(&b[20..]) == 0
}
fn echo(b: &[u8], from: Ipv4Addr, to: Ipv4Addr) -> Result<Vec<u8>> {
    if !valid_ipv4(b, from, to) || b[20] != 8 || b[21] != 0 {
        return Err(Error::Scope);
    }
    let mut reply = b.to_vec();
    reply[12..16].copy_from_slice(&to.octets());
    reply[16..20].copy_from_slice(&from.octets());
    reply[8] = 64;
    reply[20] = 0;
    reply[10..12].fill(0);
    reply[22..24].fill(0);
    let c = checksum(&reply[20..]);
    reply[22..24].copy_from_slice(&c.to_be_bytes());
    let c = checksum(&reply[..20]);
    reply[10..12].copy_from_slice(&c.to_be_bytes());
    Ok(reply)
}
