#![forbid(unsafe_code)]
//! Synthetic S8 GTP-U (LTE), one home-routed EPS bearer on UDP loopback.
//! No OS forwarding, TUN, cellular operator or actual network route.
use icell_gtpu::{Kind, Packet};
use icell_gtpv2c as control;
use icell_roaming_policy::{Breakout, Decision, Registry, Request, Service};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

const MAX_INNER: usize = 1500;
const TIMEOUT: Duration = Duration::from_secs(2);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Uplink,
    Downlink,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndPoint {
    /// 3GPP F-TEID interface type: S8 SGW-U 4, S8 PGW-U 5.
    pub interface: u8,
    pub teid: u32,
    pub address: Ipv4Addr,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bearer {
    pub ebi: u8,
    pub ue: Ipv4Addr,
    /// Configured documentation-only packet-data service address, not an OS route.
    pub service_ip: Ipv4Addr,
    pub sgw: EndPoint,
    pub pgw: EndPoint,
}
#[derive(Debug)]
pub enum Error {
    Policy,
    InvalidBearer,
    Control,
    Inactive,
    Peer,
    Teid,
    Wire,
    Inner,
    Timeout,
    Io(io::Error),
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl Bearer {
    fn validate(&self) -> Result<(), Error> {
        if !(5..=15).contains(&self.ebi)
            || self.sgw.interface != 4
            || self.pgw.interface != 5
            || self.sgw.teid == 0
            || self.pgw.teid == 0
            || self.sgw.teid == self.pgw.teid
            || !self.sgw.address.is_loopback()
            || !self.pgw.address.is_loopback()
            || !self.ue.is_private()
            || self.ue.is_unspecified()
            || self.ue == self.service_ip
            || !self.service_ip.is_documentation()
        {
            return Err(Error::InvalidBearer);
        }
        Ok(())
    }
}
struct Active {
    sgw: UdpSocket,
    pgw: UdpSocket,
    sgw_addr: SocketAddr,
    pgw_addr: SocketAddr,
    bearer: Bearer,
}
/// One bounded EPS bearer. An authorized, validated control-plane result must
/// supply endpoint TEIDs, addresses, EBI and assigned IPv4 address. Synthetic
/// fixture values are suitable only for this local laboratory.
pub struct Tunnel {
    active: Option<Active>,
    decision: Decision,
    control: Option<(control::EstablishedS8, u32)>,
}
impl Tunnel {
    /// Verify exact trusted roaming tenant/PLMN/partner/service context before
    /// creating any UDP endpoint. Only home-routed S8 agreement accepted.
    pub async fn establish(
        registry: &Registry,
        ctx: &Request<'_>,
        bearer: Bearer,
    ) -> Result<Self, Error> {
        Self::establish_at(registry, ctx, bearer, 0, 0).await
    }
    /// Bind the configured local UDP ports, never infer endpoints from UE traffic.
    pub async fn establish_at(
        registry: &Registry,
        ctx: &Request<'_>,
        bearer: Bearer,
        sgw_port: u16,
        pgw_port: u16,
    ) -> Result<Self, Error> {
        bearer.validate()?;
        if ctx.service != Service::S8 {
            return Err(Error::Policy);
        }
        let decision = registry.authorize(ctx).map_err(|_| Error::Policy)?;
        if decision.breakout != Breakout::HomeRouted {
            return Err(Error::Policy);
        }
        let sgw = UdpSocket::bind((bearer.sgw.address, sgw_port)).await?;
        let pgw = UdpSocket::bind((bearer.pgw.address, pgw_port)).await?;
        let sgw_addr = sgw.local_addr()?;
        let pgw_addr = pgw.local_addr()?;
        if sgw_addr == pgw_addr {
            return Err(Error::InvalidBearer);
        }
        Ok(Self {
            active: Some(Active {
                sgw,
                pgw,
                sgw_addr,
                pgw_addr,
                bearer,
            }),
            decision,
            control: None,
        })
    }
    /// Activate from a selected-profile Create Session request/response
    /// exchange already obtained from the trusted GTP-C peer. The decoded
    /// IMSI/APN and visited PLMN must also be consistent with the trusted
    /// roaming context; none of those packet fields establishes authority.
    pub async fn establish_from_exchange(
        registry: &Registry,
        ctx: &Request<'_>,
        req: &control::Packet,
        resp: &control::Packet,
        service_ip: Ipv4Addr,
    ) -> Result<Self, Error> {
        Self::establish_from_exchange_at(registry, ctx, req, resp, service_ip, 0, 0).await
    }
    pub async fn establish_from_exchange_at(
        registry: &Registry,
        ctx: &Request<'_>,
        req: &control::Packet,
        resp: &control::Packet,
        service_ip: Ipv4Addr,
        sgw_port: u16,
        pgw_port: u16,
    ) -> Result<Self, Error> {
        let established =
            control::EstablishedS8::from_exchange(req, resp).map_err(|_| Error::Control)?;
        let visited = icell_identity::Plmn::new(ctx.visited.mcc(), ctx.visited.mnc())
            .map_err(|_| Error::Policy)?;
        if req.ie(83, 0).ok_or(Error::Control)?.value != visited.encode() {
            return Err(Error::Policy);
        }
        let home = format!("{}{}", ctx.home.mcc(), ctx.home.mnc());
        let imsi = req
            .ie(1, 0)
            .ok_or(Error::Control)?
            .as_imsi()
            .map_err(|_| Error::Control)?;
        let apn = req
            .ie(71, 0)
            .ok_or(Error::Control)?
            .as_apn()
            .map_err(|_| Error::Control)?;
        let mnc = ctx.home.mnc();
        let home_suffix = format!(
            ".mnc{}{}.mcc{}.gprs",
            if mnc.len() == 2 { "0" } else { "" },
            mnc,
            ctx.home.mcc()
        );
        if !imsi.starts_with(&home) || !apn.to_ascii_lowercase().ends_with(&home_suffix) {
            return Err(Error::Policy);
        }
        if !Ipv4Addr::from(established.sgw_control.ipv4).is_loopback()
            || !Ipv4Addr::from(established.pgw_control.ipv4).is_loopback()
        {
            return Err(Error::InvalidBearer);
        }
        let ep = |f: control::Fteid| EndPoint {
            interface: f.interface_type,
            teid: f.teid,
            address: Ipv4Addr::from(f.ipv4),
        };
        let bearer = Bearer {
            ebi: established.ebi,
            ue: Ipv4Addr::from(established.paa),
            service_ip,
            sgw: ep(established.sgw_user),
            pgw: ep(established.pgw_user),
        };
        let mut tunnel = Self::establish_at(registry, ctx, bearer, sgw_port, pgw_port).await?;
        tunnel.control = Some((established, req.sequence));
        Ok(tunnel)
    }
    fn correlated_control(
        &self,
        req: &control::Packet,
        resp: &control::Packet,
        qtype: control::MessageType,
        atype: control::MessageType,
    ) -> Result<control::EstablishedS8, Error> {
        self.active()?;
        let (binding, last) = self.control.ok_or(Error::Control)?;
        req.validate_s8().map_err(|_| Error::Control)?;
        resp.validate_s8().map_err(|_| Error::Control)?;
        if req.message_type != qtype
            || resp.message_type != atype
            || req.sequence <= last
            || req.sequence != resp.sequence
            || req.teid != binding.pgw_control.teid
            || resp.teid != binding.sgw_control.teid
            || resp
                .ie(2, 0)
                .ok_or(Error::Control)?
                .as_cause()
                .map_err(|_| Error::Control)?
                != 16
        {
            return Err(Error::Control);
        }
        Ok(binding)
    }
    /// Successful, correlated Modify Bearer may change the SGW-U receive TEID
    /// on the same bound loopback address. Address relocation is intentionally
    /// unsupported. Old TEIDs immediately stop matching.
    pub fn modify_from_exchange(
        &mut self,
        req: &control::Packet,
        resp: &control::Packet,
    ) -> Result<(), Error> {
        use control::MessageType::*;
        let mut binding =
            self.correlated_control(req, resp, ModifyBearerRequest, ModifyBearerResponse)?;
        let get = |p: &control::Packet| {
            p.ie(93, 0)
                .ok_or(Error::Control)?
                .children()
                .map_err(|_| Error::Control)
        };
        let rq = get(req)?;
        let rp = get(resp)?;
        let ebi = |g: &[control::Ie]| {
            g.iter()
                .find(|i| i.kind == 73 && i.instance == 0)
                .ok_or(Error::Control)?
                .as_ebi()
                .map_err(|_| Error::Control)
        };
        if ebi(&rq)? != binding.ebi
            || ebi(&rp)? != binding.ebi
            || req
                .ie(87, 0)
                .ok_or(Error::Control)?
                .as_fteid()
                .map_err(|_| Error::Control)?
                != binding.sgw_control
        {
            return Err(Error::Control);
        }
        let sgw = rq
            .iter()
            .find(|i| i.kind == 87 && i.instance == 1)
            .ok_or(Error::Control)?
            .as_fteid()
            .map_err(|_| Error::Control)?;
        if sgw.ipv4 != binding.sgw_user.ipv4 || sgw.interface_type != 4 {
            return Err(Error::Control);
        }
        let mut bearer = self.bearer()?;
        bearer.sgw.teid = sgw.teid;
        bearer.validate()?;
        self.active.as_mut().ok_or(Error::Inactive)?.bearer = bearer;
        binding.sgw_user = sgw;
        self.control = Some((binding, req.sequence));
        Ok(())
    }
    /// Successful, correlated Delete Session for the same EBI releases sockets.
    pub fn release_from_exchange(
        &mut self,
        req: &control::Packet,
        resp: &control::Packet,
    ) -> Result<(), Error> {
        use control::MessageType::*;
        let binding =
            self.correlated_control(req, resp, DeleteSessionRequest, DeleteSessionResponse)?;
        if req
            .ie(73, 0)
            .ok_or(Error::Control)?
            .as_ebi()
            .map_err(|_| Error::Control)?
            != binding.ebi
        {
            return Err(Error::Control);
        }
        self.release()
    }
    pub fn routing_decision(&self) -> &Decision {
        &self.decision
    }
    pub fn bearer(&self) -> Result<Bearer, Error> {
        Ok(self.active()?.bearer)
    }
    pub fn endpoints(&self) -> Result<(SocketAddr, SocketAddr), Error> {
        let a = self.active()?;
        Ok((a.sgw_addr, a.pgw_addr))
    }
    fn active(&self) -> Result<&Active, Error> {
        self.active.as_ref().ok_or(Error::Inactive)
    }
    /// Control-plane release closes both sockets; no stale TEID forwarding.
    pub fn release(&mut self) -> Result<(), Error> {
        self.active.take().ok_or(Error::Inactive)?;
        Ok(())
    }
    /// Send one already-supplied IP packet from the synthetic UE-side SGW.
    pub async fn uplink(&self, ip: &[u8]) -> Result<(), Error> {
        let a = self.active()?;
        validate_inner(ip, &a.bearer, Direction::Uplink)?;
        let wire = encode(ip, a.bearer.pgw.teid)?;
        send(&a.sgw, &wire, a.pgw_addr).await
    }
    /// Receive at the home PGW, verify outer peer, receiver-local GTP-U TEID,
    /// exact IPv4 packet/UE source and scoped test service destination.
    pub async fn receive_at_pgw(&self) -> Result<Vec<u8>, Error> {
        let a = self.active()?;
        receive(
            &a.pgw,
            a.sgw_addr,
            &a.bearer,
            Direction::Uplink,
            a.bearer.pgw.teid,
        )
        .await
    }
    /// Send a synthetic packet from the documentation-only PDN endpoint.
    pub async fn downlink(&self, ip: &[u8]) -> Result<(), Error> {
        let a = self.active()?;
        validate_inner(ip, &a.bearer, Direction::Downlink)?;
        let wire = encode(ip, a.bearer.sgw.teid)?;
        send(&a.pgw, &wire, a.sgw_addr).await
    }
    pub async fn receive_at_sgw(&self) -> Result<Vec<u8>, Error> {
        let a = self.active()?;
        receive(
            &a.sgw,
            a.pgw_addr,
            &a.bearer,
            Direction::Downlink,
            a.bearer.sgw.teid,
        )
        .await
    }
}
fn checksum(b: &[u8]) -> u16 {
    let mut sum = 0u32;
    for x in b.chunks_exact(2) {
        sum += u16::from_be_bytes([x[0], x[1]]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
fn validate_inner(ip: &[u8], b: &Bearer, dir: Direction) -> Result<(), Error> {
    if !(20..=MAX_INNER).contains(&ip.len())||ip[0]!=0x45||
        u16::from_be_bytes([ip[2],ip[3]]) as usize!=ip.len()||
        // No reserved flags, fragments, offsets or IPv4 options in this profile; DF allowed.
        u16::from_be_bytes([ip[6],ip[7]])&0xbfff!=0||ip[8]==0||
        checksum(&ip[..20])!=0
    {
        return Err(Error::Inner);
    }
    let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    let expected = match dir {
        Direction::Uplink => (b.ue, b.service_ip),
        Direction::Downlink => (b.service_ip, b.ue),
    };
    if (src, dst) != expected {
        return Err(Error::Inner);
    }
    Ok(())
}
fn encode(payload: &[u8], teid: u32) -> Result<Vec<u8>, Error> {
    Packet {
        kind: Kind::GPdu,
        teid,
        sequence: None,
        n_pdu: None,
        extensions: vec![],
        payload,
    }
    .encode()
    .map_err(|_| Error::Wire)
}
fn decode<'a>(wire: &'a [u8], teid: u32, b: &Bearer, dir: Direction) -> Result<&'a [u8], Error> {
    // S8 LTE profile: plain mandatory GTP-U header only; no 5G QFI extensions.
    if wire.first() != Some(&0x30) {
        return Err(Error::Wire);
    }
    let p = Packet::decode(wire).map_err(|_| Error::Wire)?;
    if p.kind != Kind::GPdu || p.sequence.is_some() || p.n_pdu.is_some() || !p.extensions.is_empty()
    {
        return Err(Error::Wire);
    }
    if p.teid != teid {
        return Err(Error::Teid);
    }
    validate_inner(p.payload, b, dir)?;
    Ok(p.payload)
}
async fn send(socket: &UdpSocket, wire: &[u8], dest: SocketAddr) -> Result<(), Error> {
    let size = timeout(TIMEOUT, socket.send_to(wire, dest))
        .await
        .map_err(|_| Error::Timeout)??;
    if size != wire.len() {
        return Err(Error::Wire);
    }
    Ok(())
}
async fn receive(
    socket: &UdpSocket,
    expected: SocketAddr,
    b: &Bearer,
    dir: Direction,
    teid: u32,
) -> Result<Vec<u8>, Error> {
    // Too-large UDP datagram is truncated to MAX_INNER+9 at worst and rejected.
    let mut buf = [0u8; MAX_INNER + 9];
    let (size, peer) = timeout(TIMEOUT, socket.recv_from(&mut buf))
        .await
        .map_err(|_| Error::Timeout)??;
    if peer != expected {
        return Err(Error::Peer);
    }
    if size > MAX_INNER + 8 {
        return Err(Error::Wire);
    }
    Ok(decode(&buf[..size], teid, b, dir)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use icell_roaming_policy::{Direction as RoamDirection, Plmn};
    fn registry() -> Registry {
        Registry::from_json(include_str!("../../roaming-policy/sample.json")).unwrap()
    }
    fn request() -> Request<'static> {
        Request {
            tenant: "host-mvno-a",
            direction: RoamDirection::Outbound,
            home: Plmn::new("001", "01").unwrap(),
            visited: Plmn::new("999", "01").unwrap(),
            partner_realm: "partner-one.lab.invalid",
            service: Service::S8,
        }
    }
    fn bearer() -> Bearer {
        Bearer {
            ebi: 5,
            ue: Ipv4Addr::new(10, 45, 0, 2),
            service_ip: Ipv4Addr::new(192, 0, 2, 1),
            sgw: EndPoint {
                interface: 4,
                teid: 0x11223344,
                address: Ipv4Addr::LOCALHOST,
            },
            pgw: EndPoint {
                interface: 5,
                teid: 0x55667788,
                address: Ipv4Addr::LOCALHOST,
            },
        }
    }
    fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, data: &[u8]) -> Vec<u8> {
        let mut ip = vec![0; 20 + 8 + data.len()];
        let len = ip.len() as u16;
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&len.to_be_bytes());
        ip[6] = 0x40;
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&src.octets());
        ip[16..20].copy_from_slice(&dst.octets());
        let c = checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        ip[20..22].copy_from_slice(&1234u16.to_be_bytes());
        ip[22..24].copy_from_slice(&4321u16.to_be_bytes());
        ip[24..26].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
        ip[28..].copy_from_slice(data);
        ip
    }
    #[tokio::test(flavor = "current_thread")]
    async fn real_bidir_udp_and_release() {
        let mut t = Tunnel::establish(&registry(), &request(), bearer())
            .await
            .unwrap();
        let b = t.bearer().unwrap();
        assert_ne!(t.endpoints().unwrap().0, t.endpoints().unwrap().1);
        assert_eq!(
            t.routing_decision().anchor_plmn,
            Plmn::new("001", "01").unwrap()
        );
        let up = ipv4(b.ue, b.service_ip, b"uplink fixture");
        let down = ipv4(b.service_ip, b.ue, b"downlink fixture");
        t.uplink(&up).await.unwrap();
        assert_eq!(t.receive_at_pgw().await.unwrap(), up);
        t.downlink(&down).await.unwrap();
        assert_eq!(t.receive_at_sgw().await.unwrap(), down);
        t.release().unwrap();
        assert!(matches!(t.uplink(&up).await, Err(Error::Inactive)));
        assert!(matches!(t.receive_at_sgw().await, Err(Error::Inactive)));
        assert!(matches!(t.release(), Err(Error::Inactive)));
    }
    #[tokio::test(flavor = "current_thread")]
    async fn wrong_directional_teid_and_wrong_outer_peer() {
        let t = Tunnel::establish(&registry(), &request(), bearer())
            .await
            .unwrap();
        let a = t.active().unwrap();
        let ip = ipv4(a.bearer.ue, a.bearer.service_ip, b"wire");
        let wrong = encode(&ip, a.bearer.sgw.teid).unwrap();
        send(&a.sgw, &wrong, a.pgw_addr).await.unwrap();
        assert!(matches!(t.receive_at_pgw().await, Err(Error::Teid)));
        let other = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        send(&other, &encode(&ip, a.bearer.pgw.teid).unwrap(), a.pgw_addr)
            .await
            .unwrap();
        assert!(matches!(t.receive_at_pgw().await, Err(Error::Peer)));
        t.uplink(&ip).await.unwrap();
        assert_eq!(t.receive_at_pgw().await.unwrap(), ip);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn rejects_invalid_inner_and_5g_qfi_extension() {
        let t = Tunnel::establish(&registry(), &request(), bearer())
            .await
            .unwrap();
        let a = t.active().unwrap();
        let bad = ipv4(Ipv4Addr::new(10, 45, 0, 3), a.bearer.service_ip, b"spoof");
        assert!(matches!(t.uplink(&bad).await, Err(Error::Inner)));
        send(
            &a.sgw,
            &encode(&bad, a.bearer.pgw.teid).unwrap(),
            a.pgw_addr,
        )
        .await
        .unwrap();
        assert!(matches!(t.receive_at_pgw().await, Err(Error::Inner)));
        let ip = ipv4(a.bearer.ue, a.bearer.service_ip, b"test");
        let wire = Packet {
            kind: Kind::GPdu,
            teid: a.bearer.pgw.teid,
            sequence: None,
            n_pdu: None,
            extensions: vec![icell_gtpu::Extension {
                kind: 0x85,
                content: &[0x10, 1],
            }],
            payload: &ip,
        }
        .encode()
        .unwrap();
        send(&a.sgw, &wire, a.pgw_addr).await.unwrap();
        assert!(matches!(t.receive_at_pgw().await, Err(Error::Wire)));
        let mut bad_checksum = ip;
        bad_checksum[8] = 63;
        assert!(matches!(t.uplink(&bad_checksum).await, Err(Error::Inner)));
    }
    #[tokio::test(flavor = "current_thread")]
    async fn policy_and_endpoint_fail_closed() {
        let reg = registry();
        let mut r = request();
        r.tenant = "host-mvno-b";
        assert!(matches!(
            Tunnel::establish(&reg, &r, bearer()).await,
            Err(Error::Policy)
        ));
        r = request();
        r.service = Service::N9;
        assert!(matches!(
            Tunnel::establish(&reg, &r, bearer()).await,
            Err(Error::Policy)
        ));
        let mut b = bearer();
        b.pgw.address = Ipv4Addr::new(192, 0, 2, 2);
        assert!(matches!(
            Tunnel::establish(&reg, &request(), b).await,
            Err(Error::InvalidBearer)
        ));
        b = bearer();
        b.pgw.interface = 4;
        assert!(matches!(
            Tunnel::establish(&reg, &request(), b).await,
            Err(Error::InvalidBearer)
        ));
    }
    #[test]
    fn ip_fragment_and_trailing_bytes_rejected() {
        let b = bearer();
        let mut ip = ipv4(b.ue, b.service_ip, b"x");
        ip[6] = 0x20;
        ip[10..12].fill(0);
        let c = checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        assert!(matches!(
            validate_inner(&ip, &b, Direction::Uplink),
            Err(Error::Inner)
        ));
        let mut ip = ipv4(b.ue, b.service_ip, b"x");
        ip.push(0);
        assert!(matches!(
            validate_inner(&ip, &b, Direction::Uplink),
            Err(Error::Inner)
        ));
    }
    #[tokio::test(flavor = "current_thread")]
    async fn actual_gtpv2c_create_modify_delete_controls_gtpu() {
        use control::{Fteid, Ie, MessageType::*, Packet as C};
        let f = |interface_type, teid| Fteid {
            interface_type,
            teid,
            ipv4: [127, 0, 0, 1],
        };
        let visited = icell_identity::Plmn::new("999", "01").unwrap();
        let cs = C {
            message_type: CreateSessionRequest,
            teid: 0,
            sequence: 1,
            ies: vec![
                Ie::imsi("001010000000001").unwrap(),
                Ie::apn("internet.mnc001.mcc001.gprs").unwrap(),
                Ie::rat_eutran().unwrap(),
                Ie::serving_network(&visited).unwrap(),
                Ie::uli_tai_ecgi(&visited, 1, 1).unwrap(),
                Ie::selection_mode(0).unwrap(),
                Ie::pdn_ipv4().unwrap(),
                Ie::paa_ipv4([0; 4]).unwrap(),
                Ie::apn_restriction(0).unwrap(),
                Ie::ambr(1000, 1000).unwrap(),
                Ie::fteid(0, f(6, 100)).unwrap(),
                Ie::bearer(vec![
                    Ie::ebi(5).unwrap(),
                    Ie::fteid(2, f(4, 101)).unwrap(),
                    Ie::bearer_qos_non_gbr(8, 9).unwrap(),
                ])
                .unwrap(),
            ],
        };
        let ca = C {
            message_type: CreateSessionResponse,
            teid: 100,
            sequence: 1,
            ies: vec![
                Ie::cause(16).unwrap(),
                Ie::fteid(1, f(7, 200)).unwrap(),
                Ie::paa_ipv4([10, 45, 0, 2]).unwrap(),
                Ie::apn_restriction(0).unwrap(),
                Ie::bearer(vec![
                    Ie::ebi(5).unwrap(),
                    Ie::cause(16).unwrap(),
                    Ie::fteid(2, f(5, 201)).unwrap(),
                    Ie::charging_id(123).unwrap(),
                ])
                .unwrap(),
            ],
        };
        let cs = C::decode(&cs.encode().unwrap()).unwrap();
        let ca = C::decode(&ca.encode().unwrap()).unwrap();
        let r = request();
        let reg = registry();
        let mut t =
            Tunnel::establish_from_exchange(&reg, &r, &cs, &ca, Ipv4Addr::new(192, 0, 2, 1))
                .await
                .unwrap();
        let b = t.bearer().unwrap();
        assert_eq!(b.sgw.teid, 101);
        assert_eq!(b.pgw.teid, 201);
        let up = ipv4(b.ue, b.service_ip, b"create exchange");
        t.uplink(&up).await.unwrap();
        assert_eq!(t.receive_at_pgw().await.unwrap(), up);
        let m = C {
            message_type: ModifyBearerRequest,
            teid: 200,
            sequence: 2,
            ies: vec![
                Ie::fteid(0, f(6, 100)).unwrap(),
                Ie::bearer(vec![Ie::ebi(5).unwrap(), Ie::fteid(1, f(4, 102)).unwrap()]).unwrap(),
            ],
        };
        let a = C {
            message_type: ModifyBearerResponse,
            teid: 100,
            sequence: 2,
            ies: vec![
                Ie::cause(16).unwrap(),
                Ie::bearer(vec![Ie::ebi(5).unwrap(), Ie::cause(16).unwrap()]).unwrap(),
            ],
        };
        let m = C::decode(&m.encode().unwrap()).unwrap();
        let a = C::decode(&a.encode().unwrap()).unwrap();
        t.modify_from_exchange(&m, &a).unwrap();
        assert_eq!(t.bearer().unwrap().sgw.teid, 102);
        assert!(matches!(
            t.modify_from_exchange(&m, &a),
            Err(Error::Control)
        ));
        let down = ipv4(b.service_ip, b.ue, b"modified bearer");
        let endpoint = t.active().unwrap();
        send(
            &endpoint.pgw,
            &encode(&down, 101).unwrap(),
            endpoint.sgw_addr,
        )
        .await
        .unwrap();
        assert!(matches!(t.receive_at_sgw().await, Err(Error::Teid)));
        t.downlink(&down).await.unwrap();
        assert_eq!(t.receive_at_sgw().await.unwrap(), down);
        let d = C {
            message_type: DeleteSessionRequest,
            teid: 200,
            sequence: 3,
            ies: vec![Ie::ebi(5).unwrap()],
        };
        let da = C {
            message_type: DeleteSessionResponse,
            teid: 100,
            sequence: 3,
            ies: vec![Ie::cause(16).unwrap()],
        };
        let d = C::decode(&d.encode().unwrap()).unwrap();
        let da = C::decode(&da.encode().unwrap()).unwrap();
        t.release_from_exchange(&d, &da).unwrap();
        assert!(matches!(t.downlink(&down).await, Err(Error::Inactive)));
    }
}
