//! Explicitly provisioned IPv4 GTP-U N9 link for two isolated lab UPFs.
//! No TUN device, kernel forwarding, routing changes, or external socket traffic.
#![forbid(unsafe_code)]
use icell_gtpu::{Direction, Extension, Kind, Packet, PDU_SESSION_CONTAINER};
use icell_roaming_policy::{Breakout, Direction as RoamingDirection, Registry, Request, Service};
use std::{
    collections::BTreeMap,
    fmt, io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    time::Duration,
};

pub const GTP_U_PORT: u16 = 2152;
pub const MAX_SESSIONS: usize = 128;
pub const MAX_INNER_BYTES: usize = 1500;
const MAX_DATAGRAM: usize = MAX_INNER_BYTES + 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Visited,
    Home,
}

/// Locally trusted control-plane binding; not learned from any incoming datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionSpec {
    pub session_id: u64,
    pub ue_ipv4: Ipv4Addr,
    pub data_peer_ipv4: Ipv4Addr,
    pub visited: SocketAddrV4,
    pub home: SocketAddrV4,
    /// TEID allocated by the home UPF, used for visited-to-home datagrams.
    pub uplink_teid: u32,
    /// TEID allocated by the visited UPF, used for home-to-visited datagrams.
    pub downlink_teid: u32,
    pub qfi: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Io(io::ErrorKind),
    PolicyDenied,
    InvalidSpec,
    Limit,
    Duplicate,
    UnknownSession,
    WrongPeer,
    WrongTeid,
    WrongQfi,
    WrongDirection,
    WrongInnerAddress,
    MalformedInner,
    MalformedGtpu,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "N9 lab: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e.kind())
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received {
    pub session_id: u64,
    pub direction: Direction,
    pub payload: Vec<u8>,
}

/// One local UPF side; private socket and bounded explicit provisioning table.
pub struct Endpoint {
    role: Role,
    socket: UdpSocket,
    address: SocketAddrV4,
    sessions: BTreeMap<u64, SessionSpec>,
}
impl Role {
    fn local(self, s: &SessionSpec) -> SocketAddrV4 {
        match self {
            Self::Visited => s.visited,
            Self::Home => s.home,
        }
    }
    fn peer(self, s: &SessionSpec) -> SocketAddrV4 {
        match self {
            Self::Visited => s.home,
            Self::Home => s.visited,
        }
    }
    fn tx_direction(self) -> Direction {
        match self {
            Self::Visited => Direction::Uplink,
            Self::Home => Direction::Downlink,
        }
    }
    fn rx_direction(self) -> Direction {
        match self {
            Self::Visited => Direction::Downlink,
            Self::Home => Direction::Uplink,
        }
    }
    fn policy_direction(self) -> RoamingDirection {
        match self {
            Self::Visited => RoamingDirection::Inbound,
            Self::Home => RoamingDirection::Outbound,
        }
    }
}

impl Endpoint {
    /// Bound address may use port zero for fixture tests, never a wildcard or external address.
    pub fn bind(role: Role, address: SocketAddrV4) -> Result<Self, Error> {
        if !address.ip().is_loopback() {
            return Err(Error::InvalidSpec);
        }
        let socket = UdpSocket::bind(address)?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        let SocketAddr::V4(address) = socket.local_addr()? else {
            return Err(Error::InvalidSpec);
        };
        Ok(Self {
            role,
            socket,
            address,
            sessions: BTreeMap::new(),
        })
    }
    pub fn local_addr(&self) -> SocketAddrV4 {
        self.address
    }
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Caller must supply an authenticated local tenant/partner policy context
    /// from control-plane provisioning. This crate does not authenticate a real
    /// network identity, and loopback source addresses are not cryptographic authentication.
    pub fn provision(
        &mut self,
        registry: &Registry,
        request: &Request<'_>,
        spec: SessionSpec,
    ) -> Result<(), Error> {
        if request.service != Service::N9 || request.direction != self.role.policy_direction() {
            return Err(Error::PolicyDenied);
        }
        let decision = registry
            .authorize(request)
            .map_err(|_| Error::PolicyDenied)?;
        if decision.breakout != Breakout::HomeRouted || decision.anchor_plmn != request.home {
            return Err(Error::PolicyDenied);
        }
        if self.role.local(&spec) != self.address
            || !spec.visited.ip().is_loopback()
            || !spec.home.ip().is_loopback()
            || spec.visited.port() == 0
            || spec.home.port() == 0
            || spec.visited == spec.home
            || spec.session_id == 0
            || spec.uplink_teid == 0
            || spec.downlink_teid == 0
            || !(1..=63).contains(&spec.qfi)
            || !spec.ue_ipv4.is_private()
            || !lab_data_peer(spec.data_peer_ipv4)
            || spec.ue_ipv4 == spec.data_peer_ipv4
        {
            return Err(Error::InvalidSpec);
        }
        if self.sessions.contains_key(&spec.session_id)
            || self.sessions.values().any(|s| {
                s.ue_ipv4 == spec.ue_ipv4
                    || s.uplink_teid == spec.uplink_teid
                    || s.downlink_teid == spec.downlink_teid
            })
        {
            return Err(Error::Duplicate);
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(Error::Limit);
        }
        self.sessions.insert(spec.session_id, spec);
        Ok(())
    }
    pub fn remove(&mut self, session_id: u64) -> Result<(), Error> {
        self.sessions
            .remove(&session_id)
            .ok_or(Error::UnknownSession)?;
        Ok(())
    }
    /// Validate the inner UE and fixture data-peer addresses and send one real GTP-U UDP datagram.
    pub fn send(&self, session_id: u64, inner: &[u8]) -> Result<(), Error> {
        let spec = self
            .sessions
            .get(&session_id)
            .ok_or(Error::UnknownSession)?;
        let direction = self.role.tx_direction();
        validate_inner(inner, spec, direction)?;
        let bytes = encapsulate(spec, direction, inner)?;
        let n = self.socket.send_to(&bytes, self.role.peer(spec))?;
        if n != bytes.len() {
            return Err(Error::Io(io::ErrorKind::WriteZero));
        }
        Ok(())
    }
    /// Receive exactly one datagram and reject any unprovisioned source, TEID, QFI,
    /// direction or inner IPv4 address. No external forwarding occurs.
    pub fn recv(&self) -> Result<Received, Error> {
        let mut buffer = [0u8; MAX_DATAGRAM + 1];
        let (n, peer) = self.socket.recv_from(&mut buffer)?;
        if n > MAX_DATAGRAM {
            return Err(Error::Limit);
        }
        let SocketAddr::V4(peer) = peer else {
            return Err(Error::WrongPeer);
        };
        if !self.sessions.values().any(|s| self.role.peer(s) == peer) {
            return Err(Error::WrongPeer);
        }
        let bytes = &buffer[..n];
        let packet = Packet::decode(bytes).map_err(|_| Error::MalformedGtpu)?;
        if packet.kind != Kind::GPdu
            || packet.sequence.is_some()
            || packet.n_pdu.is_some()
            || packet.extensions.len() != 1
            || packet.extensions[0].kind != PDU_SESSION_CONTAINER
            || packet.encode().map_err(|_| Error::MalformedGtpu)? != bytes
        {
            return Err(Error::MalformedGtpu);
        }
        let direction = self.role.rx_direction();
        let spec = self
            .sessions
            .values()
            .find(|s| teid(s, direction) == packet.teid)
            .ok_or(Error::WrongTeid)?;
        if self.role.peer(spec) != peer {
            return Err(Error::WrongPeer);
        }
        let info = packet.extensions[0]
            .session_info()
            .map_err(|_| Error::MalformedGtpu)?
            .ok_or(Error::MalformedGtpu)?;
        if info.direction != direction {
            return Err(Error::WrongDirection);
        }
        if info.qfi != spec.qfi {
            return Err(Error::WrongQfi);
        }
        if info.reflective_qos {
            return Err(Error::MalformedGtpu);
        }
        validate_inner(packet.payload, spec, direction)?;
        Ok(Received {
            session_id: spec.session_id,
            direction,
            payload: packet.payload.to_vec(),
        })
    }
}
fn teid(s: &SessionSpec, d: Direction) -> u32 {
    match d {
        Direction::Uplink => s.uplink_teid,
        Direction::Downlink => s.downlink_teid,
    }
}
fn encapsulate(spec: &SessionSpec, direction: Direction, inner: &[u8]) -> Result<Vec<u8>, Error> {
    let contents = [
        if direction == Direction::Uplink {
            0x10
        } else {
            0
        },
        spec.qfi,
    ];
    Packet {
        kind: Kind::GPdu,
        teid: teid(spec, direction),
        sequence: None,
        n_pdu: None,
        extensions: vec![Extension {
            kind: PDU_SESSION_CONTAINER,
            content: &contents,
        }],
        payload: inner,
    }
    .encode()
    .map_err(|_| Error::MalformedGtpu)
}
fn lab_data_peer(addr: Ipv4Addr) -> bool {
    let octets = addr.octets();
    addr.is_private()
        || matches!(
            octets,
            [192, 0, 2, 1..=254] | [198, 51, 100, 1..=254] | [203, 0, 113, 1..=254]
        )
}
fn ipv4_checksum(bytes: &[u8]) -> bool {
    let mut sum: u32 = bytes
        .chunks_exact(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}
fn validate_inner(inner: &[u8], s: &SessionSpec, direction: Direction) -> Result<(), Error> {
    if !(20..=MAX_INNER_BYTES).contains(&inner.len()) {
        return Err(Error::Limit);
    }
    // Lab profile permits exactly 20-byte IPv4 header, DF only, and no fragments.
    if inner[0] != 0x45
        || usize::from(u16::from_be_bytes([inner[2], inner[3]])) != inner.len()
        || (u16::from_be_bytes([inner[6], inner[7]]) & 0xbfff) != 0
        || inner[8] == 0
        || !ipv4_checksum(&inner[..20])
    {
        return Err(Error::MalformedInner);
    }
    let src = Ipv4Addr::new(inner[12], inner[13], inner[14], inner[15]);
    let dst = Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]);
    let expected = match direction {
        Direction::Uplink => (s.ue_ipv4, s.data_peer_ipv4),
        Direction::Downlink => (s.data_peer_ipv4, s.ue_ipv4),
    };
    if (src, dst) != expected {
        return Err(Error::WrongInnerAddress);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use icell_roaming_policy::Plmn;
    fn registry() -> Registry {
        Registry::from_json(include_str!("../fixtures/policy.json")).unwrap()
    }
    fn request(role: Role) -> Request<'static> {
        let (tenant, direction, peer) = match role {
            Role::Visited => ("visited", RoamingDirection::Inbound, "home.lab.invalid"),
            Role::Home => ("home", RoamingDirection::Outbound, "visited.lab.invalid"),
        };
        Request {
            tenant,
            direction,
            home: Plmn::new("999", "70").unwrap(),
            visited: Plmn::new("999", "71").unwrap(),
            partner_realm: peer,
            service: Service::N9,
        }
    }
    fn addr() -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
    }
    fn fixture() -> (Endpoint, Endpoint, SessionSpec) {
        let mut visited = Endpoint::bind(Role::Visited, addr()).unwrap();
        let mut home = Endpoint::bind(Role::Home, addr()).unwrap();
        let spec = SessionSpec {
            session_id: 7,
            ue_ipv4: Ipv4Addr::new(10, 45, 0, 2),
            data_peer_ipv4: Ipv4Addr::new(192, 0, 2, 5),
            visited: visited.local_addr(),
            home: home.local_addr(),
            uplink_teid: 0x01020304,
            downlink_teid: 0x10203040,
            qfi: 9,
        };
        let r = registry();
        visited
            .provision(&r, &request(Role::Visited), spec)
            .unwrap();
        home.provision(&r, &request(Role::Home), spec).unwrap();
        (visited, home, spec)
    }
    fn hex(s: &str) -> Vec<u8> {
        s.trim()
            .as_bytes()
            .chunks_exact(2)
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect()
    }
    fn ul() -> Vec<u8> {
        hex(include_str!("../fixtures/uplink-inner.hex"))
    }
    fn dl() -> Vec<u8> {
        hex(include_str!("../fixtures/downlink-inner.hex"))
    }
    #[test]
    fn independent_wire_fixture_and_both_udp_directions() {
        let (visited, home, spec) = fixture();
        assert_eq!(
            encapsulate(&spec, Direction::Uplink, &ul()).unwrap(),
            hex(include_str!("../fixtures/uplink-gtpu.hex"))
        );
        assert_eq!(
            encapsulate(&spec, Direction::Downlink, &dl()).unwrap(),
            hex(include_str!("../fixtures/downlink-gtpu.hex"))
        );
        visited.send(7, &ul()).unwrap();
        assert_eq!(
            home.recv().unwrap(),
            Received {
                session_id: 7,
                direction: Direction::Uplink,
                payload: ul()
            }
        );
        home.send(7, &dl()).unwrap();
        assert_eq!(
            visited.recv().unwrap(),
            Received {
                session_id: 7,
                direction: Direction::Downlink,
                payload: dl()
            }
        );
    }
    #[test]
    fn rejects_unknown_peer_teid_qfi_direction_and_inner_spoof() {
        let (visited, home, spec) = fixture();
        let packet = encapsulate(&spec, Direction::Uplink, &ul()).unwrap();
        let attacker = UdpSocket::bind(addr()).unwrap();
        attacker.send_to(&packet, home.local_addr()).unwrap();
        assert_eq!(home.recv(), Err(Error::WrongPeer));
        let mut wrong = packet.clone();
        wrong[7] ^= 1;
        visited.socket.send_to(&wrong, home.local_addr()).unwrap();
        assert_eq!(home.recv(), Err(Error::WrongTeid));
        let mut wrong = packet.clone();
        wrong[14] = 8;
        visited.socket.send_to(&wrong, home.local_addr()).unwrap();
        assert_eq!(home.recv(), Err(Error::WrongQfi));
        let mut wrong = packet.clone();
        wrong[13] = 0;
        visited.socket.send_to(&wrong, home.local_addr()).unwrap();
        assert_eq!(home.recv(), Err(Error::WrongDirection));
        let wrong = encapsulate(&spec, Direction::Uplink, &dl()).unwrap();
        visited.socket.send_to(&wrong, home.local_addr()).unwrap();
        assert_eq!(home.recv(), Err(Error::WrongInnerAddress));
        assert_eq!(visited.send(7, &dl()), Err(Error::WrongInnerAddress));
        let mut damaged = ul();
        damaged[10] ^= 1;
        assert_eq!(visited.send(7, &damaged), Err(Error::MalformedInner));
        visited
            .socket
            .send_to(&[0; MAX_DATAGRAM + 1], home.local_addr())
            .unwrap();
        assert_eq!(home.recv(), Err(Error::Limit));
    }
    #[test]
    fn provisioning_rejects_unapproved_and_nonloopback() {
        let (mut visited, home, spec) = fixture();
        assert!(matches!(
            Endpoint::bind(Role::Home, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            Err(Error::InvalidSpec)
        ));
        let mut new = spec;
        new.session_id = 8;
        new.ue_ipv4 = Ipv4Addr::new(10, 45, 0, 3);
        new.uplink_teid += 1;
        new.downlink_teid += 1;
        assert_eq!(
            visited.provision(&registry(), &request(Role::Home), new),
            Err(Error::PolicyDenied)
        );
        let mut wrong = request(Role::Visited);
        wrong.service = Service::S8;
        assert_eq!(
            visited.provision(&registry(), &wrong, new),
            Err(Error::PolicyDenied)
        );
        let mut wrong = request(Role::Visited);
        wrong.partner_realm = "unknown.lab.invalid";
        assert_eq!(
            visited.provision(&registry(), &wrong, new),
            Err(Error::PolicyDenied)
        );
        let mut bad = new;
        bad.home = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 5), 2152);
        assert_eq!(
            visited.provision(&registry(), &request(Role::Visited), bad),
            Err(Error::InvalidSpec)
        );
        let mut bad = new;
        bad.data_peer_ipv4 = Ipv4Addr::new(8, 8, 8, 8);
        assert_eq!(
            visited.provision(&registry(), &request(Role::Visited), bad),
            Err(Error::InvalidSpec)
        );
        let mut bad = new;
        bad.qfi = 0;
        assert_eq!(
            visited.provision(&registry(), &request(Role::Visited), bad),
            Err(Error::InvalidSpec)
        );
        let mut bad = new;
        bad.uplink_teid = spec.uplink_teid;
        assert_eq!(
            visited.provision(&registry(), &request(Role::Visited), bad),
            Err(Error::Duplicate)
        );
        visited.remove(7).unwrap();
        assert_eq!(visited.send(7, &ul()), Err(Error::UnknownSession));
        home.send(7, &dl()).unwrap();
        assert_eq!(visited.recv(), Err(Error::WrongPeer));
    }
    #[test]
    fn bounded_session_table() {
        let mut visited = Endpoint::bind(Role::Visited, addr()).unwrap();
        let home = Endpoint::bind(Role::Home, addr()).unwrap();
        let r = registry();
        let req = request(Role::Visited);
        for i in 1..=MAX_SESSIONS + 1 {
            let spec = SessionSpec {
                session_id: i as u64,
                ue_ipv4: Ipv4Addr::new(10, 46, 0, i as u8),
                data_peer_ipv4: Ipv4Addr::new(192, 0, 2, 5),
                visited: visited.local_addr(),
                home: home.local_addr(),
                uplink_teid: i as u32,
                downlink_teid: i as u32 + 500,
                qfi: 9,
            };
            let result = visited.provision(&r, &req, spec);
            assert_eq!(
                result,
                if i <= MAX_SESSIONS {
                    Ok(())
                } else {
                    Err(Error::Limit)
                }
            );
        }
        assert_eq!(visited.session_count(), MAX_SESSIONS);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_alias_test {
    use super::*;
    #[test]
    fn conventional_port_on_distinct_loopback_aliases() {
        // Two separate 127/8 addresses can bind the conventional port on
        // Linux. No system interface changes or published ports required.
        let a = Endpoint::bind(
            Role::Visited,
            SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), GTP_U_PORT),
        )
        .unwrap();
        let b = Endpoint::bind(
            Role::Home,
            SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 3), GTP_U_PORT),
        )
        .unwrap();
        assert_ne!(a.local_addr(), b.local_addr());
        assert_eq!(a.local_addr().port(), GTP_U_PORT);
        assert_eq!(b.local_addr().port(), GTP_U_PORT);
    }
}
