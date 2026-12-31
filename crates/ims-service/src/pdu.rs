//! Synthetic private IPv4 IMS-access bridge, authorized N3 GTP-U only.
//! No raw OS forwarding, production IMS security association or native UE claim.
use super::*;
use icell_gtpu::Packet;
use icell_session::{Manager, Resources, State};
use std::net::{IpAddr, SocketAddrV4};

pub struct Binding {
    pub resources: Resources,
    /// Trusted subscriber profile associated with the already authorized PDU.
    pub public_identity: String,
    /// Exact configured simulated RAN outer UDP socket, not packet-supplied.
    pub ran: SocketAddrV4,
}
pub struct Access<B: Backend> {
    service: Service<B>,
    pcscf: SocketAddrV4,
    gtp: UdpSocket,
    bindings: HashMap<Ipv4Addr, Binding>,
}
fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for c in bytes.chunks(2) {
        sum += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
fn udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp: &[u8]) -> u16 {
    let mut v = Vec::with_capacity(12 + udp.len());
    v.extend(src.octets());
    v.extend(dst.octets());
    v.extend([0, 17]);
    v.extend((udp.len() as u16).to_be_bytes());
    v.extend_from_slice(udp);
    checksum(&v)
}
pub(crate) fn inner_udp(ip: &[u8]) -> Result<(SocketAddrV4, SocketAddrV4, &[u8]), Error> {
    // UPF already validates actual IPv4 length/checksum and nonfragmentation.
    if ip.len() < 28 || ip.len() > MAX || ip[0] != 0x45 || ip[9] != 17 {
        return Err(Error::Invalid);
    }
    let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    let udp = &ip[20..];
    let port = |i| u16::from_be_bytes([udp[i], udp[i + 1]]);
    let sp = port(0);
    let dp = port(2);
    if sp < 1024
        || dp < 1024
        || port(4) as usize != udp.len()
        || (port(6) != 0 && udp_checksum(src, dst, udp) != 0)
    {
        return Err(Error::Invalid);
    }
    Ok((
        SocketAddrV4::new(src, sp),
        SocketAddrV4::new(dst, dp),
        &udp[8..],
    ))
}
/// Generate IPv4 UDP (checksummed) only inside a synthetic GTP user plane.
pub fn udp_packet(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Result<Vec<u8>, Error> {
    if payload.len() + 28 > MAX || src.port() < 1024 || dst.port() < 1024 {
        return Err(Error::Invalid);
    }
    let mut ip = vec![0; 28 + payload.len()];
    let len = ip.len() as u16;
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&len.to_be_bytes());
    ip[6] = 0x40;
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src.ip().octets());
    ip[16..20].copy_from_slice(&dst.ip().octets());
    let c = checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip[20..22].copy_from_slice(&src.port().to_be_bytes());
    ip[22..24].copy_from_slice(&dst.port().to_be_bytes());
    ip[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    ip[28..].copy_from_slice(payload);
    let c = udp_checksum(*src.ip(), *dst.ip(), &ip[20..]);
    ip[26..28].copy_from_slice(&if c == 0 { 0xffffu16 } else { c }.to_be_bytes());
    Ok(ip)
}
impl<B: Backend> Access<B> {
    /// The bindings are supplied by trusted subscription+SMF control plane,
    /// never discovered from SIP identity fields or GTP payload.
    pub async fn bind(
        config: Config,
        backend: B,
        pcscf: SocketAddrV4,
        bindings: Vec<Binding>,
    ) -> Result<Self, Error> {
        if !pcscf.ip().is_private()
            || pcscf.port() < 1024
            || bindings.is_empty()
            || bindings.len() > LIMIT
        {
            return Err(Error::Policy);
        }
        let mut service = Service::bind(config, backend).await?;
        service.virtual_pcscf = Some(SocketAddr::V4(pcscf));
        let mut bound = HashMap::new();
        let mut public = std::collections::HashSet::new();
        for b in bindings {
            if b.resources.default_five_qi != 5
                || !b.resources.ue_ipv4.is_private()
                || b.resources.ue_ipv4 == *pcscf.ip()
                || *b.ran.ip() != Ipv4Addr::LOCALHOST
                || b.ran.port() < 1024
                || !service.subscribers.contains_key(&b.public_identity)
                || !public.insert(b.public_identity.clone())
                || bound.insert(b.resources.ue_ipv4, b).is_some()
            {
                return Err(Error::Policy);
            }
        }
        Ok(Self {
            service,
            pcscf,
            gtp: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?,
            bindings: bound,
        })
    }
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.gtp.local_addr()?)
    }
    pub fn registered(&self, aor: &str) -> bool {
        self.service.registered(aor)
    }
    pub fn media_binding(&self, id: &str) -> Option<MediaBinding> {
        self.service.media_binding(id)
    }
    fn active(&self, manager: &Manager, ip: Ipv4Addr) -> Result<&Binding, Error> {
        let b = self.bindings.get(&ip).ok_or(Error::Policy)?;
        match manager.active_by_teid(b.resources.upf_teid) {
            Some(State::Active { resources, ran })
                if resources == b.resources && ran.ip == *b.ran.ip() =>
            {
                Ok(b)
            }
            _ => Err(Error::Policy),
        }
    }
    /// Receive one genuine outer GTP-U datagram at the synthetic UPF endpoint;
    /// validate active PDU ownership, exact outer RAN endpoint and UDP scope,
    /// route only SIP to configured P-CSCF or RTP to confirmed media peer.
    pub async fn step(&mut self, manager: &Manager) -> Result<(), Error> {
        let mut buf = [0u8; MAX + 64];
        let (n, peer) = timeout(Duration::from_secs(3), self.gtp.recv_from(&mut buf))
            .await
            .map_err(|_| Error::Timeout)??;
        let IpAddr::V4(p) = peer.ip() else {
            return Err(Error::Policy);
        };
        let gtp = Packet::decode(&buf[..n]).map_err(|_| Error::Invalid)?;
        let ip = icell_upf_packet::uplink(manager, p, &buf[..n]).map_err(|_| Error::Policy)?;
        let (src, dst, payload) = inner_udp(ip)?;
        let b = self.active(manager, *src.ip())?;
        if peer != SocketAddr::V4(b.ran) || gtp.teid != b.resources.upf_teid {
            return Err(Error::Policy);
        }
        let public_identity = b.public_identity.clone();
        self.service.prune();
        let (next, wire) = if dst == self.pcscf {
            let m = Message::parse(payload)?;
            let identity = match m.start() {
                StartLine::Request { .. } => addr(one(&m, "from")?)?,
                StartLine::Response { .. } => addr(one(&m, "to")?)?,
            };
            if identity != public_identity {
                return Err(Error::Policy);
            }
            let (target, data) = self.service.dispatch(&m, SocketAddr::V4(src)).await?;
            let SocketAddr::V4(target) = target else {
                return Err(Error::Policy);
            };
            (target, udp_packet(self.pcscf, target, &data)?)
        } else {
            // RTP is allowed only when exact private UE media endpoints are
            // currently bound to a confirmed call. This bridge doesn't claim
            // dedicated 5QI1 bearer setup, SRTP or audio codecs.
            let packet = icell_rtp::Packet::decode(payload).map_err(|_| Error::Invalid)?;
            let from = SocketAddr::V4(src);
            let to = SocketAddr::V4(dst);
            let allowed = self.service.calls.keys().any(|id| {
                self.service.media_binding(id).is_some_and(|m| {
                    m.payload_type == packet.payload_type
                        && ((m.caller == from && m.callee == to)
                            || (m.callee == from && m.caller == to))
                })
            });
            if !allowed {
                return Err(Error::Policy);
            }
            (dst, ip.to_vec())
        };
        let target = self.active(manager, *next.ip())?;
        let down = icell_upf_packet::downlink(manager, &wire).map_err(|_| Error::Policy)?;
        if down.ran_ip != *target.ran.ip() {
            return Err(Error::Policy);
        }
        timeout(
            Duration::from_secs(3),
            self.gtp.send_to(&down.datagram, target.ran),
        )
        .await
        .map_err(|_| Error::Timeout)??;
        Ok(())
    }
}
