//! Trusted isolated UPF DN-adapter ingress. Not general IP routing or standardized N6.
use super::*;
use crate::pdu::{inner_udp, udp_packet};
use std::collections::HashSet;

pub struct Adapter<B: Backend> {
    service: Service<B>,
    pcscf: SocketAddrV4,
    socket: UdpSocket,
    upf: SocketAddrV4,
    identities: HashMap<Ipv4Addr, String>,
    relay_port: u16,
}
impl<B: Backend> Adapter<B> {
    pub async fn bind(
        config: Config,
        backend: B,
        bind: SocketAddrV4,
        upf: SocketAddrV4,
        pcscf: SocketAddrV4,
        identities: Vec<(Ipv4Addr, String)>,
        relay_port: u16,
    ) -> Result<Self, Error> {
        if !bind.ip().is_loopback()
            || !upf.ip().is_loopback()
            || bind.port() == 0
            || upf.port() == 0
            || bind == upf
            || !pcscf.ip().is_private()
            || pcscf.port() < 1024
            || relay_port < 1024
            || relay_port == pcscf.port()
            || identities.len() != 2
        {
            return Err(Error::Policy);
        }
        let mut service = Service::bind(config, backend).await?;
        service.virtual_pcscf = Some(SocketAddr::V4(pcscf));
        let mut map = HashMap::new();
        let mut ids = HashSet::new();
        for (ip, id) in identities {
            if !ip.is_private()
                || ip == *pcscf.ip()
                || !service.subscribers.contains_key(&id)
                || !ids.insert(id.clone())
                || map.insert(ip, id).is_some()
            {
                return Err(Error::Policy);
            }
        }
        Ok(Self {
            service,
            pcscf,
            socket: UdpSocket::bind(bind).await?,
            upf,
            identities: map,
            relay_port,
        })
    }
    pub async fn step(&mut self) -> Result<(), Error> {
        let mut b = [0; MAX + 1];
        let (n, peer) = timeout(Duration::from_secs(3), self.socket.recv_from(&mut b))
            .await
            .map_err(|_| Error::Timeout)??;
        if peer != SocketAddr::V4(self.upf) || n > MAX {
            return Err(Error::Policy);
        }
        let (src, dst, payload) = inner_udp(&b[..n])?;
        let id = self.identities.get(src.ip()).ok_or(Error::Policy)?.clone();
        if dst.ip() != self.pcscf.ip() {
            return Err(Error::Policy);
        }
        self.service.prune();
        let wire = if dst == self.pcscf {
            let m = Message::parse(payload)?;
            let identity = match m.start() {
                StartLine::Request { .. } => addr(one(&m, "from")?)?,
                StartLine::Response { .. } => addr(one(&m, "to")?)?,
            };
            if identity != id {
                return Err(Error::Policy);
            }
            let (target, out) = self.service.dispatch(&m, SocketAddr::V4(src)).await?;
            let SocketAddr::V4(target) = target else {
                return Err(Error::Policy);
            };
            if !self.identities.contains_key(target.ip()) {
                return Err(Error::Policy);
            }
            udp_packet(self.pcscf, target, &out)?
        } else if dst.port() == self.relay_port {
            // Deliberately explicit synthetic media relay, not an SDP rewriting SBC.
            let p = icell_rtp::Packet::decode(payload).map_err(|_| Error::Invalid)?;
            let mut targets = self
                .service
                .calls
                .keys()
                .filter_map(|id| self.service.media_binding(id))
                .filter_map(|m| {
                    if m.payload_type != p.payload_type {
                        None
                    } else if m.caller == SocketAddr::V4(src) {
                        Some(m.callee)
                    } else if m.callee == SocketAddr::V4(src) {
                        Some(m.caller)
                    } else {
                        None
                    }
                });
            let Some(SocketAddr::V4(target)) = targets.next() else {
                return Err(Error::Policy);
            };
            if targets.next().is_some() || !self.identities.contains_key(target.ip()) {
                return Err(Error::Policy);
            }
            udp_packet(
                SocketAddrV4::new(*self.pcscf.ip(), self.relay_port),
                target,
                payload,
            )?
        } else {
            return Err(Error::Policy);
        };
        self.socket.send_to(&wire, self.upf).await?;
        Ok(())
    }
}
