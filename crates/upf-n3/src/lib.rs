#![forbid(unsafe_code)]
//! Session-bound N3 UDP packet endpoint. The initial routed service is an
//! IPv4 ICMP echo endpoint at the session gateway; no public IP forwarding,
//! arbitrary destinations, raw sockets, NAT or OS route mutation.
use icell_gtpu::Packet;
use icell_session::{Manager, State};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
};
use tokio::{net::UdpSocket, sync::Mutex};
const MAX: usize = 65535;
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    NonLoopback,
    WrongPeer,
    Wire,
    Inactive,
    NotEcho,
    Packet(icell_upf_packet::Error),
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
fn sum(bytes: &[u8]) -> u16 {
    let mut total: u32 = bytes
        .chunks(2)
        .map(|v| u32::from(u16::from_be_bytes([v[0], *v.get(1).unwrap_or(&0)])))
        .sum();
    while total >> 16 != 0 {
        total = (total & 0xffff) + (total >> 16);
    }
    !(total as u16)
}
/// Parse validated IPv4 payload; accept only ICMPv4 echo request to this UE's
/// configured gateway, verify ICMP checksum and preserve echo id/seq/data.
fn echo(inner: &[u8], gateway: Ipv4Addr) -> Result<Vec<u8>, Error> {
    if inner.len() < 28
        || inner[0] != 0x45
        || inner[9] != 1
        || inner[16..20] != gateway.octets()
        || inner[20] != 8
        || inner[21] != 0
        || sum(&inner[20..]) != 0
    {
        return Err(Error::NotEcho);
    }
    let mut out = inner.to_vec();
    out[8] = 64;
    out[10..12].fill(0);
    out[12..16].copy_from_slice(&inner[16..20]);
    out[16..20].copy_from_slice(&inner[12..16]);
    out[20] = 0;
    out[22..24].fill(0);
    let icmp = sum(&out[20..]);
    out[22..24].copy_from_slice(&icmp.to_be_bytes());
    let ip = sum(&out[..20]);
    out[10..12].copy_from_slice(&ip.to_be_bytes());
    Ok(out)
}
/// Pure session/peer check used by both sync and async UDP transport. The
/// downlink address is derived from installed session state, not packet input.
pub fn process(
    manager: &Manager,
    source: SocketAddrV4,
    peer: SocketAddrV4,
    wire: &[u8],
) -> Result<Vec<u8>, Error> {
    if source != peer {
        return Err(Error::WrongPeer);
    }
    if !peer.ip().is_loopback() || peer.port() == 0 {
        return Err(Error::NonLoopback);
    }
    let p = Packet::decode(wire).map_err(|_| Error::Wire)?;
    let Some(State::Active { resources, .. }) = manager.active_by_teid(p.teid) else {
        return Err(Error::Inactive);
    };
    let inner = icell_upf_packet::uplink(manager, *source.ip(), wire).map_err(Error::Packet)?;
    let reply = echo(inner, resources.gateway)?;
    let down = icell_upf_packet::downlink(manager, &reply).map_err(Error::Packet)?;
    if down.ran_ip != *peer.ip() {
        return Err(Error::WrongPeer);
    }
    Ok(down.datagram)
}
/// One actual packet transaction for a synchronous AMF integration harness.
/// Configure socket read deadline before calling. No traffic is sent on error.
pub fn serve_one(
    socket: &std::net::UdpSocket,
    manager: &Manager,
    expected_peer: SocketAddrV4,
) -> Result<(), Error> {
    if !socket.local_addr()?.ip().is_loopback() {
        return Err(Error::NonLoopback);
    }
    let mut buffer = vec![0u8; MAX + 1];
    let (n, source) = socket.recv_from(&mut buffer)?;
    let SocketAddr::V4(source) = source else {
        return Err(Error::WrongPeer);
    };
    if n > MAX {
        return Err(Error::Wire);
    }
    let reply = process(manager, source, expected_peer, &buffer[..n])?;
    if socket.send_to(&reply, expected_peer)? != reply.len() {
        return Err(Error::Wire);
    }
    Ok(())
}
/// Persistent endpoint. Session Manager is shared with authorized SMF;
/// rejected data never leaves the socket and cannot shut down the listener.
pub async fn serve(
    socket: UdpSocket,
    manager: Arc<Mutex<Manager>>,
    expected_peer: SocketAddrV4,
) -> Result<(), Error> {
    if !socket.local_addr()?.ip().is_loopback()
        || !expected_peer.ip().is_loopback()
        || expected_peer.port() == 0
    {
        return Err(Error::NonLoopback);
    }
    let mut buffer = vec![0u8; MAX + 1];
    loop {
        let (n, src) = socket.recv_from(&mut buffer).await?;
        let SocketAddr::V4(source) = src else {
            continue;
        };
        if n > MAX {
            continue;
        }
        let response = {
            let m = manager.lock().await;
            process(&m, source, expected_peer, &buffer[..n])
        };
        if let Ok(reply) = response {
            let _ = socket.send_to(&reply, expected_peer).await?;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use icell_gtpu::{Extension, Kind, PDU_SESSION_CONTAINER};
    use icell_identity::Supi;
    use icell_session::{Authorization, DnnPolicy, RanPeer, SessionKey, Slice};
    fn setup() -> (Manager, SessionKey, icell_session::Resources) {
        let mut m = Manager::new("10.45.0.0".parse().unwrap(), 24, 1).unwrap();
        let s = Supi::from_imsi("999701234567890").unwrap();
        let k = SessionKey::new(s.clone(), 1).unwrap();
        let slice = Slice { sst: 1, sd: None };
        let a =
            Authorization::from_trusted_policy(s, DnnPolicy::new("internet", slice, 9).unwrap());
        let r = m.prepare(k.clone(), "internet", slice, &a).unwrap();
        m.activate(
            &k,
            RanPeer {
                ip: Ipv4Addr::LOCALHOST,
                teid: 42,
            },
        )
        .unwrap();
        (m, k, r)
    }
    fn request(src: Ipv4Addr, dest: Ipv4Addr) -> Vec<u8> {
        let mut b = vec![0u8; 31];
        b[0] = 0x45;
        b[2..4].copy_from_slice(&31u16.to_be_bytes());
        b[8] = 64;
        b[9] = 1;
        b[12..16].copy_from_slice(&src.octets());
        b[16..20].copy_from_slice(&dest.octets());
        b[20] = 8;
        b[24..28].copy_from_slice(&[1, 2, 3, 4]);
        b[28..].copy_from_slice(&[7, 8, 9]);
        let c = sum(&b[20..]);
        b[22..24].copy_from_slice(&c.to_be_bytes());
        let c = sum(&b[..20]);
        b[10..12].copy_from_slice(&c.to_be_bytes());
        b
    }
    fn gtp(r: icell_session::Resources, p: &[u8]) -> Vec<u8> {
        Packet {
            kind: Kind::GPdu,
            teid: r.upf_teid,
            sequence: None,
            n_pdu: None,
            extensions: vec![Extension {
                kind: PDU_SESSION_CONTAINER,
                content: &[0x10, r.default_qfi],
            }],
            payload: p,
        }
        .encode()
        .unwrap()
    }
    #[test]
    fn actual_udp_echo_and_release() {
        let (mut m, k, r) = setup();
        let up = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let ran = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(peer) = ran.local_addr().unwrap() else {
            panic!()
        };
        up.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        ran.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let req = request(r.ue_ipv4, r.gateway);
        let wire = gtp(r, &req);
        ran.send_to(&wire, up.local_addr().unwrap()).unwrap();
        serve_one(&up, &m, peer).unwrap();
        let mut buf = [0u8; 1024];
        let (n, source) = ran.recv_from(&mut buf).unwrap();
        assert_eq!(source, up.local_addr().unwrap());
        let answer = Packet::decode(&buf[..n]).unwrap();
        assert_eq!(answer.teid, 42);
        assert_eq!(answer.payload[20], 0);
        assert_eq!(sum(&answer.payload[20..]), 0);
        assert_eq!(&answer.payload[24..], &req[24..]);
        assert_eq!(&answer.payload[12..16], &r.gateway.octets());
        m.release(&k);
        assert!(matches!(
            process(&m, peer, peer, &wire),
            Err(Error::Inactive)
        ));
    }
    #[test]
    fn rejects_spoof_checksum_and_external_destination() {
        let (m, _, r) = setup();
        let a = "127.0.0.1:2152".parse().unwrap();
        let b = "127.0.0.1:2153".parse().unwrap();
        let mut req = request(r.ue_ipv4, r.gateway);
        let wire = gtp(r, &req);
        assert!(matches!(process(&m, b, a, &wire), Err(Error::WrongPeer)));
        req[30] ^= 1;
        assert!(matches!(
            process(&m, a, a, &gtp(r, &req)),
            Err(Error::NotEcho)
        ));
        assert!(matches!(
            process(
                &m,
                a,
                a,
                &gtp(r, &request(r.ue_ipv4, Ipv4Addr::new(192, 0, 2, 10)))
            ),
            Err(Error::NotEcho)
        ));
        assert!(process(
            &m,
            a,
            a,
            &gtp(r, &request(Ipv4Addr::new(10, 45, 0, 99), r.gateway))
        )
        .is_err());
    }
}
