#![forbid(unsafe_code)]
//! Offline N3 uplink/downlink packet processing with an explicit active
//! session, peer and UE address binding. TS 29.281/38.415 wire framing and
//! IPv4 RFC 791 header checks. No TUN, UDP socket, forwarding to the internet,
//! PFCP rules, policing, charging, IP fragments, or production claims.

use icell_gtpu::{Direction, Extension, Kind, Packet, PDU_SESSION_CONTAINER};
use icell_session::{Manager, State};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Gtp(icell_gtpu::Error),
    NotData,
    InactiveTunnel,
    WrongPeer,
    SourceSpoof,
    InvalidIpv4,
    UnsupportedFragment,
    WrongQfi,
    NoSession,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IpHeader {
    source: Ipv4Addr,
    destination: Ipv4Addr,
}
fn checksum(header: &[u8]) -> u16 {
    let mut sum = header.chunks_exact(2).fold(0u32, |acc, p| {
        acc + u32::from(u16::from_be_bytes([p[0], p[1]]))
    });
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
fn ipv4(packet: &[u8]) -> Result<IpHeader, Error> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return Err(Error::InvalidIpv4);
    }
    let header_len = usize::from(packet[0] & 15) * 4;
    // This lab accepts the base IPv4 header only; no options or fragmentation.
    if header_len != 20
        || header_len > packet.len()
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
        || checksum(&packet[..header_len]) != 0
        || packet[8] == 0
    {
        return Err(Error::InvalidIpv4);
    }
    let flags_offset = u16::from_be_bytes([packet[6], packet[7]]);
    if flags_offset & 0xbfff != 0 {
        return Err(Error::UnsupportedFragment);
    }
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if source.is_unspecified()
        || source.is_multicast()
        || source.is_broadcast()
        || destination.is_unspecified()
        || destination.is_multicast()
        || destination.is_broadcast()
    {
        return Err(Error::InvalidIpv4);
    }
    Ok(IpHeader {
        source,
        destination,
    })
}

/// A decoded uplink packet is only usable after TEID, peer, direction, QFI and
/// inner IPv4 source match the active session. The caller decides where to deliver.
pub fn uplink<'a>(
    manager: &Manager,
    actual_peer: Ipv4Addr,
    wire: &'a [u8],
) -> Result<&'a [u8], Error> {
    let gtp = Packet::decode(wire).map_err(Error::Gtp)?;
    if gtp.kind != Kind::GPdu {
        return Err(Error::NotData);
    }
    let Some(State::Active { resources, ran }) = manager.active_by_teid(gtp.teid) else {
        return Err(Error::InactiveTunnel);
    };
    if actual_peer != ran.ip {
        return Err(Error::WrongPeer);
    }
    // Minimal NR PDU Session Container required; don't silently default missing QFI.
    let mut count = 0;
    for ext in &gtp.extensions {
        if let Some(info) = ext.session_info().map_err(Error::Gtp)? {
            if info.direction != Direction::Uplink
                || info.qfi != resources.default_qfi
                || info.reflective_qos
            {
                return Err(Error::WrongQfi);
            }
            count += 1;
        }
    }
    if count != 1 {
        return Err(Error::WrongQfi);
    }
    let inner = ipv4(gtp.payload)?;
    if inner.source != resources.ue_ipv4 {
        return Err(Error::SourceSpoof);
    }
    Ok(gtp.payload)
}

pub struct Downlink {
    pub ran_ip: Ipv4Addr,
    pub datagram: Vec<u8>,
}

/// Encapsulate a packet addressed to an active UE using the RAN's assigned TEID.
pub fn downlink(manager: &Manager, packet: &[u8]) -> Result<Downlink, Error> {
    let inner = ipv4(packet)?;
    let Some(State::Active { resources, ran }) = manager.active_by_ue_ip(inner.destination) else {
        return Err(Error::NoSession);
    };
    let qfi = [0, resources.default_qfi];
    let datagram = Packet {
        kind: Kind::GPdu,
        teid: ran.teid,
        sequence: None,
        n_pdu: None,
        extensions: vec![Extension {
            kind: PDU_SESSION_CONTAINER,
            content: &qfi,
        }],
        payload: packet,
    }
    .encode()
    .map_err(Error::Gtp)?;
    Ok(Downlink {
        ran_ip: ran.ip,
        datagram,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use icell_identity::Supi;
    use icell_session::{Authorization, DnnPolicy, RanPeer, SessionKey, Slice};

    fn setup(active: bool) -> (Manager, SessionKey, u32, Ipv4Addr, Ipv4Addr) {
        let mut m = Manager::new("10.45.0.0".parse().unwrap(), 24, 2).unwrap();
        let supi = Supi::from_imsi("999701234567890").unwrap();
        let key = SessionKey::new(supi.clone(), 1).unwrap();
        let slice = Slice { sst: 1, sd: None };
        let a =
            Authorization::from_trusted_policy(supi, DnnPolicy::new("internet", slice, 9).unwrap());
        let r = m.prepare(key.clone(), "internet", slice, &a).unwrap();
        let peer = "192.0.2.1".parse().unwrap();
        if active {
            m.activate(&key, RanPeer { ip: peer, teid: 42 }).unwrap();
        }
        (m, key, r.upf_teid, r.ue_ipv4, peer)
    }

    fn ip(source: Ipv4Addr, dest: Ipv4Addr) -> Vec<u8> {
        let mut p = vec![0u8; 24];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&24u16.to_be_bytes());
        p[8] = 64;
        p[9] = 253; // experimental payload, no external delivery
        p[12..16].copy_from_slice(&source.octets());
        p[16..20].copy_from_slice(&dest.octets());
        let c = checksum(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p
    }

    fn gtp(teid: u32, qfi: u8, data: &[u8]) -> Vec<u8> {
        let pdu = [0x10, qfi];
        Packet {
            kind: Kind::GPdu,
            teid,
            sequence: None,
            n_pdu: None,
            extensions: vec![Extension {
                kind: PDU_SESSION_CONTAINER,
                content: &pdu,
            }],
            payload: data,
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn uplink_and_downlink_active_bound_session() {
        let (m, _, teid, ue, peer) = setup(true);
        let ext = "198.51.100.1".parse().unwrap();
        let up = ip(ue, ext);
        let wire = gtp(teid, 1, &up);
        assert_eq!(uplink(&m, peer, &wire), Ok(up.as_slice()));
        let down = ip(ext, ue);
        let result = downlink(&m, &down).unwrap();
        assert_eq!(result.ran_ip, peer);
        let p = Packet::decode(&result.datagram).unwrap();
        assert_eq!(p.teid, 42);
        assert_eq!(p.payload, down);
        assert_eq!(
            p.extensions[0].session_info().unwrap().unwrap().direction,
            Direction::Downlink
        );
    }
    #[test]
    fn rejects_unverified_tunnel_peer_spoof_and_qfi() {
        let (m, _, teid, ue, peer) = setup(true);
        let ext = "198.51.100.1".parse().unwrap();
        let bytes = ip(ue, ext);
        assert_eq!(
            uplink(&m, peer, &gtp(teid + 1, 1, &bytes)),
            Err(Error::InactiveTunnel)
        );
        assert_eq!(
            uplink(&m, "192.0.2.9".parse().unwrap(), &gtp(teid, 1, &bytes)),
            Err(Error::WrongPeer)
        );
        assert_eq!(
            uplink(&m, peer, &gtp(teid, 2, &bytes)),
            Err(Error::WrongQfi)
        );
        assert_eq!(
            uplink(
                &m,
                peer,
                &gtp(teid, 1, &ip("10.45.0.9".parse().unwrap(), ext))
            ),
            Err(Error::SourceSpoof)
        );
    }
    #[test]
    fn provisioning_and_release_never_forward() {
        let (mut m, k, teid, ue, peer) = setup(false);
        let ext = "198.51.100.1".parse().unwrap();
        let packet = gtp(teid, 1, &ip(ue, ext));
        assert_eq!(uplink(&m, peer, &packet), Err(Error::InactiveTunnel));
        m.activate(&k, RanPeer { ip: peer, teid: 42 }).unwrap();
        assert!(uplink(&m, peer, &packet).is_ok());
        m.release(&k);
        assert_eq!(uplink(&m, peer, &packet), Err(Error::InactiveTunnel));
        assert!(matches!(downlink(&m, &ip(ext, ue)), Err(Error::NoSession)));
    }
    #[test]
    fn malformed_ipv4_dropped() {
        let (m, _, teid, ue, peer) = setup(true);
        let ext = "198.51.100.1".parse().unwrap();
        let mut packet = ip(ue, ext);
        packet[10] ^= 1;
        assert_eq!(
            uplink(&m, peer, &gtp(teid, 1, &packet)),
            Err(Error::InvalidIpv4)
        );
        let mut packet = ip(ue, ext);
        packet[6] = 0x20;
        packet[10..12].fill(0);
        let c = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&c.to_be_bytes());
        assert_eq!(
            uplink(&m, peer, &gtp(teid, 1, &packet)),
            Err(Error::UnsupportedFragment)
        );
    }
}
