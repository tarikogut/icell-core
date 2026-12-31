//! Separate isolated data-network peer for the synthetic integration (not a
//! production network interface). Receives raw IPv4 in local UDP, replies only
//! to authorized ICMP echo requests for its configured address.
use serde::Deserialize;
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    bind: SocketAddrV4,
    upf_peer: SocketAddrV4,
    address: Ipv4Addr,
    allowed_ue: Vec<Ipv4Addr>,
}
fn sum(bytes: &[u8]) -> u16 {
    let mut total: u32 = bytes
        .chunks(2)
        .map(|b| u32::from(u16::from_be_bytes([b[0], *b.get(1).unwrap_or(&0)])))
        .sum();
    while total >> 16 != 0 {
        total = (total & 0xffff) + (total >> 16);
    }
    !(total as u16)
}
fn reply(bytes: &[u8], cfg: &Config) -> Option<Vec<u8>> {
    if !(28..=1500).contains(&bytes.len())
        || bytes[0] != 0x45
        || bytes[9] != 1
        || bytes[8] == 0
        || usize::from(u16::from_be_bytes([bytes[2], bytes[3]])) != bytes.len()
        || (u16::from_be_bytes([bytes[6], bytes[7]]) & 0xbfff) != 0
        || sum(&bytes[..20]) != 0
        || bytes[16..20] != cfg.address.octets()
        || bytes[20] != 8
        || bytes[21] != 0
        || sum(&bytes[20..]) != 0
    {
        return None;
    }
    let source = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
    if !cfg.allowed_ue.contains(&source) {
        return None;
    }
    let mut out = bytes.to_vec();
    out[8] = 64;
    out[10..12].fill(0);
    out[12..16].copy_from_slice(&bytes[16..20]);
    out[16..20].copy_from_slice(&bytes[12..16]);
    out[20] = 0;
    out[22..24].fill(0);
    let icmp = sum(&out[20..]);
    out[22..24].copy_from_slice(&icmp.to_be_bytes());
    let ip = sum(&out[..20]);
    out[10..12].copy_from_slice(&ip.to_be_bytes());
    Some(out)
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("--config") {
        return Err("usage: icell-dn-echo --config path".into());
    }
    let path = args.next().ok_or("missing config path")?;
    if args.next().is_some() {
        return Err("unexpected argument".into());
    }
    let data = fs::read(path)?;
    if data.len() > 65536 {
        return Err("oversize config".into());
    }
    let cfg: Config = serde_json::from_slice(&data)?;
    if !cfg.bind.ip().is_loopback()
        || !cfg.upf_peer.ip().is_loopback()
        || cfg.bind.port() == 0
        || cfg.upf_peer.port() == 0
        || cfg.bind == cfg.upf_peer
        || !(cfg.address.is_private() || cfg.address.is_documentation())
        || cfg.allowed_ue.is_empty()
        || cfg.allowed_ue.len() > 1024
        || cfg.allowed_ue.iter().any(|ip| !ip.is_private())
        || cfg.allowed_ue.contains(&cfg.address)
    {
        return Err("invalid isolated DN config".into());
    }
    let socket = UdpSocket::bind(cfg.bind)?;
    println!("iCell isolated data-network echo: {}", socket.local_addr()?);
    let mut buf = [0u8; 1501];
    loop {
        let (n, source) = socket.recv_from(&mut buf)?;
        if source != SocketAddr::V4(cfg.upf_peer) {
            continue;
        }
        if let Some(out) = reply(&buf[..n], &cfg) {
            if socket.send_to(&out, cfg.upf_peer)? != out.len() {
                return Err("short UDP send".into());
            }
            println!("Verified authorized external local data-network ICMP echo reply");
        }
    }
}
