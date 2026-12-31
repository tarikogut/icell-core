//! External process: independent persistent UPF and a distinct SMF test client.
use icell_gtpu::{Direction, Extension, Kind, Packet, PDU_SESSION_CONTAINER};
use icell_pfcp_session as pfcp;
use icell_upf::{client::Client, Error};
use std::{
    io::{BufRead, BufReader},
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
    time::Duration,
};

const DN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 5);
const UE1: Ipv4Addr = Ipv4Addr::new(10, 45, 0, 2);
const UE2: Ipv4Addr = Ipv4Addr::new(10, 45, 0, 3);
fn socket() -> UdpSocket {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    sock
}
fn addr(s: &UdpSocket) -> SocketAddrV4 {
    match s.local_addr().unwrap() {
        std::net::SocketAddr::V4(a) => a,
        _ => panic!(),
    }
}
struct Process {
    child: Child,
    path: PathBuf,
    _stdout: BufReader<ChildStdout>,
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.path);
    }
}
fn launch(path: &Path, config: &serde_json::Value) -> Process {
    std::fs::write(path, serde_json::to_vec(config).unwrap()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_icell-upf"))
        .arg("--config")
        .arg(path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    stdout.read_line(&mut line).unwrap();
    if !line.contains("independent UPF") {
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();
        panic!("UPF failed: {}", String::from_utf8_lossy(&output.stderr));
    }
    Process {
        child,
        path: path.to_owned(),
        _stdout: stdout,
    }
}
fn temp_path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "icell-upf-peer-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}
fn fixture() -> (
    serde_json::Value,
    SocketAddrV4,
    SocketAddrV4,
    SocketAddrV4,
    SocketAddrV4,
    UdpSocket,
    UdpSocket,
) {
    let cp = socket();
    let n4 = socket();
    let n3 = socket();
    let n6 = socket();
    let ran = socket();
    let dn = socket();
    let (cp_a, n4_a, n3_a, n6_a) = (addr(&cp), addr(&n4), addr(&n3), addr(&n6));
    let config = serde_json::json!({"n4_bind":n4_a,"cp_peer":cp_a,"n3_bind":n3_a,"ran_peer":addr(&ran),"dn_bind":n6_a,"dn_peer":addr(&dn),
      "allowed_ue":[UE1,UE2],"dn_ipv4":DN,"max_sessions":4,"max_transactions":64,"peer_timeout_ms":5000,"recovery_timestamp":1000});
    drop((cp, n4, n3, n6));
    (config, cp_a, n4_a, n3_a, n6_a, ran, dn)
}
fn rules(ue: Ipv4Addr, ul: u32, qfi: u8) -> pfcp::Rules {
    pfcp::Rules {
        pdrs: vec![
            pfcp::Pdr {
                id: 1,
                precedence: 100,
                pdi: pfcp::Pdi {
                    source: pfcp::Interface::Access,
                    fteid: Some(pfcp::FTeid {
                        teid: ul,
                        ipv4: Ipv4Addr::LOCALHOST,
                    }),
                    ue: pfcp::UeAddress::Source(ue),
                    qfi: Some(qfi),
                },
                outer_removal: true,
                far_id: 1,
            },
            pfcp::Pdr {
                id: 2,
                precedence: 100,
                pdi: pfcp::Pdi {
                    source: pfcp::Interface::Core,
                    fteid: None,
                    ue: pfcp::UeAddress::Destination(ue),
                    qfi: Some(qfi),
                },
                outer_removal: false,
                far_id: 2,
            },
        ],
        fars: vec![
            pfcp::Far {
                id: 1,
                action: pfcp::Action::Drop,
            },
            pfcp::Far {
                id: 2,
                action: pfcp::Action::Drop,
            },
        ],
    }
}
fn activate(client: &mut Client, seid: u64, dl: u32) {
    client
        .modify(
            seid,
            vec![
                pfcp::Change::UpdateFar(pfcp::Far {
                    id: 1,
                    action: pfcp::Action::Forward {
                        destination: pfcp::Interface::Core,
                        outer: None,
                    },
                }),
                pfcp::Change::UpdateFar(pfcp::Far {
                    id: 2,
                    action: pfcp::Action::Forward {
                        destination: pfcp::Interface::Access,
                        outer: Some(pfcp::FTeid {
                            teid: dl,
                            ipv4: Ipv4Addr::LOCALHOST,
                        }),
                    },
                }),
            ],
        )
        .unwrap()
}
fn ip(src: Ipv4Addr, dst: Ipv4Addr, payload: u8) -> Vec<u8> {
    // Original synthetic IPv4 UDP payload, valid 20-byte IP header checksum.
    let mut bytes = vec![0x45, 0, 0, 29, 0, 0, 0x40, 0, 64, 17, 0, 0];
    bytes.extend(src.octets());
    bytes.extend(dst.octets());
    let mut sum: u32 = bytes
        .chunks_exact(2)
        .map(|b| u32::from(u16::from_be_bytes([b[0], b[1]])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    bytes[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    bytes.extend([0x01, 0x23, 0x04, 0x56, 0, 9, 0, 0, payload]);
    bytes
}
fn gtp(teid: u32, qfi: u8, inner: &[u8]) -> Vec<u8> {
    let content = [0x10, qfi];
    Packet {
        kind: Kind::GPdu,
        teid,
        sequence: None,
        n_pdu: None,
        extensions: vec![Extension {
            kind: PDU_SESSION_CONTAINER,
            content: &content,
        }],
        payload: inner,
    }
    .encode()
    .unwrap()
}
fn rejected(socket: &UdpSocket) {
    let mut buf = [0u8; 2048];
    let err = socket.recv_from(&mut buf).unwrap_err();
    assert!(matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
}
fn roundtrip(
    ran: &UdpSocket,
    dn: &UdpSocket,
    n3: SocketAddrV4,
    n6: SocketAddrV4,
    ue: Ipv4Addr,
    ul: u32,
    dl: u32,
    qfi: u8,
) {
    let request = ip(ue, DN, 0x42);
    let wire = gtp(ul, qfi, &request);
    ran.send_to(&wire, n3).unwrap();
    let mut buf = [0u8; 2048];
    let (n, peer) = dn.recv_from(&mut buf).unwrap();
    assert_eq!(peer, std::net::SocketAddr::V4(n6));
    assert_eq!(&buf[..n], &request);
    let reply = ip(DN, ue, 0x43);
    dn.send_to(&reply, n6).unwrap();
    let (n, peer) = ran.recv_from(&mut buf).unwrap();
    assert_eq!(peer, std::net::SocketAddr::V4(n3));
    let packet = Packet::decode(&buf[..n]).unwrap();
    assert_eq!(packet.teid, dl);
    assert_eq!(packet.payload, &reply);
    let info = packet.extensions[0].session_info().unwrap().unwrap();
    assert_eq!((info.direction, info.qfi), (Direction::Downlink, qfi));
}
#[test]
fn external_upf_two_ue_sessions_and_real_data() {
    let (config, cp, n4, n3, n6, ran, dn) = fixture();
    let path = temp_path();
    let _process = launch(&path, &config);
    let mut client = Client::connect(cp, n4, 100).unwrap();
    assert!(client.associated());
    let s1 = client.establish(10, rules(UE1, 101, 5)).unwrap();
    let s2 = client.establish(11, rules(UE2, 102, 9)).unwrap();
    assert_ne!(s1, s2);
    assert_eq!(client.session_count(), 2);
    // Before PFCP modification, DROP FARs prohibit sending the first packet.
    ran.send_to(&gtp(101, 5, &ip(UE1, DN, 1)), n3).unwrap();
    rejected(&dn);
    activate(&mut client, s1, 201);
    activate(&mut client, s2, 202);
    roundtrip(&ran, &dn, n3, n6, UE1, 101, 201, 5);
    roundtrip(&ran, &dn, n3, n6, UE2, 102, 202, 9);
    // Neither subscriber can spoof the other or use a mismatched QFI / TEID.
    ran.send_to(&gtp(101, 5, &ip(UE2, DN, 1)), n3).unwrap();
    rejected(&dn);
    ran.send_to(&gtp(102, 5, &ip(UE2, DN, 1)), n3).unwrap();
    rejected(&dn);
    client.delete(s1).unwrap();
    ran.send_to(&gtp(101, 5, &ip(UE1, DN, 1)), n3).unwrap();
    rejected(&dn);
    roundtrip(&ran, &dn, n3, n6, UE2, 102, 202, 9);
    client.heartbeat().unwrap();
    client.delete(s2).unwrap();
    assert_eq!(client.session_count(), 0);
    client.release().unwrap();
    assert!(!client.associated());
}
#[test]
fn independent_upf_restart_invalidates_client_sessions() {
    let (mut config, cp, n4, _, _, _, _) = fixture();
    let path = temp_path();
    let process = launch(&path, &config);
    let mut client = Client::connect(cp, n4, 100).unwrap();
    client.establish(10, rules(UE1, 101, 5)).unwrap();
    drop(process);
    config["recovery_timestamp"] = serde_json::json!(1001);
    let _restart = launch(&path, &config);
    assert!(matches!(client.heartbeat(), Err(Error::RecoveryChanged)));
    assert!(!client.associated());
    assert_eq!(client.session_count(), 0);
}

#[test]
fn local_quota_and_rate_gate_actual_independent_udp() {
    let (mut config, cp, n4, n3, n6, ran, dn) = fixture();
    config["local_limits"] = serde_json::json!([
      {"ue":UE1,"quota_bytes":58,"bytes_per_second":1000000,"burst_bytes":58},
      {"ue":UE2,"quota_bytes":10000,"bytes_per_second":1,"burst_bytes":29}
    ]);
    let path = temp_path();
    let _process = launch(&path, &config);
    let mut client = Client::connect(cp, n4, 100).unwrap();
    let s1 = client.establish(10, rules(UE1, 101, 5)).unwrap();
    let s2 = client.establish(11, rules(UE2, 102, 9)).unwrap();
    activate(&mut client, s1, 201);
    activate(&mut client, s2, 202);
    // Exact 58 octets combined quota; further UL and DL both denied.
    roundtrip(&ran, &dn, n3, n6, UE1, 101, 201, 5);
    ran.send_to(&gtp(101, 5, &ip(UE1, DN, 1)), n3).unwrap();
    rejected(&dn);
    dn.send_to(&ip(DN, UE1, 2), n6).unwrap();
    rejected(&ran);
    // A separate subscriber still forwards; its token bucket is shared UL/DL.
    let inner = ip(UE2, DN, 3);
    ran.send_to(&gtp(102, 9, &inner), n3).unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = dn.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], &inner);
    dn.send_to(&ip(DN, UE2, 4), n6).unwrap();
    rejected(&ran);
    // No quota reset by reestablishment or association replacement.
    client.delete(s1).unwrap();
    client.delete(s2).unwrap();
    client.release().unwrap();
    drop(client);
    let mut client = Client::connect(cp, n4, 101).unwrap();
    let s = client.establish(12, rules(UE1, 103, 5)).unwrap();
    activate(&mut client, s, 203);
    ran.send_to(&gtp(103, 5, &ip(UE1, DN, 9)), n3).unwrap();
    rejected(&dn);
    client.delete(s).unwrap();
    client.release().unwrap();
}
