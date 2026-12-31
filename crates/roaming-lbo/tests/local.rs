use icell_charging::{Balance, Engine, Unit};
use icell_gtpu::{Direction, Extension, Kind, Packet, PDU_SESSION_CONTAINER};
use icell_pfcp_session::{
    self as pf, Action, FTeid, Far, Interface as I, Pdi, Pdr, UeAddress as U,
};
use icell_roaming_lbo::{Admission, Error, Profile};
use icell_roaming_policy::{Plmn, Registry};
use std::{
    io::{BufRead, BufReader},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    process::{Child, Command, Stdio},
    time::Duration,
};

const HOME: &str = r#"{"tenants":[{"id":"home-a","local_plmns":[{"mcc":"999","mnc":"001"}]}],"partners":[{"realm":"visited.lab.invalid","plmns":[{"mcc":"001","mnc":"01"}]}],"agreements":[{"tenant":"home-a","direction":"outbound","home":{"mcc":"999","mnc":"001"},"visited":{"mcc":"001","mnc":"01"},"partner_realm":"visited.lab.invalid","services":["N32"],"breakout":"local_breakout"}]}"#;
const VISITED: &str = r#"{"tenants":[{"id":"visited-a","local_plmns":[{"mcc":"001","mnc":"01"}]},{"id":"visited-b","local_plmns":[{"mcc":"001","mnc":"01"}]}],"partners":[{"realm":"home.lab.invalid","plmns":[{"mcc":"999","mnc":"001"}]}],"agreements":[{"tenant":"visited-a","direction":"inbound","home":{"mcc":"999","mnc":"001"},"visited":{"mcc":"001","mnc":"01"},"partner_realm":"home.lab.invalid","services":["N32"],"breakout":"local_breakout"}]}"#;
fn profile() -> Profile {
    Profile {
        home: Plmn::new("999", "001").unwrap(),
        visited: Plmn::new("001", "01").unwrap(),
        home_tenant: "home-a".into(),
        visited_tenant: "visited-a".into(),
        home_realm: "home.lab.invalid".into(),
        visited_realm: "visited.lab.invalid".into(),
        imsi: "999001000000001".into(),
        ue: [10, 23, 0, 2].into(),
        local_dn: [192, 0, 2, 8].into(),
        rating_group: 7,
    }
}
fn bind() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    s
}
fn addr(s: &UdpSocket) -> SocketAddrV4 {
    match s.local_addr().unwrap() {
        SocketAddr::V4(v) => v,
        _ => panic!(),
    }
}
fn ip(s: Ipv4Addr, d: Ipv4Addr) -> Vec<u8> {
    let mut b = vec![0u8; 24];
    b[0] = 0x45;
    b[2..4].copy_from_slice(&24u16.to_be_bytes());
    b[8] = 64;
    b[9] = 253;
    b[12..16].copy_from_slice(&s.octets());
    b[16..20].copy_from_slice(&d.octets());
    let mut sum: u32 = b[..20]
        .chunks_exact(2)
        .map(|x| u16::from_be_bytes([x[0], x[1]]) as u32)
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16)
    }
    b[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    b
}
fn gtpu(inner: &[u8], teid: u32) -> Vec<u8> {
    Packet {
        kind: Kind::GPdu,
        teid,
        sequence: None,
        n_pdu: None,
        extensions: vec![Extension {
            kind: PDU_SESSION_CONTAINER,
            content: &[0x10, 9],
        }],
        payload: inner,
    }
    .encode()
    .unwrap()
}
fn rules(p: &Profile) -> pf::Rules {
    pf::Rules {
        pdrs: vec![
            Pdr {
                id: 1,
                precedence: 100,
                pdi: Pdi {
                    source: I::Access,
                    fteid: Some(FTeid {
                        teid: 101,
                        ipv4: Ipv4Addr::LOCALHOST,
                    }),
                    ue: U::Source(p.ue),
                    qfi: Some(9),
                },
                outer_removal: true,
                far_id: 1,
            },
            Pdr {
                id: 2,
                precedence: 100,
                pdi: Pdi {
                    source: I::Core,
                    fteid: None,
                    ue: U::Destination(p.ue),
                    qfi: Some(9),
                },
                outer_removal: false,
                far_id: 2,
            },
        ],
        fars: vec![
            Far {
                id: 1,
                action: Action::Forward {
                    destination: I::Core,
                    outer: None,
                },
            },
            Far {
                id: 2,
                action: Action::Forward {
                    destination: I::Access,
                    outer: Some(FTeid {
                        teid: 102,
                        ipv4: Ipv4Addr::LOCALHOST,
                    }),
                },
            },
        ],
    }
}
struct Running(Child, std::path::PathBuf);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_file(&self.1);
    }
}
#[test]
fn bilateral_policy_denies_wrong_tenant_home_routing_and_imsi() {
    let h = Registry::from_json(HOME).unwrap();
    let v = Registry::from_json(VISITED).unwrap();
    let mut p = profile();
    p.visited_tenant = "visited-b".into();
    assert!(matches!(
        Admission::authorize(&h, &v, p),
        Err(Error::Denied)
    ));
    let routed = Registry::from_json(&HOME.replace("local_breakout", "home_routed")).unwrap();
    assert!(matches!(
        Admission::authorize(&routed, &v, profile()),
        Err(Error::Denied)
    ));
    let mut p = profile();
    p.imsi = "999010000000001".into();
    assert!(matches!(
        Admission::authorize(&h, &v, p),
        Err(Error::Invalid)
    ));
}
#[test]
fn separate_upf_local_anchor_prepaid_bidirectional() {
    let h = Registry::from_json(HOME).unwrap();
    let v = Registry::from_json(VISITED).unwrap();
    let p = profile();
    let a = Admission::authorize(&h, &v, p.clone()).unwrap();
    let name = a.account();
    let mut engine = Engine::new(4, 4);
    engine.provision(&name, 100).unwrap();
    engine.provision("home-a", 100).unwrap();
    engine.tariff(7, Unit::Octets, 1).unwrap();
    let mut gate = a.reserve(&mut engine, 41, 48).unwrap();
    let cp = bind();
    let cp_addr = addr(&cp);
    drop(cp);
    let ran = bind();
    let dn = bind();
    let home_sink = bind();
    let config = serde_json::json!({"n4_bind":"127.0.0.1:0","cp_peer":cp_addr,"n3_bind":"127.0.0.1:0","ran_peer":addr(&ran),"dn_bind":"127.0.0.1:0","dn_peer":addr(&dn),"allowed_ue":[p.ue],"dn_ipv4":p.local_dn,"max_sessions":4,"max_transactions":16,"peer_timeout_ms":10000,"recovery_timestamp":1});
    let path = std::env::temp_dir().join(format!(
        "icell-lbo-{}-{}.json",
        std::process::id(),
        cp_addr.port()
    ));
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_icell-roaming-lbo"))
        .arg(&path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let _running = Running(child, path);
    let addrs: Vec<SocketAddrV4> = line
        .split_whitespace()
        .map(|x| x.parse().unwrap())
        .collect();
    let mut ctrl = icell_upf::client::Client::connect(cp_addr, addrs[0], 1).unwrap();
    let ul = ip(p.ue, p.local_dn);
    let dl = ip(p.local_dn, p.ue);
    let mut b = [0u8; 2048];
    ran.send_to(&gtpu(&ul, 101), addrs[1]).unwrap();
    assert!(dn.recv_from(&mut b).is_err());
    let seid = ctrl.establish(41, rules(&p)).unwrap();
    ran.send_to(&gtpu(&ul, 101), addrs[1]).unwrap();
    let (n, s) = dn.recv_from(&mut b).unwrap();
    assert_eq!(s, SocketAddr::V4(addrs[2]));
    assert_eq!(&b[..n], &ul);
    gate.admit(&b[..n], true).unwrap();
    gate.admit(&dl, false).unwrap();
    dn.send_to(&dl, addrs[2]).unwrap();
    let (n, s) = ran.recv_from(&mut b).unwrap();
    assert_eq!(s, SocketAddr::V4(addrs[1]));
    let packet = Packet::decode(&b[..n]).unwrap();
    assert_eq!(packet.teid, 102);
    assert_eq!(
        packet.extensions[0]
            .session_info()
            .unwrap()
            .unwrap()
            .direction,
        Direction::Downlink
    );
    assert_eq!(packet.payload, dl);
    assert_eq!(gate.admit(&dl, false), Err(Error::Exhausted));
    assert_eq!(gate.admit(&ul, true), Err(Error::Exhausted));
    assert!(ran.recv_from(&mut b).is_err());
    assert!(home_sink.recv_from(&mut b).is_err());
    ctrl.delete(seid).unwrap();
    gate.close(&mut engine).unwrap();
    assert_eq!(gate.admit(&ul, true), Err(Error::Closed));
    assert_eq!(
        engine.balance(&name),
        Some(Balance {
            available: 52,
            reserved: 0,
            debited: 48
        })
    );
    assert_eq!(engine.balance("home-a").unwrap().debited, 0);
    ran.send_to(&gtpu(&ul, 101), addrs[1]).unwrap();
    assert!(dn.recv_from(&mut b).is_err());
}
