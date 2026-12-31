use icell_charging::{Balance, CreditBackend, Engine, Unit};
use icell_gtpu::{Extension, Kind, Packet, PDU_SESSION_CONTAINER};
use icell_identity::Supi;
use icell_native_credit::NativeCredit;
use icell_pcf::{serve, Plmn, PolicyEngine, Profile, SmfAuth, Snssai};
use icell_pcf_client::{PcfClient, SessionRequest};
use icell_pfcp_session::{
    self as pf, Action, FTeid, Far, Interface as I, Pdi, Pdr, UeAddress as U,
};
use icell_session::{Manager, SessionKey, Slice};
use icell_upf::{Config, Daemon};
use icell_usage_charging::{ack, Binding};
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::net::{TcpListener, UdpSocket as AsyncUdp};
const TOKEN: &str = "synthetic_smf_policy_token_123456789";
fn bind() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(60))).unwrap();
    s
}
fn addr(s: &UdpSocket) -> SocketAddrV4 {
    v4(s.local_addr().unwrap())
}
fn v4(a: SocketAddr) -> SocketAddrV4 {
    match a {
        SocketAddr::V4(v) => v,
        _ => panic!(),
    }
}
fn ip(s: Ipv4Addr, d: Ipv4Addr) -> Vec<u8> {
    let mut b = vec![0; 24];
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
fn wire(inner: &[u8], teid: u32, qfi: u8) -> Vec<u8> {
    Packet {
        kind: Kind::GPdu,
        teid,
        sequence: None,
        n_pdu: None,
        extensions: vec![Extension {
            kind: PDU_SESSION_CONTAINER,
            content: &[0x10, qfi],
        }],
        payload: inner,
    }
    .encode()
    .unwrap()
}
fn rules(r: icell_session::Resources) -> pf::Rules {
    pf::Rules {
        pdrs: vec![
            Pdr {
                id: 1,
                precedence: 100,
                pdi: Pdi {
                    source: I::Access,
                    fteid: Some(FTeid {
                        teid: r.upf_teid,
                        ipv4: Ipv4Addr::LOCALHOST,
                    }),
                    ue: U::Source(r.ue_ipv4),
                    qfi: Some(r.default_qfi),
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
                    ue: U::Destination(r.ue_ipv4),
                    qfi: Some(r.default_qfi),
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
struct Running(Arc<AtomicBool>, Option<std::thread::JoinHandle<()>>);
impl Drop for Running {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
        if let Some(j) = self.1.take() {
            let _ = j.join();
        }
    }
}
async fn run<B: CreditBackend>(db: &mut B) {
    let mut engine = PolicyEngine::new();
    let supi = "imsi-001010000000001".to_string();
    let home = Plmn {
        mcc: "001".into(),
        mnc: "01".into(),
    };
    let visited = Plmn {
        mcc: "999".into(),
        mnc: "007".into(),
    };
    let slice = Slice {
        sst: 1,
        sd: Some([1, 2, 3]),
    };
    engine
        .provision(Profile {
            supi: supi.clone(),
            dnn: "internet".into(),
            slice: Snssai {
                sst: 1,
                sd: Some("010203".into()),
            },
            home: home.clone(),
            visited: vec![visited.clone()],
            ambr_ul: 8000,
            ambr_dl: 16000,
            roaming_ambr_ul: 800,
            roaming_ambr_dl: 1600,
            ims: false,
            voice: false,
            voice_roaming: false,
        })
        .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_pcf = l.local_addr().unwrap();
    let server = tokio::spawn(serve(
        l,
        Arc::new(Mutex::new(engine)),
        SmfAuth::new(TOKEN).unwrap(),
    ));
    let mut pcf = PcfClient::connect(addr_pcf, TOKEN, "127.0.0.1:8888".parse().unwrap())
        .await
        .unwrap();
    let mut policy = pcf
        .authorize(SessionRequest {
            key: SessionKey::new(Supi::from_imsi("001010000000001").unwrap(), 1).unwrap(),
            dnn: "internet".into(),
            slice,
            serving_plmn: home,
        })
        .await
        .unwrap();
    assert_eq!(policy.decision().ambr_ul_bps, 8000);
    pcf.update_roaming(&mut policy, visited).await.unwrap();
    assert_eq!(policy.decision().ambr_ul_bps, 800);
    let tx = AsyncUdp::bind("127.0.0.1:0").await.unwrap();
    let rx = AsyncUdp::bind("127.0.0.1:0").await.unwrap();
    let binding = Binding {
        peer: v4(tx.local_addr().unwrap()),
        cp_seid: 41,
        up_seid: 1,
        urr: 7,
        epoch: "native-proof-1".into(),
        tenant: "test".into(),
        subscriber: supi,
        rating_group: 10,
        quota: 48,
    };
    let mut manager = Manager::new([10, 45, 0, 0].into(), 28, 3).unwrap();
    let ticket = NativeCredit::reserve(binding, &policy, &mut manager, db, 24)
        .await
        .unwrap();
    let res = ticket.resources();
    let limit = ticket.limits();
    assert_eq!(limit.quota_bytes, 48);
    assert_eq!(limit.bytes_per_second, 100);
    let cp = bind();
    let cp_addr = addr(&cp);
    drop(cp);
    let ran = bind();
    let dn = bind();
    let dn_ip: Ipv4Addr = [192, 0, 2, 8].into();
    let d = Daemon::bind(Config {
        n4_bind: "127.0.0.1:0".parse().unwrap(),
        cp_peer: cp_addr,
        n3_bind: "127.0.0.1:0".parse().unwrap(),
        ran_peer: addr(&ran),
        dn_bind: "127.0.0.1:0".parse().unwrap(),
        dn_peer: addr(&dn),
        allowed_ue: vec![res.ue_ipv4],
        dn_ipv4: dn_ip,
        max_sessions: 4,
        max_transactions: 32,
        peer_timeout_ms: 10000,
        recovery_timestamp: 1,
        local_limits: vec![limit],
    })
    .unwrap();
    let (n4, n3, dp) = d.addresses().unwrap();
    let daemon = Arc::new(Mutex::new(d));
    let stop = Arc::new(AtomicBool::new(false));
    let shared = daemon.clone();
    let signal = stop.clone();
    let _running = Running(
        stop,
        Some(std::thread::spawn(move || {
            while !signal.load(Ordering::Acquire) {
                shared.lock().unwrap().poll().unwrap();
                std::thread::sleep(Duration::from_millis(1));
            }
        })),
    );
    let mut ctrl = icell_upf::client::Client::connect(cp_addr, n4, 1).unwrap();
    let seid = ctrl.establish(41, rules(res)).unwrap();
    assert_eq!(seid, 1);
    let ul = ip(res.ue_ipv4, dn_ip);
    let dl = ip(dn_ip, res.ue_ipv4);
    let mut buf = [0; 2048];
    ran.send_to(&wire(&ul, res.upf_teid, res.default_qfi + 1), n3)
        .unwrap();
    assert!(dn.recv_from(&mut buf).is_err());
    ran.send_to(&wire(&ul, res.upf_teid, res.default_qfi), n3)
        .unwrap();
    assert_eq!(dn.recv_from(&mut buf).unwrap().0, 24);
    ran.send_to(&wire(&ul, res.upf_teid, res.default_qfi), n3)
        .unwrap();
    assert!(dn.recv_from(&mut buf).is_err());
    tokio::time::sleep(Duration::from_millis(280)).await;
    dn.send_to(&dl, dp).unwrap();
    let (n, _) = ran.recv_from(&mut buf).unwrap();
    assert_eq!(Packet::decode(&buf[..n]).unwrap().payload, dl);
    ran.send_to(&wire(&ul, res.upf_teid, res.default_qfi), n3)
        .unwrap();
    assert!(dn.recv_from(&mut buf).is_err());
    assert!(ticket
        .report(&daemon.lock().unwrap(), 19, 3_900_000_000, 3_900_000_001)
        .is_err());
    ctrl.delete(seid).unwrap();
    let report = {
        let d = daemon.lock().unwrap();
        let u = d.usage(res.ue_ipv4).unwrap();
        assert_eq!(
            (
                u.uplink_bytes,
                u.downlink_bytes,
                u.rate_denied,
                u.quota_denied
            ),
            (24, 24, 1, 1)
        );
        ticket.report(&d, 19, 3_900_000_000, 3_900_000_001).unwrap()
    };
    assert_eq!(report.octets, 48);
    assert!(report.quota_trigger);
    let send = async {
        tx.send_to(&report.encode().unwrap(), rx.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), tx.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(ack(&buf[..n], 1, 19).unwrap());
    };
    let (d, ()) = tokio::join!(ticket.bridge().receive_once(db, &rx), send);
    assert_eq!(d.unwrap().granted, 0);
    ticket.bridge().finish(db, 1, 0).await.unwrap();
    pcf.release(&mut manager, policy).await.unwrap();
    server.abort();
}
#[tokio::test(flavor = "multi_thread")]
async fn actual_native_meter() {
    let mut db = Engine::new(4, 4);
    db.provision("imsi-001010000000001", 48).unwrap();
    db.tariff(10, Unit::Octets, 1).unwrap();
    run(&mut db).await;
    assert_eq!(
        db.balance("imsi-001010000000001"),
        Some(Balance {
            available: 0,
            reserved: 0,
            debited: 48
        })
    );
}
#[tokio::test(flavor = "multi_thread")]
#[ignore = "private disposable PostgreSQL database"]
async fn actual_native_pg() {
    let url = std::env::var("ICELL_NATIVE_TEST_PG").unwrap();
    let cfg: tokio_postgres::Config = url.parse().unwrap();
    assert_eq!(cfg.get_dbname(), Some("icell_native_test"));
    assert!(
        !cfg.get_hosts().is_empty()
            && cfg.get_hostaddrs().is_empty()
            && cfg
                .get_hosts()
                .iter()
                .all(|h| matches!(h,tokio_postgres::config::Host::Unix(p) if p.is_absolute()))
    );
    let mut db = icell_chf_sbi::connect_postgres(&url).await.unwrap();
    db.migrate().await.unwrap();
    db.provision("imsi-001010000000001", 48).await.unwrap();
    db.tariff(10, Unit::Octets, 1).await.unwrap();
    run(&mut db).await;
    assert_eq!(
        db.balance("imsi-001010000000001").await.unwrap(),
        Some(Balance {
            available: 0,
            reserved: 0,
            debited: 48
        })
    );
}
