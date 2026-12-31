use icell_gtpu::{Extension, Kind, PDU_SESSION_CONTAINER, Packet};
use icell_session::RanPeer;
use icell_smf_service::{Client, Error, Prepare, Token};
use icell_upf::{Config as UpfConfig, Daemon};
use std::{
    io::{BufRead, BufReader},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket},
    path::PathBuf,
    process::{Child, ChildStdout, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
const TEST_TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
fn udp() -> UdpSocket {
    let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    s
}
fn addr(s: &UdpSocket) -> SocketAddrV4 {
    match s.local_addr().unwrap() {
        std::net::SocketAddr::V4(a) => a,
        _ => panic!(),
    }
}
fn tcp_ephemeral() -> SocketAddrV4 {
    let s = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    match s.local_addr().unwrap() {
        std::net::SocketAddr::V4(a) => a,
        _ => panic!(),
    }
}
struct ChildGuard {
    child: Child,
    _out: BufReader<ChildStdout>,
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn run(config: &std::path::Path, token: &std::path::Path) -> ChildGuard {
    let mut child = Command::new(env!("CARGO_BIN_EXE_icell-smf-service"))
        .arg("--config")
        .arg(config)
        .env("ICELL_SMF_TOKEN_FILE", token)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    if !line.contains("independent SMF ready") {
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();
        panic!(
            "SMF start failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    ChildGuard { child, _out: out }
}
fn uplink(teid: u32, qfi: u8, src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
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
    bytes.extend([0x01, 0x23, 0x04, 0x56, 0, 9, 0, 0, 42]);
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
        payload: &bytes,
    }
    .encode()
    .unwrap()
}
struct ServerGuard {
    stop: Arc<AtomicBool>,
    task: Option<std::thread::JoinHandle<()>>,
}
impl Drop for ServerGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}
struct Files(PathBuf);
impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
#[test]
fn independent_smf_restart_cleans_old_upf_then_recreates() {
    let cp = udp();
    let cp_addr = addr(&cp);
    drop(cp);
    let ran = udp();
    let dn = udp();
    let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    let target = Ipv4Addr::new(192, 0, 2, 5);
    let mut daemon = Daemon::bind(UpfConfig {
        n4_bind: local,
        cp_peer: cp_addr,
        n3_bind: local,
        ran_peer: addr(&ran),
        dn_bind: local,
        dn_peer: addr(&dn),
        allowed_ue: vec![Ipv4Addr::new(10, 45, 0, 2)],
        dn_ipv4: target,
        max_sessions: 2,
        max_transactions: 32,
        peer_timeout_ms: 5000,
        recovery_timestamp: 500,
        local_limits: vec![],
    })
    .unwrap();
    let (n4, n3, _) = daemon.addresses().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = stop.clone();
    let task = std::thread::spawn(move || daemon.serve(&thread_stop).unwrap());
    let _server = ServerGuard {
        stop,
        task: Some(task),
    };
    let dir = std::env::temp_dir().join(format!(
        "icell-smf-restart-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let _files = Files(dir.clone());
    let token = dir.join("token");
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(&token, TEST_TOKEN).unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    let path = dir.join("smf.json");
    let bind = tcp_ephemeral();
    let mut cfg = serde_json::json!({"bind":bind,"cp":cp_addr,"up":n4,"upf_n3":"127.0.0.1","ran_n3":"127.0.0.3","ue_pool":"10.45.0.0","ue_prefix":24,"subscribers":["999701234567890"],"dnn":"internet","sst":1,"max_sessions":1,"recovery_timestamp":1000});
    // Tests run cross-platform; RAN data uses exact local socket IP. Different
    // logical N3 addresses are not required by service config, but UPF outer
    // downlink must match its actual RAN peer, so configure an alias on Linux
    // only? Here the CP/UP functions are already isolated by UDP ports; choose
    // the same loopback IP for UL/DL and adjust the service validation below.
    cfg["ran_n3"] = serde_json::json!("127.0.0.1");
    std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let process = run(&path, &token);
    let client = Client::new(bind, Token::new(TEST_TOKEN.into()).unwrap()).unwrap();
    let unauthorized = Client::new(bind, Token::new("b".repeat(64)).unwrap()).unwrap();
    let req = Prepare {
        imsi: "999701234567890".into(),
        psi: 1,
        dnn: "internet".into(),
        sst: 1,
        sd: None,
    };
    assert!(matches!(
        unauthorized.prepare(req.clone()),
        Err(Error::Denied)
    ));
    let lease = client.prepare(req.clone()).unwrap();
    let ran_peer = RanPeer {
        ip: Ipv4Addr::LOCALHOST,
        teid: 8,
    };
    assert!(client.confirm(lease.clone(), ran_peer, 2).is_err());
    client.confirm(lease.clone(), ran_peer, lease.qfi).unwrap();
    let packet = uplink(lease.upf_teid, lease.qfi, lease.ue_ipv4, target);
    ran.send_to(&packet, n3).unwrap();
    let mut buf = [0; 2048];
    assert!(dn.recv_from(&mut buf).is_ok());
    drop(process);
    cfg["recovery_timestamp"] = serde_json::json!(1001);
    std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let _restart = run(&path, &token);
    // New association erased old rules; old traffic cannot pass before recreate.
    ran.send_to(&packet, n3).unwrap();
    assert!(dn.recv_from(&mut buf).is_err());
    let recreated = client.prepare(req).unwrap();
    assert_ne!(lease.id, recreated.id);
    assert_ne!(lease.upf_teid, recreated.upf_teid);
    assert!(client.confirm(lease.clone(), ran_peer, lease.qfi).is_err());
    client
        .confirm(recreated.clone(), ran_peer, recreated.qfi)
        .unwrap();
    ran.send_to(&packet, n3).unwrap();
    assert!(dn.recv_from(&mut buf).is_err());
    ran.send_to(
        &uplink(recreated.upf_teid, recreated.qfi, recreated.ue_ipv4, target),
        n3,
    )
    .unwrap();
    assert!(dn.recv_from(&mut buf).is_ok());
    client.release(recreated).unwrap();
    client.release_association().unwrap();
}
