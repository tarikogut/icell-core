use icell_charging::{Balance, Engine, Unit};
use icell_usage_charging::{ack, sbi::SbiBridge, Binding, Bridge, Report};

use std::net::{SocketAddr, SocketAddrV4};
use tokio::net::{TcpListener, UdpSocket};
fn v4(a: SocketAddr) -> SocketAddrV4 {
    match a {
        SocketAddr::V4(v) => v,
        _ => panic!(),
    }
}
fn binding(peer: SocketAddrV4) -> Binding {
    Binding {
        peer,
        cp_seid: 41,
        up_seid: 42,
        urr: 7,
        epoch: "proof-001".into(),
        tenant: "test".into(),
        subscriber: "imsi-001010000000001".into(),
        rating_group: 10,
        quota: 60,
    }
}
fn report() -> Report {
    Report {
        cp_seid: 41,
        sequence: 19,
        urr: 7,
        report_sequence: 0,
        start: 3_900_000_000,
        end: 3_900_000_001,
        octets: 50,
        quota_trigger: true,
    }
}
#[test]
fn codec() {
    let r = report();
    let b = r.encode().unwrap();
    assert_eq!(Report::decode(&b).unwrap(), r);
    assert_eq!(&b[..2], &[0x21, 56]);
    let mut bad = b;
    bad[20] = 4;
    assert!(Report::decode(&bad).is_err());
}
async fn sockets() -> (UdpSocket, UdpSocket, Binding) {
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let p = binding(v4(a.local_addr().unwrap()));
    (a, b, p)
}
async fn report_send(a: &UdpSocket, b: &UdpSocket, r: Report) -> bool {
    a.send_to(&r.encode().unwrap(), b.local_addr().unwrap())
        .await
        .unwrap();
    let mut buf = [0; 256];
    let (n, peer) = tokio::time::timeout(std::time::Duration::from_secs(3), a.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer, b.local_addr().unwrap());
    ack(&buf[..n], 42, r.sequence).unwrap()
}
#[tokio::test]
async fn actual_udp_and_h2() {
    let (a, b, p) = sockets().await;
    let mut engine = Engine::new(4, 4);
    engine.provision(&p.subscriber, 100).unwrap();
    engine.tariff(10, Unit::Octets, 1).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let server = tokio::spawn(icell_chf_sbi::serve(l, engine));
    let mut cl = icell_nchf_client::NchfClient::connect(addr).await.unwrap();
    let (bridge, g) = SbiBridge::reserve(
        Bridge::new(p).unwrap(),
        &mut cl,
        "00000000-0000-4000-8000-000000000099",
        41,
        3_900_000_000,
    )
    .await
    .unwrap();
    assert_eq!(g.granted_unit.total_volume, Some(60));
    let (g, ok) = tokio::join!(
        bridge.receive_once(&mut cl, &b),
        report_send(&a, &b, report())
    );
    assert!(ok);
    assert_eq!(g.unwrap().granted_unit.total_volume, Some(50));
    cl.reconnect().await.unwrap();
    let (g, ok) = tokio::join!(
        bridge.receive_once(&mut cl, &b),
        report_send(&a, &b, report())
    );
    assert!(ok);
    assert_eq!(g.unwrap().granted_unit.total_volume, Some(50));
    let mut next = report();
    next.report_sequence = 1;
    next.sequence = 20;
    next.octets = 50;
    let (g, ok) = tokio::join!(bridge.receive_once(&mut cl, &b), report_send(&a, &b, next));
    assert!(ok);
    assert_eq!(g.unwrap().granted_unit.total_volume, Some(0));
    bridge.finish(&mut cl, 2, 0, next.end).await.unwrap();
    server.abort();
}
#[tokio::test]
#[ignore = "requires private disposable PostgreSQL database"]
async fn pg_restart_repeat() {
    let url = std::env::var("ICELL_USAGE_TEST_PG").unwrap();
    let cfg: tokio_postgres::Config = url.parse().unwrap();
    assert_eq!(cfg.get_dbname(), Some("icell_usage_test"));
    assert!(
        !cfg.get_hosts().is_empty()
            && cfg.get_hostaddrs().is_empty()
            && cfg
                .get_hosts()
                .iter()
                .all(|h| matches!(h,tokio_postgres::config::Host::Unix(p) if p.is_absolute()))
    );
    let (a, b, p) = sockets().await;
    let mut db = icell_chf_sbi::connect_postgres(&url).await.unwrap();
    db.migrate().await.unwrap();
    db.provision(&p.subscriber, 100).await.unwrap();
    db.tariff(10, Unit::Octets, 1).await.unwrap();
    let bridge = Bridge::new(p.clone()).unwrap();
    assert_eq!(bridge.reserve(&mut db).await.unwrap().granted, 60);
    let (d, ok) = tokio::join!(
        bridge.receive_once(&mut db, &b),
        report_send(&a, &b, report())
    );
    assert!(ok);
    assert_eq!(d.unwrap().granted, 50);
    drop(db);
    drop(bridge);
    let mut db = icell_chf_sbi::connect_postgres(&url).await.unwrap();
    let bridge = Bridge::new(p.clone()).unwrap();
    let (d, ok) = tokio::join!(
        bridge.receive_once(&mut db, &b),
        report_send(&a, &b, report())
    );
    assert!(ok);
    assert_eq!(d.unwrap().granted, 50);
    let mut bad = report();
    bad.octets = 51;
    let (d, ok) = tokio::join!(bridge.receive_once(&mut db, &b), report_send(&a, &b, bad));
    assert!(!ok && d.is_err());
    let mut next = report();
    next.sequence = 20;
    next.report_sequence = 1;
    let (d, ok) = tokio::join!(bridge.receive_once(&mut db, &b), report_send(&a, &b, next));
    assert!(ok);
    assert_eq!(d.unwrap().granted, 0);
    bridge.finish(&mut db, 2, 0).await.unwrap();
    assert_eq!(
        db.balance(&p.subscriber).await.unwrap(),
        Some(Balance {
            available: 0,
            reserved: 0,
            debited: 100
        })
    );
}
