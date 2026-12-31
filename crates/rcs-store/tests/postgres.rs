use icell_msrp::{
    bind_loopback,
    imdn::{Content, Endpoint, Envelope, Status},
    SessionRoute,
};
use icell_rcs_store::{Delivery, Error, Ledger};
use std::net::{Ipv4Addr, SocketAddrV4};
use tokio::net::TcpStream;
const DATE: &str = "2025-01-01T00:00:00Z";
async fn ledger() -> Ledger {
    let dsn = std::env::var("ICELL_RCS_TEST_PG_URL").expect("dedicated temporary local PostgreSQL");
    let cfg: tokio_postgres::Config = dsn.parse().unwrap();
    assert_eq!(cfg.get_dbname(), Some("icell_rcs_test"));
    assert!(!cfg.get_hosts().is_empty() && cfg.get_hostaddrs().is_empty());
    assert!(cfg.get_hosts().iter().all(|h|matches!(h,tokio_postgres::config::Host::Unix(p) if p.starts_with("/tmp")||p.starts_with("/private/tmp"))));
    let (client, conn) = cfg.connect(tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ledger::new(client)
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "dedicated ephemeral PostgreSQL required"]
async fn real_msrp_transport_and_durable_imdn_ledger() {
    let mut store = ledger().await;
    store.migrate().await.unwrap();
    let listener = bind_loopback(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let a = SessionRoute {
        local_path: "msrp://127.0.0.1:5001/alc-route;tcp".into(),
        remote_path: format!("msrp://127.0.0.1:{}/bob-route;tcp", addr.port()),
        local_identity: "sip:alice@lab.invalid".into(),
        remote_identity: "sip:bob@lab.invalid".into(),
    };
    let b = SessionRoute {
        local_path: a.remote_path.clone(),
        remote_path: a.local_path.clone(),
        local_identity: a.remote_identity.clone(),
        remote_identity: a.local_identity.clone(),
    };
    let receiver = async {
        let (s, _) = listener.accept().await.unwrap();
        let mut ep = Endpoint::new(s, b).unwrap();
        let m = ep.receive_text().await.unwrap();
        assert!(matches!(&m.content,Content::Text{text,..} if text=="synthetic"));
        ep.send_report(
            "recv-tx",
            "recv-wire",
            "real-receipt",
            "real-message",
            DATE,
            Status::Delivered,
        )
        .await
        .unwrap();
    };
    let sender = async {
        let msg = Envelope {
            from: a.local_identity.clone(),
            to: a.remote_identity.clone(),
            content: Content::Text {
                message_id: "real-message".into(),
                datetime: DATE.into(),
                text: "synthetic".into(),
            },
        };
        assert_eq!(
            store.record_message("trusted-dialog", &msg).await.unwrap(),
            Delivery::Pending
        );
        let s = TcpStream::connect(addr).await.unwrap();
        let mut ep = Endpoint::new(s, a).unwrap();
        ep.send_text(
            "sender-tx",
            "sender-wire",
            "real-message",
            DATE,
            "synthetic",
        )
        .await
        .unwrap();
        assert_eq!(
            store
                .delivery("trusted-dialog", "real-message")
                .await
                .unwrap(),
            Some(Delivery::Pending)
        );
        let report = ep.receive_report().await.unwrap();
        assert_eq!(
            store
                .record_report("trusted-dialog", &report)
                .await
                .unwrap(),
            Delivery::Delivered
        );
        assert_eq!(
            store
                .record_report("trusted-dialog", &report)
                .await
                .unwrap(),
            Delivery::Delivered
        );
        assert_eq!(
            store.record_message("trusted-dialog", &msg).await.unwrap(),
            Delivery::Delivered
        );
        let mut wrong = report.clone();
        wrong.from = "sip:other@lab.invalid".into();
        assert!(matches!(
            store.record_report("trusted-dialog", &wrong).await,
            Err(Error::Policy)
        ));
        let mut conflict = report;
        if let Content::Report { status, .. } = &mut conflict.content {
            *status = Status::Failed;
        }
        assert!(matches!(
            store.record_report("trusted-dialog", &conflict).await,
            Err(Error::Conflict)
        ));
    };
    tokio::join!(sender, receiver);
    drop(store);
    let reopened = ledger().await;
    assert_eq!(
        reopened
            .delivery("trusted-dialog", "real-message")
            .await
            .unwrap(),
        Some(Delivery::Delivered)
    );
}
