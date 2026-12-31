use icell_smpp::{
    bind_loopback, read_pdu, serve_next_with_sink, write_pdu, Body, Command, Credentials, Pdu,
    Policy, ShortMessage,
};
use icell_smsc::{Error, Outcome, Repository, State};
use std::net::{Ipv4Addr, SocketAddrV4};
use tokio::net::TcpStream;
use zeroize::Zeroizing;
async fn repo() -> Repository {
    let dsn =
        std::env::var("ICELL_SMSC_TEST_PG_URL").expect("explicit dedicated local test PostgreSQL");
    let cfg: tokio_postgres::Config = dsn.parse().unwrap();
    assert_eq!(cfg.get_dbname(), Some("icell_smsc_test"));
    assert!(!cfg.get_hosts().is_empty() && cfg.get_hostaddrs().is_empty());
    assert!(cfg.get_hosts().iter().all(|h|matches!(h,tokio_postgres::config::Host::Unix(p) if p.starts_with("/tmp")||p.starts_with("/private/tmp"))));
    let (client, connection) = cfg.connect(tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Repository::new(client)
}
fn message(data: &[u8]) -> ShortMessage {
    ShortMessage {
        source: "0010001".into(),
        destination: "0010002".into(),
        data_coding: 4,
        payload: data.to_vec(),
    }
}
fn policy() -> Policy {
    Policy {
        system_id: "esme".into(),
        password: Zeroizing::new("fixture".into()),
        allowed_source: "0010001".into(),
        allowed_destination: "0010002".into(),
        smsc_id: "icell".into(),
    }
}
async fn session(repo: &mut Repository, m: ShortMessage, status: u32) -> Option<String> {
    let listener = bind_loopback(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let p = policy();
    let server = serve_next_with_sink(&listener, &p, None, "trusted-stable-fixture", repo);
    let client = async {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let bind = Pdu::request(
            Command::BindTransceiver,
            1,
            Body::Bind(Credentials {
                system_id: "esme".into(),
                password: Zeroizing::new("fixture".into()),
            }),
        );
        write_pdu(&mut s, &bind).await.unwrap();
        assert_eq!(read_pdu(&mut s).await.unwrap().unwrap().status, 0);
        write_pdu(&mut s, &Pdu::request(Command::SubmitSm, 2, Body::Submit(m)))
            .await
            .unwrap();
        let resp = read_pdu(&mut s).await.unwrap().unwrap();
        assert_eq!(resp.status, status);
        let id = if let Body::Id(id) = resp.body {
            Some(id)
        } else {
            None
        };
        write_pdu(&mut s, &Pdu::request(Command::Unbind, 3, Body::Empty))
            .await
            .unwrap();
        assert_eq!(read_pdu(&mut s).await.unwrap().unwrap().status, 0);
        id
    };
    let (result, id) = tokio::join!(server, client);
    assert_eq!(result.unwrap(), usize::from(status == 0));
    id
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires dedicated temporary PostgreSQL"]
async fn smpp_to_queue_durable_retry_and_final_receipt() {
    let mut a = repo().await;
    a.migrate().await.unwrap();
    let id = session(&mut a, message(b"synthetic"), 0).await.unwrap();
    let id2 = session(&mut a, message(b"synthetic"), 0).await.unwrap();
    assert_eq!(id, id2);
    assert!(
        session(&mut a, message(b"conflicting"), icell_smpp::SYSTEM_ERROR)
            .await
            .is_none()
    );
    let mut b = repo().await;
    let (x, y) = tokio::join!(a.lease(20), b.lease(20));
    let mut both = [x.unwrap(), y.unwrap()];
    assert_eq!(both.iter().filter(|v| v.is_some()).count(), 1);
    let lease = both[0].take().or_else(|| both[1].take()).unwrap();
    assert_eq!(id, format!("sms-{}", lease.id));
    assert_eq!(lease.message.payload, b"synthetic");
    assert_eq!(lease.attempts, 1);
    assert_eq!(
        a.finish(lease.id, &lease.token, Outcome::Retry, 0)
            .await
            .unwrap(),
        State::Queued
    );
    assert_eq!(
        a.finish(lease.id, &lease.token, Outcome::Retry, 0)
            .await
            .unwrap(),
        State::Queued
    );
    assert!(a.receipt(lease.id).await.unwrap().is_none());
    let next = b.lease(20).await.unwrap().unwrap();
    assert_eq!(next.id, lease.id);
    assert_eq!(next.attempts, 2);
    assert!(matches!(
        a.finish(lease.id, &lease.token, Outcome::Delivered, 0)
            .await,
        Err(Error::Stale)
    ));
    assert_eq!(
        b.finish(next.id, &next.token, Outcome::Delivered, 0)
            .await
            .unwrap(),
        State::Delivered
    );
    assert_eq!(
        b.finish(next.id, &next.token, Outcome::Delivered, 0)
            .await
            .unwrap(),
        State::Delivered
    );
    let receipt = a.receipt(lease.id).await.unwrap().unwrap();
    assert_eq!(receipt.state, State::Delivered);
    assert_eq!(receipt.attempts, 2);
    assert!(a.lease(20).await.unwrap().is_none());
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires dedicated temporary PostgreSQL"]
async fn expired_lease_and_maximum_attempts_fail_closed() {
    let mut a = repo().await;
    a.migrate().await.unwrap();
    let id = a
        .enqueue("fixture", "expiry-fixture", &message(b"expiry"))
        .await
        .unwrap();
    assert_eq!(
        id,
        a.enqueue("fixture", "expiry-fixture", &message(b"expiry"))
            .await
            .unwrap()
    );
    assert!(matches!(
        a.enqueue("fixture", "expiry-fixture", &message(b"wrong"))
            .await,
        Err(Error::Conflict)
    ));
    let first = a.lease(1).await.unwrap().unwrap();
    assert_eq!(first.id, id);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(matches!(
        a.finish(id, &first.token, Outcome::Delivered, 0).await,
        Err(Error::Stale)
    ));
    let second = a.lease(20).await.unwrap().unwrap();
    assert_eq!(second.id, id);
    assert_eq!(second.attempts, 2);
    assert_eq!(
        a.finish(id, &second.token, Outcome::Retry, 0)
            .await
            .unwrap(),
        State::Queued
    );
    let third = a.lease(20).await.unwrap().unwrap();
    assert_eq!(third.attempts, 3);
    assert_eq!(
        a.finish(id, &third.token, Outcome::Retry, 0).await.unwrap(),
        State::Failed
    );
    let receipt = a.receipt(id).await.unwrap().unwrap();
    assert_eq!(receipt.state, State::Failed);
    assert_eq!(receipt.attempts, 3);
    assert!(a.lease(20).await.unwrap().is_none());
}
