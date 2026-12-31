//! Requires an explicitly created disposable local test DB, never production.
use icell_charging::{Balance, Engine, Error, Phase, Request, Unit};
use icell_charging_pg::{PgEngine, PgError};
use tokio_postgres::{Client, NoTls};

async fn client() -> Client {
    // Use libpq-style driver config from environment; test-only plaintext Unix socket.
    let url = std::env::var("ICELL_CHARGING_TEST_DATABASE_URL")
        .expect("explicit disposable test database is required");
    let cfg: url_guard::LocalConfig = url_guard::LocalConfig::parse(&url);
    let (client, connection) = cfg.0.connect(NoTls).await.unwrap();
    tokio::spawn(async move {
        if connection.await.is_err() {
            eprintln!("test connection terminated");
        }
    });
    let row = client
        .query_one("SELECT current_database(), inet_server_addr() IS NULL", &[])
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "icell_charging_test");
    assert!(row.get::<_, bool>(1));
    client
}
mod url_guard {
    pub struct LocalConfig(pub tokio_postgres::Config);
    impl LocalConfig {
        pub fn parse(url: &str) -> Self {
            let cfg = url.parse::<tokio_postgres::Config>().unwrap();
            assert_eq!(cfg.get_dbname(), Some("icell_charging_test"));
            assert!(!cfg.get_hosts().is_empty());
            for host in cfg.get_hosts() {
                match host {
                    tokio_postgres::config::Host::Unix(path) => assert!(path.is_absolute()),
                    _ => {
                        panic!("only local Unix sockets are allowed by disposable integration test")
                    }
                }
            }
            assert!(cfg.get_hostaddrs().is_empty());
            Self(cfg)
        }
    }
}
fn request(
    id: &str,
    subscriber: &str,
    phase: Phase,
    number: u32,
    used: u64,
    requested: u64,
) -> Request {
    Request {
        session_id: id.into(),
        subscriber: subscriber.into(),
        rating_group: 10,
        unit: Unit::Octets,
        phase,
        number,
        used,
        requested,
    }
}
fn assert_domain<T: std::fmt::Debug>(r: Result<T, PgError>, expected: Error) {
    assert!(matches!(r,Err(PgError::Domain(v)) if v==expected), "{r:?}");
}

#[tokio::test]
#[ignore = "requires a new disposable PostgreSQL Unix-socket database"]
async fn durability_concurrency_and_engine_parity() {
    let mut a = PgEngine::new(client().await, 10, 20);
    a.migrate().await.unwrap();
    a.migrate().await.unwrap();
    let mut reference = Engine::new(10, 20);
    for subscriber in ["ue-a", "ue-b", "ue-max", "ue-event"] {
        let balance = if subscriber == "ue-max" {
            u64::MAX
        } else {
            100
        };
        a.provision(subscriber, balance).await.unwrap();
        reference.provision(subscriber, balance).unwrap();
    }
    for (group, unit, price) in [
        (10, Unit::Octets, 2),
        (11, Unit::Octets, 1),
        (20, Unit::Events, 10),
    ] {
        a.tariff(group, unit, price).await.unwrap();
        reference.tariff(group, unit, price).unwrap();
    }
    assert_domain(a.provision("ue-a", 100).await, Error::DuplicateConflict);
    assert_domain(
        a.tariff(10, Unit::Octets, 2).await,
        Error::DuplicateConflict,
    );
    let init = request("parity", "ue-a", Phase::Initial, 0, 0, 20);
    let initial = a.apply(init.clone()).await.unwrap();
    assert_eq!(initial, reference.apply(init.clone()).unwrap());
    let mut replay_client = PgEngine::new(client().await, 10, 20);
    assert_eq!(replay_client.apply(init.clone()).await.unwrap(), initial);
    let mut conflict = init.clone();
    conflict.requested = 19;
    assert_domain(a.apply(conflict).await, Error::DuplicateConflict);
    assert_domain(
        a.apply(request("parity", "ue-a", Phase::Update, 2, 0, 1))
            .await,
        Error::OutOfOrder,
    );
    assert_domain(
        a.apply(request("parity", "ue-a", Phase::Update, 1, 21, 1))
            .await,
        Error::UsageExceedsGrant,
    );
    assert_domain(
        a.apply(request("parity", "ue-b", Phase::Update, 1, 1, 1))
            .await,
        Error::IdentityMismatch,
    );
    assert_eq!(a.balance("ue-a").await.unwrap(), reference.balance("ue-a"));
    for r in [
        request("parity", "ue-a", Phase::Update, 1, 15, 30),
        request("parity", "ue-a", Phase::Terminate, 2, 12, 0),
    ] {
        assert_eq!(
            a.apply(r.clone()).await.unwrap(),
            reference.apply(r).unwrap()
        );
        assert_eq!(a.balance("ue-a").await.unwrap(), reference.balance("ue-a"));
    }
    drop(a);
    let mut a = PgEngine::new(client().await, 10, 20);
    let end = request("parity", "ue-a", Phase::Terminate, 2, 12, 0);
    assert_eq!(
        a.apply(end.clone()).await.unwrap(),
        reference.apply(end).unwrap()
    );
    assert_domain(
        a.apply(request("parity", "ue-a", Phase::Update, 3, 0, 1))
            .await,
        Error::Closed,
    );
    assert_eq!(
        a.top_up("ue-a", 10).await.unwrap(),
        reference.top_up("ue-a", 10).unwrap()
    );
    assert_eq!(
        a.balance("ue-a").await.unwrap(),
        Some(Balance {
            available: 56,
            reserved: 0,
            debited: 54
        })
    );
    // Independent DB clients racing for the same account can never overspend.
    let (r1, r2) = tokio::join!(
        a.apply(request("race-1", "ue-b", Phase::Initial, 0, 0, 40)),
        replay_client.apply(request("race-2", "ue-b", Phase::Initial, 0, 0, 40))
    );
    let (r1, r2) = (r1.unwrap(), r2.unwrap());
    assert_eq!(r1.granted + r2.granted, 50);
    assert_eq!(
        a.balance("ue-b").await.unwrap(),
        Some(Balance {
            available: 0,
            reserved: 100,
            debited: 0
        })
    );
    // A simultaneous replay of a new event is executed once, despite no existing row.
    let mut event = request("sms", "ue-event", Phase::Event, 0, 0, 3);
    event.rating_group = 20;
    event.unit = Unit::Events;
    let (r1, r2) = tokio::join!(a.apply(event.clone()), replay_client.apply(event.clone()));
    assert_eq!(r1.unwrap(), r2.unwrap());
    assert_eq!(
        a.balance("ue-event").await.unwrap(),
        Some(Balance {
            available: 70,
            reserved: 0,
            debited: 30
        })
    );
    event.session_id = "sms2".into();
    event.requested = 8;
    assert_domain(a.apply(event).await, Error::InsufficientCredit);
    assert_eq!(
        a.balance("ue-event").await.unwrap(),
        Some(Balance {
            available: 70,
            reserved: 0,
            debited: 30
        })
    );
    // Preserve the full u64 upper limit instead of truncating to bigint.
    let mut max = request("maximum", "ue-max", Phase::Initial, 0, 0, u64::MAX);
    max.rating_group = 11;
    assert_eq!(a.apply(max.clone()).await.unwrap().granted, u64::MAX);
    assert_domain(a.top_up("ue-max", 1).await, Error::Overflow);
    max.phase = Phase::Terminate;
    max.number = 1;
    max.used = u64::MAX;
    max.requested = 0;
    a.apply(max).await.unwrap();
    assert_eq!(
        a.balance("ue-max").await.unwrap(),
        Some(Balance {
            available: 0,
            reserved: 0,
            debited: u64::MAX
        })
    );
    // Verify no duplicate journal row and no row for rejected events.
    let check = client().await;
    let n = check
        .query_one(
            "SELECT count(*) FROM icell_charging.journal WHERE session_id='sms'",
            &[],
        )
        .await
        .unwrap()
        .get::<_, i64>(0);
    assert_eq!(n, 1);
    let n = check
        .query_one(
            "SELECT count(*) FROM icell_charging.journal WHERE session_id='sms2'",
            &[],
        )
        .await
        .unwrap()
        .get::<_, i64>(0);
    assert_eq!(n, 0);
    let n = check
        .query_one(
            "SELECT count(*) FROM icell_charging.journal WHERE session_id='parity'",
            &[],
        )
        .await
        .unwrap()
        .get::<_, i64>(0);
    assert_eq!(n, 3);
    let mut limited = PgEngine::new(client().await, 4, 1);
    assert_domain(limited.provision("too-many", 0).await, Error::Capacity);
    assert_domain(
        limited
            .apply(request("capacity", "ue-a", Phase::Initial, 0, 0, 1))
            .await,
        Error::Capacity,
    );
}
