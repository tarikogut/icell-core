use icell_identity::{Plmn, Supi};
use icell_mvno_pg::{
    Dnn, Error, OperatorId, PgRegistry, RegistryAdmin, TenantId, TenantPolicy, TrustedTenant,
};
use tokio_postgres::{Client, NoTls};
async fn client() -> Client {
    let raw = std::env::var("ICELL_MVNO_TEST_DATABASE_URL")
        .expect("explicit disposable test DB required");
    let cfg = raw.parse::<tokio_postgres::Config>().unwrap();
    assert_eq!(cfg.get_dbname(), Some("icell_mvno_test"));
    assert!(!cfg.get_hosts().is_empty());
    for host in cfg.get_hosts() {
        match host {
            tokio_postgres::config::Host::Unix(path) => assert!(path.is_absolute()),
            _ => panic!("integration requires Unix socket only"),
        }
    }
    assert!(cfg.get_hostaddrs().is_empty());
    let (client, connection) = cfg.connect(NoTls).await.unwrap();
    tokio::spawn(async move {
        if connection.await.is_err() {
            eprintln!("test connection ended")
        }
    });
    let assertion = client
        .query_one("SELECT current_database(),inet_server_addr() IS NULL", &[])
        .await
        .unwrap();
    assert_eq!(assertion.get::<_, String>(0), "icell_mvno_test");
    assert!(assertion.get::<_, bool>(1));
    client
}
fn policy(tenant: &str, prefix: &str, dnns: &[&str]) -> TenantPolicy {
    let home = Plmn::new("001", "01").unwrap();
    TenantPolicy {
        tenant: TenantId::new(tenant).unwrap(),
        host: OperatorId::new("host-lab").unwrap(),
        home_plmn: home.clone(),
        imsi_prefix: prefix.into(),
        allowed_serving: vec![home, Plmn::new("999", "70").unwrap()],
        allowed_dnns: dnns.iter().map(|s| Dnn::new(s).unwrap()).collect(),
    }
}
fn scope(tenant: &str) -> TrustedTenant {
    TrustedTenant::from_authenticated_tenant(TenantId::new(tenant).unwrap())
}
#[tokio::test]
#[ignore = "requires an empty disposable local PostgreSQL database"]
async fn tenant_isolation_and_roaming_policy() {
    let admin = RegistryAdmin::from_trusted_control_plane();
    let mut a = PgRegistry::new(client().await);
    a.migrate().await.unwrap();
    a.migrate().await.unwrap();
    let home = Plmn::new("001", "01").unwrap();
    let visited = Plmn::new("999", "70").unwrap();
    a.register_operator(&admin, OperatorId::new("host-lab").unwrap(), home.clone())
        .await
        .unwrap();
    a.register_tenant(&admin, policy("blue", "001011", &["internet", "ims"]))
        .await
        .unwrap();
    a.register_tenant(&admin, policy("green", "001012", &["internet"]))
        .await
        .unwrap();
    assert!(matches!(
        a.register_tenant(&admin, policy("overlap", "0010119", &["internet"]))
            .await,
        Err(Error::Conflict)
    ));
    assert!(matches!(
        a.register_tenant(&admin, policy("same", "001011", &["internet"]))
            .await,
        Err(Error::Conflict)
    ));
    let mut b = PgRegistry::new(client().await);
    let (one, two) = tokio::join!(
        a.register_tenant(&admin, policy("race-a", "001013", &["internet"])),
        b.register_tenant(&admin, policy("race-b", "0010131", &["internet"]))
    );
    assert!(matches!(
        (&one, &two),
        (Ok(()), Err(Error::Conflict)) | (Err(Error::Conflict), Ok(()))
    ));
    let blue = scope("blue");
    let green = scope("green");
    let i1 = Supi::from_imsi("001011000000001").unwrap();
    let i2 = Supi::from_imsi("001012000000001").unwrap();
    let common = Dnn::new("Internet").unwrap();
    let ims = Dnn::new("ims").unwrap();
    assert!(matches!(
        a.bind_subscriber(&green, &i1, &common).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        a.bind_subscriber(&blue, &i2, &common).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        a.bind_subscriber(&green, &i2, &ims).await,
        Err(Error::Denied)
    ));
    let one = a.bind_subscriber(&blue, &i1, &common).await.unwrap();
    let two = b.bind_subscriber(&green, &i2, &common).await.unwrap();
    assert_ne!(one.charging_account, two.charging_account);
    assert_eq!(one.charging_account.as_str(), "mvno:blue:001011000000001");
    assert!(matches!(
        a.bind_subscriber(&blue, &i1, &ims).await,
        Err(Error::Conflict)
    ));
    assert!(a.lookup(&green, &i1).await.unwrap().is_none());
    assert!(a.lookup(&blue, &i2).await.unwrap().is_none());
    assert!(matches!(
        b.authorize(&green, &i1, &home, &common).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        a.authorize(&blue, &i1, &home, &ims).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        a.authorize(&blue, &i1, &Plmn::new("999", "71").unwrap(), &common)
            .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        a.authorize(&blue, &i1, &Plmn::new("286", "01").unwrap(), &common)
            .await,
        Err(Error::InvalidInput)
    ));
    assert!(
        !a.authorize(&blue, &i1, &home, &common)
            .await
            .unwrap()
            .roaming
    );
    let access = b.authorize(&green, &i2, &visited, &common).await.unwrap();
    assert!(access.roaming);
    assert_eq!(access.host_plmn, home);
    assert_eq!(access.binding, two);
    drop(a);
    drop(b);
    let a = PgRegistry::new(client().await);
    assert_eq!(a.lookup(&blue, &i1).await.unwrap(), Some(one));
    assert!(a.lookup(&green, &i1).await.unwrap().is_none());
    let check = client().await;
    let result=check.execute("INSERT INTO icell_mvno.subscriber(tenant_id,imsi,imsi_prefix,dnn) VALUES('green','001011000000009','001011','ims')",&[]).await;
    assert!(result.is_err());
    let count = check
        .query_one("SELECT count(*) FROM icell_mvno.subscriber", &[])
        .await
        .unwrap()
        .get::<_, i64>(0);
    assert_eq!(count, 2);
}
