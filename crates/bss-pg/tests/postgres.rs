use icell_bss_pg::{Bss, Error, Invoice, Rated, Role, Scope};
use icell_mvno_pg::TenantId;
use tokio_postgres::{config::Host, Client, NoTls};
async fn db() -> Client {
    let cfg = std::env::var("ICELL_BSS_TEST_DSN")
        .expect("disposable database required")
        .parse::<tokio_postgres::Config>()
        .unwrap();
    assert_eq!(cfg.get_dbname(), Some("icell_bss_test"));
    assert!(!cfg.get_hosts().is_empty());
    assert!(cfg
        .get_hosts()
        .iter()
        .all(|h| matches!(h,Host::Unix(p) if p.is_absolute())));
    assert!(cfg.get_hostaddrs().is_empty());
    let (db, conn) = cfg.connect(NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    assert!(db
        .query_one("SELECT inet_server_addr() IS NULL", &[])
        .await
        .unwrap()
        .get::<_, bool>(0));
    db
}
fn scope(t: &str, role: Role) -> Scope {
    Scope::from_authenticated(TenantId::new(t).unwrap(), role).unwrap()
}
#[tokio::test]
#[ignore = "requires dedicated temporary Unix-only PostgreSQL"]
async fn tenant_inventory_rating_invoice_and_settlement() {
    let fixture = db().await;
    let mut b = Bss::new(db().await);
    b.migrate().await.unwrap();
    b.migrate().await.unwrap();
    fixture.batch_execute("INSERT INTO icell_mvno.operator(operator_id,mcc,mnc) VALUES('host','001','01');
      INSERT INTO icell_mvno.tenant(tenant_id,host_operator,home_mcc,home_mnc,imsi_prefix) VALUES('blue','host','001','01','001011'),('green','host','001','01','001012');
      INSERT INTO icell_mvno.data_network(tenant_id,dnn) VALUES('blue','internet'),('green','internet');
      INSERT INTO icell_mvno.subscriber(tenant_id,imsi,imsi_prefix,dnn) VALUES('blue','001011234567890','001011','internet'),('green','001012234567890','001012','internet')").await.unwrap();
    let op = scope("blue", Role::Operator);
    let other = scope("green", Role::Operator);
    let dealer = scope("blue", Role::Reseller("dealer".into()));
    let center = scope("blue", Role::CallCenter);
    let outsider = scope("blue", Role::Reseller("outsider".into()));
    b.party(&op, "dealer", "reseller", None, "Dealer")
        .await
        .unwrap();
    b.party(&op, "outsider", "reseller", None, "Outside")
        .await
        .unwrap();
    b.party(&dealer, "retail", "retail", Some("dealer"), "Retail")
        .await
        .unwrap();
    assert!(matches!(
        b.party(&dealer, "vendor2", "vendor", None, "Vendor").await,
        Err(Error::Denied)
    ));
    b.party(&op, "carrier", "vendor", None, "Carrier")
        .await
        .unwrap();
    b.party(&op, "wholesale", "wholesale", None, "Wholesale")
        .await
        .unwrap();
    b.party(&other, "retail", "retail", None, "Other tenant")
        .await
        .unwrap();
    let sim = "8901011234567890123";
    b.stock(&op, sim, "001011234567890", "90000111111")
        .await
        .unwrap();
    assert!(b
        .stock(&other, sim, "001012234567890", "90000222222")
        .await
        .is_err());
    assert!(b
        .stock(
            &other,
            "8901011234567890124",
            "001011234567890",
            "90000333333"
        )
        .await
        .is_err());
    assert!(matches!(
        b.assign(&center, "forbidden", "retail", sim).await,
        Err(Error::Denied)
    ));
    assert!(b.assign(&other, "cross", "retail", sim).await.is_err());
    assert!(matches!(
        b.assign(&outsider, "cross", "retail", sim).await,
        Err(Error::Denied)
    ));
    b.assign(&dealer, "order-1", "retail", sim).await.unwrap();
    b.assign(&dealer, "order-1", "retail", sim).await.unwrap();
    assert!(matches!(
        b.assign(&op, "order-2", "retail", sim).await,
        Err(Error::Conflict)
    ));
    assert_eq!(
        b.customer_inventory(&center, "retail").await.unwrap()[0].iccid,
        sim
    );
    assert!(b
        .customer_inventory(&other, "retail")
        .await
        .unwrap()
        .is_empty());
    assert!(matches!(
        b.customer_inventory(&outsider, "retail").await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        b.rate(&center, "carrier", "voice", "90", 1, 3, 8, "TRY")
            .await,
        Err(Error::Denied)
    ));
    b.rate(&op, "carrier", "voice", "9", 1, 2, 3, "TRY")
        .await
        .unwrap();
    b.rate(&op, "carrier", "voice", "90", 1, 4, 9, "TRY")
        .await
        .unwrap();
    b.rate(&op, "carrier", "voice", "90", 2, 5, 10, "TRY")
        .await
        .unwrap();
    b.rate(&op, "carrier", "sms", "90", 1, 1, 2, "TRY")
        .await
        .unwrap();
    let rated = b
        .rate_cdr(
            &op, "cdr1", "retail", "carrier", "voice", "90555", 10, "TRY",
        )
        .await
        .unwrap();
    assert_eq!(
        rated,
        Rated {
            cost: 50,
            charge: 100,
            currency: "TRY".into()
        }
    );
    assert_eq!(
        b.rate_cdr(&op, "cdr1", "retail", "carrier", "voice", "90555", 10, "TRY")
            .await
            .unwrap(),
        rated
    );
    assert!(matches!(
        b.rate_cdr(&op, "cdr1", "retail", "carrier", "voice", "90555", 11, "TRY")
            .await,
        Err(Error::Conflict)
    ));
    assert!(matches!(
        b.rate_cdr(&other, "cdr1", "retail", "carrier", "voice", "90555", 10, "TRY")
            .await,
        Err(Error::Denied)
    ));
    b.rate_cdr(&op, "cdr2", "retail", "carrier", "sms", "90555", 2, "TRY")
        .await
        .unwrap();
    let invoice = b.invoice(&op, "invoice1", "retail", "TRY").await.unwrap();
    assert_eq!(
        invoice,
        Invoice {
            total: 104,
            items: 2,
            currency: "TRY".into()
        }
    );
    assert_eq!(
        b.invoice(&op, "invoice1", "retail", "TRY").await.unwrap(),
        invoice
    );
    assert!(matches!(
        b.invoice(&op, "invoice2", "retail", "TRY").await,
        Err(Error::Missing)
    ));
    assert!(matches!(
        b.invoice(&center, "invoice2", "retail", "TRY").await,
        Err(Error::Denied)
    ));
    fixture.execute("INSERT INTO icell_charging.account(subscriber,available,reserved,debited) VALUES('mvno:blue:001011234567890',10,0,0)",&[]).await.unwrap();
    let retail = scope("blue", Role::Retail("retail".into()));
    assert_eq!(
        b.balance(&retail, "retail", sim).await.unwrap().available,
        10
    );
    assert!(matches!(
        b.balance(&other, "retail", sim).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        b.topup(&retail, "top1", "retail", sim, 25).await,
        Err(Error::Denied)
    ));
    assert_eq!(b.topup(&op, "top1", "retail", sim, 25).await.unwrap(), 35);
    assert_eq!(b.topup(&op, "top1", "retail", sim, 25).await.unwrap(), 35);
    assert!(matches!(
        b.topup(&op, "top1", "retail", sim, 26).await,
        Err(Error::Conflict)
    ));
    assert_eq!(
        b.balance(&dealer, "retail", sim).await.unwrap().available,
        35
    );
    let row = fixture
        .query_one(
            "SELECT SUM(amount)::bigint,COUNT(*) FROM icell_bss.settlement WHERE tenant='blue'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 52);
    assert_eq!(row.get::<_, i64>(1), 2);

    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Method, Request, StatusCode};
    use hyper_util::rt::TokioIo;
    use sha2::{Digest, Sha256};
    let digest = |token: &str| format!("{:x}", Sha256::digest(token.as_bytes()));
    let admin = "synthetic-operator-blue-0123456789abcdef";
    let dealer_token = "synthetic-reseller-blue-0123456789abcdef";
    let other_token = "synthetic-operator-green-0123456789abcdef";
    let center_token = "synthetic-callcenter-blue-0123456789abcdef";
    let acl = icell_bss_pg::http::Acl::parse(
        &serde_json::to_vec(&serde_json::json!([
      {"tenant":"blue","role":"operator","sha256":digest(admin)},
      {"tenant":"blue","role":"reseller","reseller":"dealer","sha256":digest(dealer_token)},
      {"tenant":"green","role":"operator","sha256":digest(other_token)},
      {"tenant":"blue","role":"call-center","sha256":digest(center_token)}]))
        .unwrap(),
    )
    .unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let server = tokio::spawn(icell_bss_pg::http::serve(l, Bss::new(db().await), acl));
    async fn req(
        addr: std::net::SocketAddr,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(sock))
            .await
            .unwrap();
        let task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header("host", addr.to_string())
            .header("content-type", "application/json")
            .header("connection", "close");
        if let Some(token) = token {
            b = b.header("authorization", format!("Bearer {token}"));
        }
        let r = sender
            .send_request(
                b.body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
                    .unwrap(),
            )
            .await
            .unwrap();
        let code = r.status();
        let body = r.into_body().collect().await.unwrap().to_bytes();
        task.abort();
        (code, serde_json::from_slice(&body).unwrap())
    }
    let (code, body) = req(
        addr,
        Method::GET,
        "/v1/inventory/retail",
        Some(dealer_token),
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["items"][0]["iccid"], sim);
    let (code, body) = req(
        addr,
        Method::GET,
        "/v1/inventory/retail",
        Some(other_token),
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["items"], serde_json::json!([]));
    assert_eq!(
        req(
            addr,
            Method::GET,
            "/v1/inventory/retail",
            None,
            serde_json::Value::Null
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        req(
            addr,
            Method::POST,
            "/v1/parties",
            Some(admin),
            serde_json::json!({"id":"forged","tenant":"green","kind":"vendor","label":"bad"})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(req(addr,Method::POST,"/v1/rates",Some(center_token),serde_json::json!({"vendor":"carrier","service":"voice","prefix":"90","version":3,"buy":1,"sell":2,"currency":"TRY"})).await.0,StatusCode::FORBIDDEN);
    assert_eq!(
        req(
            addr,
            Method::POST,
            "/v1/parties",
            Some(dealer_token),
            serde_json::json!({"id":"retail2","kind":"retail","parent":"dealer","label":"New"})
        )
        .await
        .0,
        StatusCode::OK
    );
    server.abort();
    let _ = server.await;
}
