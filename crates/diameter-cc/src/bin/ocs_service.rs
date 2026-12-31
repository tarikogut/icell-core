use diameter_cc::{adapter::TrustedContext, transport::serve_one};
use icell_charging::{CreditBackend, Engine, Unit};
use std::io;
async fn run<B: CreditBackend>(c: &icell_config::Config, engine: &mut B) -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind(c.listen.ocs_diameter).await?;
    let subscriber = c.imsi();
    let account = c.charging_subscriber();
    let d = &c.diameter;
    let ctx = TrustedContext {
        origin_host: &d.charging_peer_host,
        origin_realm: &d.realm,
        destination_realm: &d.realm,
        service_context: &d.service_context,
        subscription_kind: 1,
        subscription_data: &subscriber,
        account: &account,
        rating_group: d.rating_group,
    };
    eprintln!(
        "OCS one-peer lab {} PLMN {}-{}",
        listener.local_addr()?,
        c.network.mcc,
        c.network.mnc
    );
    serve_one(listener, engine, &ctx, &d.ocs_host, &d.realm)
        .await
        .map_err(|_| io::Error::other("OCS lab connection ended or rejected"))?;
    Ok(())
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let c = icell_config::Config::from_cli()?;
    c.ensure_synthetic_subscriber()?;
    if let Ok(dsn) = std::env::var("ICELL_CHARGING_PG_URL") {
        let (client, connection) = icell_config::local_pg_config(&dsn)?
            .connect(tokio_postgres::NoTls)
            .await
            .map_err(|_| io::Error::other("local PostgreSQL connection failed"))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut e = icell_charging_pg::PgEngine::new(client, 16, 64);
        e.migrate()
            .await
            .map_err(|_| io::Error::other("charging migration failed"))?;
        run(&c, &mut e).await
    } else {
        let mut e = Engine::new(1, 64);
        e.provision(&c.charging_subscriber(), 10_000)
            .map_err(|_| io::Error::other("synthetic account failed"))?;
        e.tariff(c.diameter.rating_group, Unit::Octets, 1)
            .map_err(|_| io::Error::other("synthetic tariff failed"))?;
        run(&c, &mut e).await
    }
}
