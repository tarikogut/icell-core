use icell_hss_diameter::{
    transport::{serve_one, serve_relay_one, Application, RelayPeer},
    PeerPolicy,
};
use icell_hss_pg::HssRepository;
use std::io;
#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let c = icell_config::Config::from_cli()?;
    c.ensure_synthetic_subscriber()?;
    let app = match std::env::var("ICELL_HSS_APP").as_deref() {
        Ok("s6a") | Err(_) => Application::S6a,
        Ok("cx") => Application::Cx,
        _ => return Err(io::Error::other("ICELL_HSS_APP must be s6a or cx")),
    };
    let (addr, peer) = match app {
        Application::S6a => (c.listen.hss_s6a, &c.diameter.mme_host),
        Application::Cx => (c.listen.hss_cx, &c.diameter.scscf_host),
    };
    let dsn = std::env::var("ICELL_HSS_PG_URL")
        .map_err(|_| io::Error::other("set ICELL_HSS_PG_URL to a dedicated local lab database"))?;
    let (client, connection) = icell_config::local_pg_config(&dsn)?
        .connect(tokio_postgres::NoTls)
        .await
        .map_err(|_| io::Error::other("local PostgreSQL connection failed"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let repo = HssRepository::new(client);
    repo.migrate()
        .await
        .map_err(|_| io::Error::other("HSS migration failed"))?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let d = &c.diameter;
    let relay = if matches!(app, Application::S6a) {
        d.hss_s6a_relay.as_ref()
    } else {
        None
    };
    let policy = PeerPolicy {
        origin_host: relay.map_or(peer.as_str(), |r| r.original_host.as_str()),
        origin_realm: relay.map_or(d.realm.as_str(), |r| r.original_realm.as_str()),
        hss_host: &d.hss_host,
        hss_realm: &d.realm,
        mcc: relay.map_or(c.network.mcc.as_str(), |r| r.visited_mcc.as_str()),
        mnc: relay.map_or(c.network.mnc.as_str(), |r| r.visited_mnc.as_str()),
        ims_visited_network: &d.ims_visited_network,
        scscf: &d.scscf_uri,
    };
    eprintln!(
        "HSS one-peer lab {:?} {} PLMN {}-{} (local PostgreSQL)",
        app,
        listener.local_addr()?,
        c.network.mcc,
        c.network.mnc
    );
    let result = if let Some(r) = relay {
        let proxy = RelayPeer {
            host: &r.relay_host,
            realm: &r.relay_realm,
        };
        serve_relay_one(listener, &policy, &proxy, app, &repo).await
    } else {
        serve_one(listener, &policy, app, &repo).await
    };
    result.map_err(|_| io::Error::other("HSS lab connection ended or rejected"))?;
    Ok(())
}
