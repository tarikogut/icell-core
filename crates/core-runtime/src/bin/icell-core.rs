use diameter_cc::adapter::TrustedContext;
use icell_config::{ConfigSource, ReloadStore};
use icell_core_runtime::{connect, db_config, readiness, shutdown, watch_config};
use icell_hss_diameter::{
    transport::{Application, RelayPeer},
    PeerPolicy,
};
use std::io;
use tokio::net::TcpListener;
#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let source = ConfigSource::from_cli()?;
    let initial = source.load()?;
    initial.config.ensure_synthetic_subscriber()?;
    let c = initial.config.clone();
    let store = ReloadStore::new(initial);
    let pg = db_config()?;
    let repo = icell_hss_pg::HssRepository::new(connect(&pg).await?);
    repo.migrate()
        .await
        .map_err(|_| io::Error::other("HSS migration failed"))?;
    let mut mvno = icell_mvno_pg::PgRegistry::new(connect(&pg).await?);
    mvno.migrate()
        .await
        .map_err(|_| io::Error::other("MVNO migration failed"))?;
    let mut ocs = icell_charging_pg::PgEngine::new(connect(&pg).await?, 1024, 4096);
    ocs.migrate()
        .await
        .map_err(|_| io::Error::other("charging migration failed"))?;
    let chf = icell_charging_pg::PgEngine::new(connect(&pg).await?, 1024, 4096);
    let probe = connect(&pg).await?;
    // Bind all implemented sockets before publishing readiness; port collisions
    // fail startup rather than leaving a silently partial product process.
    let nrf = TcpListener::bind(c.listen.nrf_sbi).await?;
    let chf_sock = TcpListener::bind(c.listen.chf_sbi).await?;
    let s6a = TcpListener::bind(c.listen.hss_s6a).await?;
    let cx = TcpListener::bind(c.listen.hss_cx).await?;
    let ocs_sock = TcpListener::bind(c.listen.ocs_diameter).await?;
    let health = TcpListener::bind(c.listen.runtime_health).await?;
    eprintln!("iCell core integration runtime: PLMN {}-{}; NRF, CHF, HSS S6a/Cx, OCS; persistent PostgreSQL; readiness {}",c.network.mcc,c.network.mnc,c.listen.runtime_health);
    eprintln!("Other core NFs remain separately implemented/planned; no complete-operator readiness claim. No auto-funding or subscriber keys.");
    let telemetry = icell_core_runtime::telemetry::Telemetry::started();
    tokio::select! {
       result=shutdown()=>{result?;eprintln!("iCell stop signal received");Ok(())}
       result=icell_nrf_sbi::serve(nrf)=>result,
       result=icell_chf_sbi::serve_with_plmn(chf_sock,chf,&c.network.mcc,&c.network.mnc)=>result,
       result=serve_hss(s6a,Application::S6a,&repo,&store,&telemetry)=>result,
       result=serve_hss(cx,Application::Cx,&repo,&store,&telemetry)=>result,
       result=serve_ocs(ocs_sock,&mut ocs,&store,&telemetry)=>result,
       result=readiness(health,&probe,&store,&telemetry)=>result,
       result=watch_config(source.path().map(|p|p.to_path_buf()),&store)=>result,
    }
}

/// Snapshot trusted allowlists at accept, before CER. Existing connections
/// continue under the original snapshot; there is no retroactive privilege.
async fn serve_hss(
    listener: TcpListener,
    application: Application,
    repo: &icell_hss_pg::HssRepository,
    store: &ReloadStore,
    telemetry: &icell_core_runtime::telemetry::Telemetry,
) -> io::Result<()> {
    loop {
        let (socket, _) = listener.accept().await?;
        let service = if application == Application::Cx { 3 } else { 2 };
        telemetry.connection(service, false);
        let snapshot = store.snapshot()?;
        let c = &snapshot.config;
        let d = &c.diameter;
        let relay = if application == Application::S6a {
            d.hss_s6a_relay.as_ref()
        } else {
            None
        };
        let policy = PeerPolicy {
            origin_host: if application == Application::Cx {
                &d.scscf_host
            } else {
                relay.map_or(d.mme_host.as_str(), |r| r.original_host.as_str())
            },
            origin_realm: relay.map_or(d.realm.as_str(), |r| r.original_realm.as_str()),
            hss_host: &d.hss_host,
            hss_realm: &d.realm,
            mcc: relay.map_or(c.network.mcc.as_str(), |r| r.visited_mcc.as_str()),
            mnc: relay.map_or(c.network.mnc.as_str(), |r| r.visited_mnc.as_str()),
            ims_visited_network: &d.ims_visited_network,
            scscf: &d.scscf_uri,
        };
        let relay_peer = relay.map(|r| RelayPeer {
            host: &r.relay_host,
            realm: &r.relay_realm,
        });
        if icell_hss_diameter::transport::serve_accepted(
            socket,
            &policy,
            application,
            repo,
            relay_peer.as_ref(),
        )
        .await
        .is_err()
        {
            telemetry.connection(service, true);
            eprintln!("HSS peer connection rejected or interrupted");
        }
    }
}
async fn serve_ocs(
    listener: TcpListener,
    engine: &mut icell_charging_pg::PgEngine,
    store: &ReloadStore,
    telemetry: &icell_core_runtime::telemetry::Telemetry,
) -> io::Result<()> {
    loop {
        let (socket, _) = listener.accept().await?;
        telemetry.connection(4, false);
        let snapshot = store.snapshot()?;
        let c = &snapshot.config;
        let d = &c.diameter;
        let imsi = c.imsi();
        let account = c.charging_subscriber();
        let ctx = TrustedContext {
            origin_host: &d.charging_peer_host,
            origin_realm: &d.realm,
            destination_realm: &d.realm,
            service_context: &d.service_context,
            subscription_kind: 1,
            subscription_data: &imsi,
            account: &account,
            rating_group: d.rating_group,
        };
        if diameter_cc::transport::serve_accepted(socket, engine, &ctx, &d.ocs_host, &d.realm)
            .await
            .is_err()
        {
            telemetry.connection(4, true);
            eprintln!("OCS peer connection rejected or interrupted");
        }
    }
}
