use diameter_cc::adapter::TrustedContext;
use icell_core_runtime::{connect, db_config, readiness, shutdown};
use icell_hss_diameter::{
    transport::{Application, RelayPeer},
    PeerPolicy,
};
use std::io;
use tokio::net::TcpListener;
#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let c = icell_config::Config::from_cli()?;
    c.ensure_synthetic_subscriber()?;
    let d = &c.diameter;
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
    let relay = d.hss_s6a_relay.as_ref();
    let s6a_policy = PeerPolicy {
        origin_host: relay.map_or(d.mme_host.as_str(), |r| r.original_host.as_str()),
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
    let cx_policy = PeerPolicy {
        origin_host: &d.scscf_host,
        origin_realm: &d.realm,
        hss_host: &d.hss_host,
        hss_realm: &d.realm,
        mcc: &c.network.mcc,
        mnc: &c.network.mnc,
        ims_visited_network: &d.ims_visited_network,
        scscf: &d.scscf_uri,
    };
    let imsi = c.imsi();
    let account = c.charging_subscriber();
    let ocs_ctx = TrustedContext {
        origin_host: &d.charging_peer_host,
        origin_realm: &d.realm,
        destination_realm: &d.realm,
        service_context: &d.service_context,
        subscription_kind: 1,
        subscription_data: &imsi,
        account: &account,
        rating_group: d.rating_group,
    };
    eprintln!("iCell core integration runtime: PLMN {}-{}; NRF, CHF, HSS S6a/Cx, OCS; persistent PostgreSQL; readiness {}",c.network.mcc,c.network.mnc,c.listen.runtime_health);
    eprintln!("Other core NFs remain separately implemented/planned; no complete-operator readiness claim. No auto-funding or subscriber keys.");
    tokio::select! {
       result=shutdown()=>{result?;eprintln!("iCell stop signal received");Ok(())}
       result=icell_nrf_sbi::serve(nrf)=>result,
       result=icell_chf_sbi::serve_with_plmn(chf_sock,chf,&c.network.mcc,&c.network.mnc)=>result,
       result=icell_hss_diameter::transport::serve_continuous(s6a,&s6a_policy,Application::S6a,&repo,relay_peer.as_ref())=>result.map_err(|_|io::Error::other("HSS S6a listener failed")),
       result=icell_hss_diameter::transport::serve_continuous(cx,&cx_policy,Application::Cx,&repo,None)=>result.map_err(|_|io::Error::other("HSS Cx listener failed")),
       result=diameter_cc::transport::serve_continuous(ocs_sock,&mut ocs,&ocs_ctx,&d.ocs_host,&d.realm)=>result.map_err(|_|io::Error::other("OCS listener failed")),
       result=readiness(health,&probe)=>result,
    }
}
