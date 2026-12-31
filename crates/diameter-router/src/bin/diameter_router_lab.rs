//! One explicitly administered synthetic roaming route. No runtime discovery
//! or untrusted request-supplied endpoint/tenant.
use diameter_router::{authorize_route, serve_authorized, Peer, Route, Service};
use icell_roaming_policy::{Direction, Plmn, Registry, Request, Service as PolicyService};
use serde::Deserialize;
use std::{
    io::{self, Read},
    net::SocketAddr,
    path::{Path, PathBuf},
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerConfig {
    host: String,
    realm: String,
}
impl PeerConfig {
    fn peer(&self) -> Peer<'_> {
        Peer {
            host: &self.host,
            realm: &self.realm,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    policy_file: PathBuf,
    tenant: String,
    direction: Direction,
    home: Plmn,
    visited: Plmn,
    partner_realm: String,
    service: PolicyService,
    #[serde(default)]
    service_context: Option<String>,
    listen: SocketAddr,
    upstream_address: SocketAddr,
    downstream: PeerConfig,
    router: PeerConfig,
    upstream: PeerConfig,
}
fn text(path: &Path) -> io::Result<String> {
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(64 * 1024 + 1)
        .read_to_string(&mut text)?;
    if text.len() > 64 * 1024 {
        return Err(io::Error::other("config too large"));
    }
    Ok(text)
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--config")) {
        return Err(io::Error::other(
            "usage: diameter_router_lab --config path.json [--check]",
        ));
    }
    let path = PathBuf::from(
        args.next()
            .ok_or_else(|| io::Error::other("missing config path"))?,
    );
    let check = match args.next() {
        None => false,
        Some(x) if x == "--check" => true,
        _ => return Err(io::Error::other("unexpected argument")),
    };
    if args.next().is_some() {
        return Err(io::Error::other("unexpected argument"));
    }
    let c: Config = serde_json::from_str(&text(&path)?)
        .map_err(|_| io::Error::other("invalid route config"))?;
    if !c.listen.ip().is_loopback() || c.listen.port() < 1024 || c.listen == c.upstream_address {
        return Err(io::Error::other("invalid lab listen address"));
    }
    let policy_path = path.parent().unwrap_or(Path::new(".")).join(&c.policy_file);
    let registry = Registry::from_json(&text(&policy_path)?)
        .map_err(|_| io::Error::other("invalid roaming registry"))?;
    let service = match c.service {
        PolicyService::S6a => Service::S6a,
        PolicyService::Gy => Service::Gy {
            context: c
                .service_context
                .as_deref()
                .ok_or_else(|| io::Error::other("missing service_context"))?,
        },
        PolicyService::Ro => Service::Ro {
            context: c
                .service_context
                .as_deref()
                .ok_or_else(|| io::Error::other("missing service_context"))?,
        },
        _ => return Err(io::Error::other("unsupported Diameter service")),
    };
    let route = Route {
        downstream: c.downstream.peer(),
        router: c.router.peer(),
        upstream: c.upstream.peer(),
        endpoint: c.upstream_address,
        service,
    };
    let request = Request {
        tenant: &c.tenant,
        direction: c.direction,
        home: c.home,
        visited: c.visited,
        partner_realm: &c.partner_realm,
        service: c.service,
    };
    let decision = authorize_route(&route, &registry, &request)
        .map_err(|_| io::Error::other("route not authorized"))?;
    println!(
        "Authorized static Diameter {:?} route, {:?}, anchor {}-{}",
        decision.service,
        decision.breakout,
        decision.anchor_plmn.mcc(),
        decision.anchor_plmn.mnc()
    );
    if check {
        return Ok(());
    }
    let listener = tokio::net::TcpListener::bind(c.listen).await?;
    eprintln!(
        "Diameter one-peer roaming lab {} upstream {}",
        listener.local_addr()?,
        c.upstream_address
    );
    serve_authorized(listener, &route, &registry, &request)
        .await
        .map_err(|_| io::Error::other("Diameter lab relay rejected or ended"))?;
    Ok(())
}
