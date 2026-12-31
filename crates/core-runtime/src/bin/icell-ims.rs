use icell_core_runtime::{connect, db_config, shutdown};
use icell_ims_service::{Config, Error, Service, Subscriber};
use serde::Deserialize;
use std::{
    io::{self, Read},
    net::SocketAddrV4,
    path::PathBuf,
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    public: String,
    private: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    listen: SocketAddrV4,
    realm: String,
    scscf: String,
    subscribers: Vec<Identity>,
}
fn load() -> io::Result<Profile> {
    let mut args = std::env::args_os().skip(1);
    let path = match args.next() {
        Some(x) if x == "--config" => PathBuf::from(
            args.next()
                .ok_or_else(|| io::Error::other("config path required"))?,
        ),
        _ => return Err(io::Error::other("usage: icell-ims --config path.json")),
    };
    if args.next().is_some() {
        return Err(io::Error::other("unexpected argument"));
    }
    let mut s = Vec::new();
    std::fs::File::open(path)?
        .take(64 * 1024 + 1)
        .read_to_end(&mut s)?;
    if s.len() > 64 * 1024 {
        return Err(io::Error::other("config too large"));
    }
    serde_json::from_slice(&s).map_err(|_| io::Error::other("invalid IMS profile"))
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let p = load()?;
    if p.listen.port() == 0
        || !p.listen.ip().is_loopback()
        || p.subscribers.is_empty()
        || p.subscribers.len() > 32
    {
        return Err(io::Error::other("invalid IMS integration configuration"));
    }
    let pg = db_config()?;
    let repo = icell_hss_pg::HssRepository::new(connect(&pg).await?);
    repo.migrate()
        .await
        .map_err(|_| io::Error::other("HSS migration failed"))?;
    let c = Config {
        realm: p.realm,
        scscf: p.scscf,
        subscribers: p
            .subscribers
            .into_iter()
            .map(|x| Subscriber {
                public: x.public,
                private: x.private,
            })
            .collect(),
    };
    let mut service = Service::bind_at(p.listen, c, repo)
        .await
        .map_err(|_| io::Error::other("IMS bind/config failure"))?;
    eprintln!(
        "iCell IMS SIP service {} (explicit profile, persisted HSS AKA)",
        service
            .local_addr()
            .map_err(|_| io::Error::other("IMS local address unavailable"))?
    );
    let stop = shutdown();
    tokio::pin!(stop);
    loop {
        tokio::select! {
          result=&mut stop=>return result,
          result=service.step()=>match result{Ok(())|Err(Error::Timeout)=>{},Err(Error::Io(e))=>return Err(e),Err(_)=>eprintln!("IMS request rejected")}
        }
    }
}
