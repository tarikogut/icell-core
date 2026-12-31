use icell_core_runtime::shutdown;
use icell_pcf::{Plmn, PolicyEngine, Profile, SmfAuth, Snssai};
use serde::Deserialize;
use std::{
    io::{self, Read},
    net::SocketAddrV4,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::net::TcpListener;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    supi: String,
    dnn: String,
    slice: Snssai,
    home: Plmn,
    visited: Vec<Plmn>,
    ambr_ul: u32,
    ambr_dl: u32,
    roaming_ambr_ul: u32,
    roaming_ambr_dl: u32,
    ims: bool,
    voice: bool,
    voice_roaming: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddrV4,
    profiles: Vec<ProfileFile>,
}
fn read(path: PathBuf, max: usize) -> io::Result<Vec<u8>> {
    let mut b = Vec::new();
    std::fs::File::open(path)?
        .take((max + 1) as u64)
        .read_to_end(&mut b)?;
    if b.len() > max {
        return Err(io::Error::other("file too large"));
    }
    Ok(b)
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = match args.next() {
        Some(x) if x == "--config" => PathBuf::from(
            args.next()
                .ok_or_else(|| io::Error::other("config path required"))?,
        ),
        _ => return Err(io::Error::other("usage: icell-pcf --config path.json")),
    };
    if args.next().is_some() {
        return Err(io::Error::other("unexpected argument"));
    }
    let c: Config = serde_json::from_slice(&read(path, 65536)?)
        .map_err(|_| io::Error::other("invalid PCF profile"))?;
    if !c.listen.ip().is_loopback()
        || c.listen.port() < 1024
        || c.profiles.is_empty()
        || c.profiles.len() > 128
    {
        return Err(io::Error::other("invalid PCF endpoint/profile count"));
    }
    let secret = std::env::var_os("ICELL_PCF_TOKEN_FILE")
        .ok_or_else(|| io::Error::other("set ICELL_PCF_TOKEN_FILE to trusted local SMF token"))?;
    let token = String::from_utf8(read(PathBuf::from(secret), 4096)?)
        .map_err(|_| io::Error::other("invalid token"))?;
    let auth = SmfAuth::new(token.trim_end()).map_err(|_| io::Error::other("invalid token"))?;
    let mut policy = PolicyEngine::new();
    for p in c.profiles {
        policy
            .provision(Profile {
                supi: p.supi,
                dnn: p.dnn,
                slice: p.slice,
                home: p.home,
                visited: p.visited,
                ambr_ul: p.ambr_ul,
                ambr_dl: p.ambr_dl,
                roaming_ambr_ul: p.roaming_ambr_ul,
                roaming_ambr_dl: p.roaming_ambr_dl,
                ims: p.ims,
                voice: p.voice,
                voice_roaming: p.voice_roaming,
            })
            .map_err(|_| io::Error::other("invalid or duplicate PCF profile"))?;
    }
    let listener = TcpListener::bind(c.listen).await?;
    eprintln!(
        "iCell PCF {} (token-authenticated policy, configured profiles)",
        listener.local_addr()?
    );
    tokio::select! { result=shutdown()=>result, result=icell_pcf::serve(listener,Arc::new(Mutex::new(policy)),auth)=>result }
}
