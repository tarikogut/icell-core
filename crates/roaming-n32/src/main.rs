//! Explicit local configuration loader. No automatic discovery, no cleartext,
//! no remote cert files, and no network unless --exchange is explicitly supplied.
#![forbid(unsafe_code)]
use icell_roaming_n32::{Lab, LocalProfile, PartnerProfile};
use icell_roaming_policy::{Direction, Plmn, Registry, Request, Service};
use icell_sepp_lab::TlsMaterial;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Deserialize;
use std::{
    fs::File,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    policy_file: PathBuf,
    tenant: String,
    direction: Direction,
    home: Plmn,
    visited: Plmn,
    partner_realm: String,
    local: Local,
    partner: Partner,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Local {
    tenant: String,
    plmn: Plmn,
    fqdn: String,
    ca_der: PathBuf,
    leaf_der: PathBuf,
    key_pkcs8_der: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Partner {
    realm: String,
    plmn: Plmn,
    fqdn: String,
    address: SocketAddr,
    leaf_pin_der: PathBuf,
}
fn read(path: &Path, max: usize) -> Result<Vec<u8>, &'static str> {
    let file = File::open(path).map_err(|_| "configuration or certificate file unavailable")?;
    if !file
        .metadata()
        .map_err(|_| "file metadata unavailable")?
        .is_file()
    {
        return Err("regular file required");
    }
    let mut bytes = Vec::new();
    file.take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "file read failed")?;
    if bytes.is_empty() || bytes.len() > max {
        return Err("file size outside permitted bounds");
    }
    Ok(bytes)
}
async fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 2 || !(args[0] == "--check" || args[0] == "--exchange") {
        return Err("usage: icell-roaming-n32 --check|--exchange CONFIG.json".into());
    }
    let exchange = args[0] == "--exchange";
    let path = PathBuf::from(&args[1]);
    let base = path.parent().unwrap_or(Path::new("."));
    let c: Config =
        serde_json::from_slice(&read(&path, 262144)?).map_err(|_| "invalid profile JSON")?;
    let policy = String::from_utf8(read(&base.join(c.policy_file), 262144)?)
        .map_err(|_| "invalid policy UTF-8")?;
    let registry = Registry::from_json(&policy).map_err(|e| format!("policy rejected: {e}"))?;
    let req = Request {
        tenant: &c.tenant,
        direction: c.direction,
        home: c.home,
        visited: c.visited,
        partner_realm: &c.partner_realm,
        service: Service::N32,
    };
    // Check policy before loading any credentials.
    registry
        .authorize(&req)
        .map_err(|e| format!("route denied: {e}"))?;
    let local = LocalProfile {
        tenant: c.local.tenant,
        plmn: c.local.plmn,
        fqdn: c.local.fqdn,
        tls: TlsMaterial {
            ca: CertificateDer::from(read(&base.join(c.local.ca_der), 16384)?),
            chain: vec![CertificateDer::from(read(
                &base.join(c.local.leaf_der),
                16384,
            )?)],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(read(
                &base.join(c.local.key_pkcs8_der),
                16384,
            )?)),
        },
    };
    let partner = PartnerProfile {
        realm: c.partner.realm,
        plmn: c.partner.plmn,
        fqdn: c.partner.fqdn,
        address: c.partner.address,
        leaf: CertificateDer::from(read(&base.join(c.partner.leaf_pin_der), 16384)?),
    };
    let lab = Lab::new(registry, vec![local], vec![partner])
        .map_err(|e| format!("profile rejected: {e:?}"))?;
    let result = lab
        .check(&req)
        .map_err(|e| format!("route denied: {e:?}"))?;
    if !exchange {
        println!("N32 configuration approved by roaming policy and trusted profile mapping (no network; certificates not cryptographically verified). Anchor: {}",result.anchor_plmn);
        return Ok(());
    }
    let negotiated = lab
        .exchange(&req)
        .await
        .map_err(|e| format!("N32-c exchange failed: {e:?}"))?;
    println!(
        "N32-c mutual TLS capability exchange succeeded: {:?}; anchor {}",
        negotiated.response.selected_sec_capability, negotiated.decision.anchor_plmn
    );
    Ok(())
}
#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
