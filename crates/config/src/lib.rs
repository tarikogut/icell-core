#![forbid(unsafe_code)]
//! Shared, strict lab configuration. The file carries no subscriber keys or DB
//! credentials. Real network-facing implementations are not implied by planned ports.
use icell_identity::Plmn;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashSet},
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};
pub const MAX_CONFIG: usize = 64 * 1024;
const EXAMPLE: &str = include_str!("../../../config/integration.json");
fn bad(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub network: Network,
    pub ran: Ran,
    pub subscriber: Subscriber,
    pub listen: Listen,
    pub planned: BTreeMap<String, SocketAddrV4>,
    pub diameter: Diameter,
}
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub mcc: String,
    pub mnc: String,
    pub tac: u32,
    pub sst: u8,
    pub amf_name: String,
    pub amf_region_id: u8,
    pub amf_set_id: u16,
    pub amf_pointer: u8,
    pub relative_capacity: u8,
}
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ran {
    pub gnb_id: u32,
    pub gnb_id_bits: u8,
    pub user_plane_peer: Ipv4Addr,
}
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subscriber {
    pub msin: String,
    pub dnn: String,
    pub ue_pool: Ipv4Addr,
    pub ue_prefix: u8,
}
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    pub amf_ngap: SocketAddrV4,
    pub nrf_sbi: SocketAddrV4,
    pub chf_sbi: SocketAddrV4,
    pub hss_s6a: SocketAddrV4,
    pub hss_cx: SocketAddrV4,
    pub ocs_diameter: SocketAddrV4,
    #[serde(default = "default_health")]
    pub runtime_health: SocketAddrV4,
}
fn default_health() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9090)
}
impl Listen {
    pub fn all(&self) -> [(&'static str, SocketAddrV4); 7] {
        [
            ("amf_ngap", self.amf_ngap),
            ("nrf_sbi", self.nrf_sbi),
            ("chf_sbi", self.chf_sbi),
            ("hss_s6a", self.hss_s6a),
            ("hss_cx", self.hss_cx),
            ("ocs_diameter", self.ocs_diameter),
            ("runtime_health", self.runtime_health),
        ]
    }
}
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diameter {
    pub realm: String,
    pub hss_host: String,
    pub mme_host: String,
    pub scscf_host: String,
    pub scscf_uri: String,
    pub ims_visited_network: String,
    pub ocs_host: String,
    pub charging_peer_host: String,
    pub service_context: String,
    pub rating_group: u32,
    #[serde(default)]
    pub hss_s6a_relay: Option<Relay>,
}
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    pub relay_host: String,
    pub relay_realm: String,
    pub original_host: String,
    pub original_realm: String,
    pub visited_mcc: String,
    pub visited_mnc: String,
}
fn dns(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}
impl Network {
    pub fn plmn(&self) -> io::Result<Plmn> {
        Plmn::new(&self.mcc, &self.mnc)
            .map_err(|_| bad("MCC must be three digits, MNC two or three digits"))
    }
    pub fn tac_bytes(&self) -> [u8; 3] {
        let b = self.tac.to_be_bytes();
        [b[1], b[2], b[3]]
    }
}
impl Config {
    pub fn parse(data: &[u8]) -> io::Result<Self> {
        if data.len() > MAX_CONFIG {
            return Err(bad("configuration too large"));
        }
        let config: Self = serde_json::from_slice(data)
            .map_err(|e| bad(format!("invalid configuration JSON: {e}")))?;
        config.validate()?;
        Ok(config)
    }
    pub fn read(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::parse(&read_bytes(path)?)
    }
    pub fn example() -> io::Result<Self> {
        Self::parse(EXAMPLE.as_bytes())
    }
    /// Common entry point for every lab service. Explicit CLI overrides env.
    pub fn from_cli() -> io::Result<Self> {
        ConfigSource::from_cli()?.load().map(|s| s.config)
    }
    pub fn imsi(&self) -> String {
        format!(
            "{}{}{}",
            self.network.mcc, self.network.mnc, self.subscriber.msin
        )
    }
    pub fn charging_subscriber(&self) -> String {
        format!("imsi-{}", self.imsi())
    }
    pub fn ensure_synthetic_subscriber(&self) -> io::Result<()> {
        if !matches!(self.network.mcc.as_str(), "001" | "999") {
            return Err(bad(
                "HSS/CHF lab subscriber mode permits test MCC 001 or 999 only",
            ));
        }
        Ok(())
    }
    fn validate(&self) -> io::Result<()> {
        self.network.plmn()?;
        let n = &self.network;
        if n.tac == 0
            || n.tac > 0xff_ffff
            || n.sst == 0
            || n.amf_set_id > 1023
            || n.amf_pointer > 63
            || n.amf_name.is_empty()
            || n.amf_name.len() > 150
            || !n
                .amf_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&b))
        {
            return Err(bad("invalid TAC, SST, GUAMI or AMF name"));
        }
        if !(22..=32).contains(&self.ran.gnb_id_bits)
            || self.ran.gnb_id_bits < 32 && self.ran.gnb_id >= (1u32 << self.ran.gnb_id_bits)
        {
            return Err(bad("invalid gNB ID or width"));
        }
        let msin = &self.subscriber.msin;
        if msin.len() != 15 - 3 - n.mnc.len()
            || !msin.bytes().all(|b| b.is_ascii_digit())
            || !dns(&self.subscriber.dnn)
            || !self.subscriber.ue_pool.is_private()
            || !(16..=30).contains(&self.subscriber.ue_prefix)
        {
            return Err(bad("invalid synthetic MSIN, DNN or private UE subnet"));
        }
        let host_mask = (1u32 << (32 - self.subscriber.ue_prefix)) - 1;
        if u32::from(self.subscriber.ue_pool) & host_mask != 0 {
            return Err(bad("UE pool must be a subnet base"));
        }
        if self.ran.user_plane_peer.is_unspecified()
            || self.ran.user_plane_peer.is_multicast()
            || self.ran.user_plane_peer.is_broadcast()
        {
            return Err(bad("invalid synthetic RAN peer"));
        }
        let mut bound = HashSet::new();
        for (name, addr) in self
            .listen
            .all()
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .chain(self.planned.iter().map(|(k, v)| (k.clone(), *v)))
        {
            if !addr.ip().is_loopback() || addr.port() < 1024 || !bound.insert(addr) {
                return Err(bad(format!("invalid or duplicate lab endpoint: {name}")));
            }
        }
        let d = &self.diameter;
        if [
            d.realm.as_str(),
            &d.hss_host,
            &d.mme_host,
            &d.scscf_host,
            &d.ims_visited_network,
            &d.ocs_host,
            &d.charging_peer_host,
        ]
        .iter()
        .any(|s| !dns(s))
            || d.scscf_uri.strip_prefix("sip:").is_none_or(|s| !dns(s))
            || d.service_context.is_empty()
            || d.service_context.len() > 128
            || !d.service_context.bytes().all(|b| b.is_ascii_graphic())
            || d.rating_group == 0
        {
            return Err(bad("invalid Diameter identity, peer or rating group"));
        }
        if self.diameter.hss_s6a_relay.as_ref().is_some_and(|r| {
            [
                &r.relay_host,
                &r.relay_realm,
                &r.original_host,
                &r.original_realm,
            ]
            .iter()
            .any(|s| !dns(s))
                || r.relay_host.eq_ignore_ascii_case(&r.original_host)
                || r.relay_host.eq_ignore_ascii_case(&self.diameter.hss_host)
                || r.original_realm == self.diameter.realm
                || Plmn::new(&r.visited_mcc, &r.visited_mnc).is_err()
                || !matches!(r.visited_mcc.as_str(), "001" | "999")
                || (r.visited_mcc == self.network.mcc && r.visited_mnc == self.network.mnc)
        }) {
            return Err(bad("invalid explicit HSS S6a relay policy"));
        }
        Ok(())
    }
}
/// Bounded read of file bytes, including the raw bytes used for hashing.
pub fn read_bytes(path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    std::fs::File::open(path)?
        .take((MAX_CONFIG + 1) as u64)
        .read_to_end(&mut data)?;
    if data.len() > MAX_CONFIG {
        return Err(bad("configuration too large"));
    }
    Ok(data)
}
#[derive(Clone)]
pub enum ConfigSource {
    File(PathBuf),
    Embedded,
}
impl ConfigSource {
    pub fn from_cli() -> io::Result<Self> {
        let mut args = std::env::args_os().skip(1);
        match args.next() {
            Some(flag) if flag == "--config" => {
                let path = args.next().ok_or_else(|| bad("--config requires a file"))?;
                if args.next().is_some() {
                    return Err(bad("unexpected command argument"));
                }
                Ok(Self::File(path.into()))
            }
            Some(_) => Err(bad("usage: <service> [--config path.json]")),
            None => Ok(match std::env::var_os("ICELL_CONFIG") {
                Some(path) => Self::File(path.into()),
                None => Self::Embedded,
            }),
        }
    }
    pub fn load(&self) -> io::Result<ConfigSnapshot> {
        match self {
            Self::File(path) => ConfigSnapshot::parse(&read_bytes(path)?),
            Self::Embedded => ConfigSnapshot::parse(EXAMPLE.as_bytes()),
        }
    }
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::File(path) => Some(path.as_path()),
            Self::Embedded => None,
        }
    }
}
pub fn config_hash(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
/// Only new-connection trusted Diameter peer identity and planned service
/// metadata changes may be hot-reloaded. No runtime listener is ever rebound.
/// Both arguments must be validated Configs (we revalidate for public callers).
pub fn check_reload(current: &Config, candidate: &Config) -> io::Result<()> {
    current.validate()?;
    candidate.validate()?;
    if current.network != candidate.network {
        return Err(bad("immutable network configuration changed"));
    }
    if current.ran != candidate.ran {
        return Err(bad("immutable RAN configuration changed"));
    }
    if current.subscriber != candidate.subscriber {
        return Err(bad("immutable subscriber configuration changed"));
    }
    if current.listen != candidate.listen {
        return Err(bad("immutable listener configuration changed"));
    }
    let a = &current.diameter;
    let b = &candidate.diameter;
    if a.realm != b.realm
        || a.hss_host != b.hss_host
        || a.ocs_host != b.ocs_host
        || a.scscf_uri != b.scscf_uri
        || a.ims_visited_network != b.ims_visited_network
        || a.service_context != b.service_context
        || a.rating_group != b.rating_group
    {
        return Err(bad("immutable Diameter service configuration changed"));
    }
    match (&a.hss_s6a_relay, &b.hss_s6a_relay) {
        (None, None) => {}
        (Some(old), Some(new))
            if old.visited_mcc == new.visited_mcc && old.visited_mnc == new.visited_mnc => {}
        _ => return Err(bad("immutable Diameter relay mode or visited PLMN changed")),
    }
    Ok(())
}
#[derive(Clone)]
pub struct ConfigSnapshot {
    pub config: Config,
    pub config_hash: String,
    pub generation: u64,
}
impl ConfigSnapshot {
    pub fn parse(data: &[u8]) -> io::Result<Self> {
        Ok(Self {
            config: Config::parse(data)?,
            config_hash: config_hash(data),
            generation: 1,
        })
    }
}
/// Atomic in-process last-known-good snapshots. No caller-provided config can
/// change the active snapshot unless parsing, validation and hot policy pass.
#[derive(Clone)]
pub struct ReloadStore {
    inner: Arc<RwLock<Arc<ConfigSnapshot>>>,
}
impl ReloadStore {
    pub fn new(initial: ConfigSnapshot) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(initial))),
        }
    }
    pub fn snapshot(&self) -> io::Result<Arc<ConfigSnapshot>> {
        self.inner
            .read()
            .map(|r| Arc::clone(&r))
            .map_err(|_| io::Error::other("configuration snapshot unavailable"))
    }
    pub fn reload(&self, data: &[u8]) -> io::Result<bool> {
        let mut next = ConfigSnapshot::parse(data)?;
        let mut guard = self
            .inner
            .write()
            .map_err(|_| io::Error::other("configuration snapshot unavailable"))?;
        if guard.config_hash == next.config_hash {
            return Ok(false);
        }
        check_reload(&guard.config, &next.config)?;
        next.generation = guard
            .generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("configuration generation exhausted"))?;
        *guard = Arc::new(next);
        Ok(true)
    }
}
/// Local only, no TLS downgrade for a connection explicitly requiring TLS.
/// DSNs must be supplied via a secret environment variable, never config JSON.
pub fn local_pg_config(dsn: &str) -> io::Result<tokio_postgres::Config> {
    use tokio_postgres::config::{Host, SslMode};
    let mut c: tokio_postgres::Config = dsn
        .parse()
        .map_err(|_| bad("invalid PostgreSQL connection configuration"))?;
    if c.get_hosts().is_empty()
        || c.get_hosts().iter().any(|h| match h {
            Host::Tcp(host) => !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()),
            #[cfg(unix)]
            Host::Unix(path) => !path.is_absolute(),
        })
        || c.get_hostaddrs().iter().any(|ip| !ip.is_loopback())
        || matches!(c.get_ssl_mode(), SslMode::Require)
    {
        return Err(bad("lab PostgreSQL must use explicit local socket/loopback; TLS-required connections are unsupported"));
    }
    c.ssl_mode(SslMode::Disable);
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn example_and_three_digit_preserve_zeros() {
        let c = Config::example().unwrap();
        assert_eq!(c.imsi(), "999701234567890");
        assert_eq!(c.network.plmn().unwrap().encode(), [0x99, 0xf9, 0x07]);
        let d = Config::parse(include_bytes!("../../../config/integration-001-001.json")).unwrap();
        assert_eq!(d.imsi(), "001001000000001");
        assert_eq!(d.network.plmn().unwrap().encode(), [0x00, 0x11, 0x00]);
        assert_eq!(d.listen.amf_ngap.port(), 39412);
        assert_eq!(d.network.tac_bytes(), [0, 0, 23]);
    }
    fn change(f: impl FnOnce(&mut serde_json::Value)) -> io::Result<Config> {
        let mut v: serde_json::Value = serde_json::from_str(EXAMPLE).unwrap();
        f(&mut v);
        Config::parse(&serde_json::to_vec(&v).unwrap())
    }
    #[test]
    fn reject_bad_digits_pool_port_and_unknown_fields() {
        for (field, value) in [
            ("mcc", serde_json::json!("1")),
            ("mnc", serde_json::json!("1")),
            ("amf_set_id", serde_json::json!(1024)),
            ("tac", serde_json::json!(16777216)),
        ] {
            assert!(change(|v| v["network"][field] = value).is_err());
        }
        assert!(change(|v| v["listen"]["chf_sbi"] = serde_json::json!("0.0.0.0:7778")).is_err());
        assert!(change(|v| v["listen"]["chf_sbi"] = v["listen"]["nrf_sbi"].clone()).is_err());
        assert!(change(|v| v["subscriber"]["ue_pool"] = serde_json::json!("10.45.0.1")).is_err());
        assert!(change(|v| v["network"]["unexpected"] = serde_json::json!(true)).is_err());
        assert!(Config::parse(&vec![b' '; MAX_CONFIG + 1]).is_err());
    }
    #[test]
    fn pg_explicit_local_only() {
        assert!(local_pg_config("host=127.0.0.1 dbname=lab").is_ok());
        assert!(local_pg_config("host=example.com dbname=lab").is_err());
        assert!(local_pg_config("host=127.0.0.1 hostaddr=192.0.2.9 dbname=lab").is_err());
        assert!(local_pg_config("host=127.0.0.1 sslmode=require dbname=lab").is_err());
        assert!(local_pg_config("dbname=lab").is_err());
    }
    #[test]
    fn reload_atomic_generation_and_immutable_policy() {
        let base = ConfigSnapshot::parse(EXAMPLE.as_bytes()).unwrap();
        assert_eq!(base.generation, 1);
        assert_eq!(
            config_hash(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let old_hash = base.config_hash.clone();
        let store = ReloadStore::new(base);
        let old = store.snapshot().unwrap();
        assert!(!store.reload(EXAMPLE.as_bytes()).unwrap());
        let mut v: serde_json::Value = serde_json::from_str(EXAMPLE).unwrap();
        v["diameter"]["mme_host"] = serde_json::json!("next-mme.icell.invalid");
        v["diameter"]["scscf_host"] = serde_json::json!("next-scscf.icell.invalid");
        v["diameter"]["charging_peer_host"] = serde_json::json!("next-pgw.icell.invalid");
        v["planned"]["new_metadata"] = serde_json::json!("127.0.0.1:54444");
        let accepted = serde_json::to_vec(&v).unwrap();
        assert!(store.reload(&accepted).unwrap());
        let active = store.snapshot().unwrap();
        assert_eq!(active.generation, 2);
        assert_eq!(active.config_hash, config_hash(&accepted));
        assert_ne!(active.config_hash, old_hash);
        assert_eq!(old.config.diameter.mme_host, "mme.icell.invalid");
        assert_eq!(active.config.diameter.mme_host, "next-mme.icell.invalid");
        assert_eq!(old.generation, 1);
        for (section, key, value) in [
            ("network", "tac", serde_json::json!(23)),
            ("network", "relative_capacity", serde_json::json!(200)),
            ("listen", "hss_s6a", serde_json::json!("127.0.0.1:54321")),
            ("subscriber", "dnn", serde_json::json!("other")),
            ("diameter", "rating_group", serde_json::json!(999)),
            (
                "diameter",
                "service_context",
                serde_json::json!("other@lab.invalid"),
            ),
            (
                "diameter",
                "hss_host",
                serde_json::json!("other.icell.invalid"),
            ),
            ("diameter", "realm", serde_json::json!("other.invalid")),
        ] {
            let mut bad = v.clone();
            bad[section][key] = value;
            assert!(store.reload(&serde_json::to_vec(&bad).unwrap()).is_err());
            assert_eq!(store.snapshot().unwrap().generation, 2);
            assert_eq!(store.snapshot().unwrap().config_hash, active.config_hash);
        }
        assert!(store.reload(b"{broken").is_err());
        assert_eq!(store.snapshot().unwrap().generation, 2);
        let mut db = v.clone();
        db["database"] = serde_json::json!("postgres://user@db");
        assert!(store.reload(&serde_json::to_vec(&db).unwrap()).is_err());
        assert!(!store.reload(&accepted).unwrap());
        let mut pretty = serde_json::to_vec_pretty(&v).unwrap();
        pretty.push(b'\n');
        assert!(store.reload(&pretty).unwrap());
        assert_eq!(store.snapshot().unwrap().generation, 3);
    }
    #[test]
    fn relay_mode_and_visited_plmn_immutable_but_peer_identity_can_change() {
        let mut val: serde_json::Value = serde_json::from_str(EXAMPLE).unwrap();
        val["diameter"]["hss_s6a_relay"] = serde_json::json!({"relay_host":"relay.icell.invalid","relay_realm":"icell.invalid","original_host":"mme.partner.invalid","original_realm":"partner.invalid","visited_mcc":"001","visited_mnc":"01"});
        let old = Config::parse(&serde_json::to_vec(&val).unwrap()).unwrap();
        let base = Config::example().unwrap();
        assert!(check_reload(&base, &old).is_err());
        val["diameter"]["hss_s6a_relay"]["relay_host"] = serde_json::json!("relay2.icell.invalid");
        let changed = Config::parse(&serde_json::to_vec(&val).unwrap()).unwrap();
        assert!(check_reload(&old, &changed).is_ok());
        val["diameter"]["hss_s6a_relay"]["visited_mnc"] = serde_json::json!("02");
        let changed = Config::parse(&serde_json::to_vec(&val).unwrap()).unwrap();
        assert!(check_reload(&old, &changed).is_err());
        val["diameter"]["hss_s6a_relay"]["relay_host"] = serde_json::json!("HSS.ICELL.INVALID");
        assert!(Config::parse(&serde_json::to_vec(&val).unwrap()).is_err());
    }
}
