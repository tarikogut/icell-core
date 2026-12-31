//! Standalone, default-deny roaming agreement and partner authorization policy.
//! No live signaling, protocol security, user-plane tunneling or routing I/O.
#![forbid(unsafe_code)]
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fmt;

pub const MAX_CONFIG_BYTES: usize = 262_144;
const MAX_TENANTS: usize = 128;
const MAX_PARTNERS: usize = 256;
const MAX_AGREEMENTS: usize = 1024;
const MAX_PLMNS: usize = 32;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    TooLarge,
    InvalidJson,
    InvalidPlmn,
    InvalidTenant,
    InvalidRealm,
    InvalidConfig,
    DuplicateTenant,
    DuplicatePartner,
    DuplicateAgreement,
    UnknownTenant,
    UnknownPartner,
    NoAgreement,
    Unauthorized,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "roaming policy: {self:?}")
    }
}
impl std::error::Error for Error {}

/// MNC length is semantically significant: 01 and 001 are distinct.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct Plmn {
    mcc: String,
    mnc: String,
}
impl Plmn {
    pub fn new(mcc: &str, mnc: &str) -> Result<Self, Error> {
        if mcc.len() != 3
            || !(2..=3).contains(&mnc.len())
            || !mcc.bytes().chain(mnc.bytes()).all(|b| b.is_ascii_digit())
        {
            return Err(Error::InvalidPlmn);
        }
        Ok(Self {
            mcc: mcc.into(),
            mnc: mnc.into(),
        })
    }
    pub fn mcc(&self) -> &str {
        &self.mcc
    }
    pub fn mnc(&self) -> &str {
        &self.mnc
    }
}
impl fmt::Display for Plmn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.mcc, self.mnc)
    }
}
impl<'de> Deserialize<'de> for Plmn {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            mcc: String,
            mnc: String,
        }
        let p = Raw::deserialize(d)?;
        Plmn::new(&p.mcc, &p.mnc).map_err(serde::de::Error::custom)
    }
}
/// Roamer direction relative to the tenant, not Diameter packet direction.
/// Inbound: tenant hosts a visitor. Outbound: a tenant subscriber is visiting.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Inbound,
    Outbound,
}
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Deserialize)]
pub enum Service {
    S6a,
    Gy,
    Ro,
    N32,
    N9,
    S8,
}
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Breakout {
    HomeRouted,
    LocalBreakout,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantConfig {
    id: String,
    local_plmns: Vec<Plmn>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PartnerConfig {
    realm: String,
    plmns: Vec<Plmn>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgreementConfig {
    tenant: String,
    direction: Direction,
    home: Plmn,
    visited: Plmn,
    partner_realm: String,
    services: Vec<Service>,
    breakout: Breakout,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    tenants: Vec<TenantConfig>,
    partners: Vec<PartnerConfig>,
    agreements: Vec<AgreementConfig>,
}
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct Key {
    tenant: String,
    direction: Direction,
    home: Plmn,
    visited: Plmn,
    partner_realm: String,
    service: Service,
}

pub struct Request<'a> {
    /// Bound to authenticated local tenant context, not free-form input.
    pub tenant: &'a str,
    pub direction: Direction,
    pub home: Plmn,
    pub visited: Plmn,
    /// Exact remote authenticated transport realm or authorized route target.
    pub partner_realm: &'a str,
    pub service: Service,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub tenant: String,
    pub direction: Direction,
    pub partner_realm: String,
    pub partner_plmn: Plmn,
    pub service: Service,
    pub breakout: Breakout,
    /// Home if home-routed, visited if local breakout; not an endpoint.
    pub anchor_plmn: Plmn,
}
pub struct Registry {
    tenants: HashMap<String, HashSet<Plmn>>,
    partners: HashMap<String, HashSet<Plmn>>,
    grants: HashMap<Key, Breakout>,
}
fn tenant_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn realm(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').count() >= 2
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn set(plmns: Vec<Plmn>) -> Result<HashSet<Plmn>, Error> {
    if plmns.is_empty() || plmns.len() > MAX_PLMNS {
        return Err(Error::InvalidConfig);
    }
    let n = plmns.len();
    let set: HashSet<_> = plmns.into_iter().collect();
    if set.len() != n {
        return Err(Error::InvalidConfig);
    }
    Ok(set)
}
fn local_remote(direction: Direction, home: &Plmn, visited: &Plmn) -> (Plmn, Plmn) {
    match direction {
        Direction::Inbound => (visited.clone(), home.clone()),
        Direction::Outbound => (home.clone(), visited.clone()),
    }
}
fn compatible(service: Service, breakout: Breakout) -> bool {
    // Cross-PLMN peer routes only: LBO does not create a home-routed
    // inter-PLMN user-plane tunnel on S8/N9.
    !matches!(
        (service, breakout),
        (Service::S8 | Service::N9, Breakout::LocalBreakout)
    )
}
impl Registry {
    pub fn from_json(json: &str) -> Result<Self, Error> {
        if json.len() > MAX_CONFIG_BYTES {
            return Err(Error::TooLarge);
        }
        let config: Config = serde_json::from_str(json).map_err(|_| Error::InvalidJson)?;
        if config.tenants.is_empty()
            || config.tenants.len() > MAX_TENANTS
            || config.partners.len() > MAX_PARTNERS
            || config.agreements.len() > MAX_AGREEMENTS
        {
            return Err(Error::InvalidConfig);
        }
        let mut tenants = HashMap::new();
        for t in config.tenants {
            if !tenant_id(&t.id) {
                return Err(Error::InvalidTenant);
            }
            if tenants.insert(t.id, set(t.local_plmns)?).is_some() {
                return Err(Error::DuplicateTenant);
            }
        }
        let mut partners = HashMap::new();
        for p in config.partners {
            if !realm(&p.realm) {
                return Err(Error::InvalidRealm);
            }
            if partners.insert(p.realm, set(p.plmns)?).is_some() {
                return Err(Error::DuplicatePartner);
            }
        }
        let mut grants = HashMap::new();
        for a in config.agreements {
            let t = tenants.get(&a.tenant).ok_or(Error::UnknownTenant)?;
            let p = partners
                .get(&a.partner_realm)
                .ok_or(Error::UnknownPartner)?;
            let (local, remote) = local_remote(a.direction, &a.home, &a.visited);
            if a.home == a.visited
                || !t.contains(&local)
                || !p.contains(&remote)
                || t.contains(&remote)
            {
                return Err(Error::Unauthorized);
            }
            if a.services.is_empty() || a.services.len() > 6 {
                return Err(Error::InvalidConfig);
            }
            for service in a.services {
                if !compatible(service, a.breakout) {
                    return Err(Error::InvalidConfig);
                }
                let key = Key {
                    tenant: a.tenant.clone(),
                    direction: a.direction,
                    home: a.home.clone(),
                    visited: a.visited.clone(),
                    partner_realm: a.partner_realm.clone(),
                    service,
                };
                if grants.insert(key, a.breakout).is_some() {
                    return Err(Error::DuplicateAgreement);
                }
            }
        }
        Ok(Self {
            tenants,
            partners,
            grants,
        })
    }
    pub fn authorize(&self, r: &Request<'_>) -> Result<Decision, Error> {
        let tenant = self.tenants.get(r.tenant).ok_or(Error::UnknownTenant)?;
        let partner = self
            .partners
            .get(r.partner_realm)
            .ok_or(Error::UnknownPartner)?;
        let (local, remote) = local_remote(r.direction, &r.home, &r.visited);
        if r.home == r.visited
            || !tenant.contains(&local)
            || tenant.contains(&remote)
            || !partner.contains(&remote)
        {
            return Err(Error::Unauthorized);
        }
        let key = Key {
            tenant: r.tenant.into(),
            direction: r.direction,
            home: r.home.clone(),
            visited: r.visited.clone(),
            partner_realm: r.partner_realm.into(),
            service: r.service,
        };
        let breakout = *self.grants.get(&key).ok_or(Error::NoAgreement)?;
        let anchor_plmn = match breakout {
            Breakout::HomeRouted => r.home.clone(),
            Breakout::LocalBreakout => r.visited.clone(),
        };
        Ok(Decision {
            tenant: r.tenant.into(),
            direction: r.direction,
            partner_realm: r.partner_realm.into(),
            partner_plmn: remote,
            service: r.service,
            breakout,
            anchor_plmn,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE: &str = include_str!("../sample.json");
    fn p(mcc: &str, mnc: &str) -> Plmn {
        Plmn::new(mcc, mnc).unwrap()
    }
    fn outbound<'a>() -> Request<'a> {
        Request {
            tenant: "host-mvno-a",
            direction: Direction::Outbound,
            home: p("001", "01"),
            visited: p("999", "01"),
            partner_realm: "partner-one.lab.invalid",
            service: Service::S8,
        }
    }
    fn inbound<'a>() -> Request<'a> {
        Request {
            tenant: "host-mvno-a",
            direction: Direction::Inbound,
            home: p("999", "001"),
            visited: p("001", "01"),
            partner_realm: "partner-two.lab.invalid",
            service: Service::N32,
        }
    }
    #[test]
    fn routes_explicitly() {
        let r = Registry::from_json(SAMPLE).unwrap();
        let d = r.authorize(&outbound()).unwrap();
        assert_eq!(d.breakout, Breakout::HomeRouted);
        assert_eq!(d.anchor_plmn, p("001", "01"));
        assert_eq!(d.partner_plmn, p("999", "01"));
        let d = r.authorize(&inbound()).unwrap();
        assert_eq!(d.breakout, Breakout::LocalBreakout);
        assert_eq!(d.anchor_plmn, p("001", "01"));
        assert_eq!(d.partner_plmn, p("999", "001"));
    }
    #[test]
    fn plmn_width_and_partner_realm() {
        assert_ne!(p("999", "01"), p("999", "001"));
        assert!(Plmn::new("999", "1").is_err());
        assert!(Plmn::new("9a9", "01").is_err());
        let r = Registry::from_json(SAMPLE).unwrap();
        let mut req = outbound();
        req.visited = p("999", "001");
        assert_eq!(r.authorize(&req), Err(Error::Unauthorized));
        req.partner_realm = "unknown.lab.invalid";
        assert_eq!(r.authorize(&req), Err(Error::UnknownPartner));
        req.partner_realm = "partner-two.lab.invalid";
        assert_eq!(r.authorize(&req), Err(Error::NoAgreement));
    }
    #[test]
    fn tenant_isolation_shared_plmn() {
        let r = Registry::from_json(SAMPLE).unwrap();
        let mut req = outbound();
        req.tenant = "host-mvno-b";
        assert_eq!(r.authorize(&req), Err(Error::NoAgreement));
        req.visited = p("999", "001");
        req.partner_realm = "partner-two.lab.invalid";
        req.service = Service::S6a;
        assert!(r.authorize(&req).is_ok());
        req.tenant = "host-mvno-a";
        assert_eq!(r.authorize(&req), Err(Error::NoAgreement));
        req.tenant = "not-a-tenant";
        assert_eq!(r.authorize(&req), Err(Error::UnknownTenant));
    }
    #[test]
    fn deny_unsupported_service_and_wrong_direction() {
        let r = Registry::from_json(SAMPLE).unwrap();
        let mut req = inbound();
        req.service = Service::N9;
        assert_eq!(r.authorize(&req), Err(Error::NoAgreement));
        req.direction = Direction::Outbound;
        assert_eq!(r.authorize(&req), Err(Error::Unauthorized));
    }
    #[test]
    fn invalid_and_ambiguous_config_rejected() {
        let mut v: serde_json::Value = serde_json::from_str(SAMPLE).unwrap();
        let duplicate = v["agreements"][0].clone();
        v["agreements"].as_array_mut().unwrap().push(duplicate);
        assert!(matches!(
            Registry::from_json(&v.to_string()),
            Err(Error::DuplicateAgreement)
        ));
        v["agreements"].as_array_mut().unwrap().pop();
        v["agreements"][1]["services"] = serde_json::json!(["S8"]);
        assert!(matches!(
            Registry::from_json(&v.to_string()),
            Err(Error::InvalidConfig)
        ));
        let mut v: serde_json::Value = serde_json::from_str(SAMPLE).unwrap();
        v["partners"][0]["realm"] = serde_json::json!("*.lab.invalid");
        assert!(matches!(
            Registry::from_json(&v.to_string()),
            Err(Error::InvalidRealm)
        ));
        assert!(matches!(
            Registry::from_json(&" ".repeat(MAX_CONFIG_BYTES + 1)),
            Err(Error::TooLarge)
        ));
        assert!(matches!(
            Registry::from_json(r#"{"tenants":[],"partners":[],"agreements":[],"unknown":true}"#),
            Err(Error::InvalidJson)
        ));
    }
}
