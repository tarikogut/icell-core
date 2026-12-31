#![forbid(unsafe_code)]
//! Transport-independent SMF/UPF resource lifecycle for IPv4 lab sessions.
//! TS 23.501 §5.6 and TS 23.502 §4.3.2/4.3.4 conceptual boundaries.
//! No PFCP, NAS, NGAP, QoS enforcement, Internet routing or subscriber database.

use icell_identity::Supi;
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Slice {
    pub sst: u8,
    pub sd: Option<[u8; 3]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidPool,
    InvalidPsi,
    InvalidDnn,
    InvalidSlice,
    InvalidPeer,
    Capacity,
    PoolExhausted,
    TunnelIdExhausted,
    DuplicateSession,
    UnknownSession,
    UnexpectedState,
    NotAuthorized,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct SessionKey {
    pub supi: Supi,
    psi: u8,
}
impl SessionKey {
    pub fn new(supi: Supi, psi: u8) -> Result<Self, Error> {
        if !(1..=15).contains(&psi) {
            return Err(Error::InvalidPsi);
        }
        Ok(Self { supi, psi })
    }
    pub fn psi(&self) -> u8 {
        self.psi
    }
}

// Common DNS-label-style DNN layout; no wildcard or empty labels in this lab.
fn dnn_valid(dnn: &str) -> bool {
    !dnn.is_empty()
        && dnn.len() <= 100
        && dnn.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|x| x.is_ascii_alphanumeric() || x == b'-')
        })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnnPolicy {
    dnn: String,
    slice: Slice,
    default_five_qi: u8,
}
impl DnnPolicy {
    pub fn new(dnn: &str, slice: Slice, default_five_qi: u8) -> Result<Self, Error> {
        if !dnn_valid(dnn) {
            return Err(Error::InvalidDnn);
        }
        if slice.sst == 0 || slice.sd == Some([0xff; 3]) || default_five_qi == 0 {
            return Err(Error::InvalidSlice);
        }
        Ok(Self {
            dnn: dnn.to_ascii_lowercase(),
            slice,
            default_five_qi,
        })
    }
}

/// Explicit authorization supplied by a future trusted PCF/UDM adapter.
#[derive(Clone)]
pub struct Authorization {
    supi: Supi,
    policy: DnnPolicy,
}
impl Authorization {
    /// Construct only from a trusted subscription/policy decision, never UE input.
    pub fn from_trusted_policy(supi: Supi, policy: DnnPolicy) -> Self {
        Self { supi, policy }
    }
}

struct Pool {
    network: u32,
    end: u32,
    gateway: u32,
    next: u32,
    used: HashSet<u32>,
}
impl Pool {
    fn new(network: Ipv4Addr, prefix: u8) -> Result<Self, Error> {
        // Explicit bounded lab pools /16 through /30. Network and broadcast reserved.
        if !(16..=30).contains(&prefix) {
            return Err(Error::InvalidPool);
        }
        let n = u32::from(network);
        let mask = u32::MAX << (32 - prefix);
        if n & !mask != 0
            || network.is_multicast()
            || network.is_loopback()
            || network.is_unspecified()
        {
            return Err(Error::InvalidPool);
        }
        let end = n | !mask;
        Ok(Self {
            network: n,
            end,
            gateway: n + 1,
            next: n + 2,
            used: HashSet::new(),
        })
    }
    fn take(&mut self) -> Result<Ipv4Addr, Error> {
        // Check exactly the allocatable range, in round-robin order.
        for _ in 0..(self.end - self.network - 2) {
            let candidate = self.next;
            self.next = if candidate + 1 >= self.end {
                self.network + 2
            } else {
                candidate + 1
            };
            if self.used.insert(candidate) {
                return Ok(candidate.into());
            }
        }
        Err(Error::PoolExhausted)
    }
    fn release(&mut self, addr: Ipv4Addr) {
        self.used.remove(&u32::from(addr));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resources {
    pub ue_ipv4: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub upf_teid: u32,
    pub default_five_qi: u8,
    pub default_qfi: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RanPeer {
    pub ip: Ipv4Addr,
    pub teid: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Provisioning(Resources),
    Active { resources: Resources, ran: RanPeer },
}
impl State {
    fn resources(self) -> Resources {
        match self {
            Self::Provisioning(r) | Self::Active { resources: r, .. } => r,
        }
    }
}

/// Bounded in-memory SMF session ownership. Allocation is tentative until the
/// future PFCP/NGAP adapters have successfully installed the user plane.
pub struct Manager {
    pool: Pool,
    sessions: HashMap<SessionKey, State>,
    teid_owner: HashMap<u32, SessionKey>,
    max_sessions: usize,
    next_teid: u64,
}

impl Manager {
    pub fn new(pool: Ipv4Addr, prefix: u8, max_sessions: usize) -> Result<Self, Error> {
        Self::new_seeded(pool, prefix, max_sessions, 1)
    }

    /// Explicit nonzero first TEID from trusted restart allocation policy.
    /// Existing callers retain seed 1; uniqueness across process restarts
    /// depends on the caller choosing a nonoverlapping allocation range.
    pub fn new_seeded(
        pool: Ipv4Addr,
        prefix: u8,
        max_sessions: usize,
        first_teid: u32,
    ) -> Result<Self, Error> {
        if first_teid == 0 {
            return Err(Error::TunnelIdExhausted);
        }
        Ok(Self {
            pool: Pool::new(pool, prefix)?,
            sessions: HashMap::new(),
            teid_owner: HashMap::new(),
            max_sessions,
            next_teid: u64::from(first_teid),
        })
    }

    pub fn prepare(
        &mut self,
        key: SessionKey,
        dnn: &str,
        slice: Slice,
        auth: &Authorization,
    ) -> Result<Resources, Error> {
        if !dnn_valid(dnn) {
            return Err(Error::InvalidDnn);
        }
        if auth.supi != key.supi
            || !auth.policy.dnn.eq_ignore_ascii_case(dnn)
            || auth.policy.slice != slice
        {
            return Err(Error::NotAuthorized);
        }
        if self.sessions.contains_key(&key) {
            return Err(Error::DuplicateSession);
        }
        if self.sessions.len() >= self.max_sessions {
            return Err(Error::Capacity);
        }
        let teid = u32::try_from(self.next_teid).map_err(|_| Error::TunnelIdExhausted)?;
        let ip = self.pool.take()?;
        self.next_teid += 1; // never recycle identifiers during the lifetime of this manager
        let resources = Resources {
            ue_ipv4: ip,
            gateway: self.pool.gateway.into(),
            upf_teid: teid,
            default_five_qi: auth.policy.default_five_qi,
            default_qfi: 1,
        };
        self.teid_owner.insert(teid, key.clone());
        self.sessions.insert(key, State::Provisioning(resources));
        Ok(resources)
    }

    /// Invoke only after PFCP establishment and RAN setup succeed. No session
    /// is active merely because allocation succeeded.
    pub fn activate(&mut self, key: &SessionKey, ran: RanPeer) -> Result<Resources, Error> {
        if ran.teid == 0
            || ran.ip.is_unspecified()
            || ran.ip.is_multicast()
            || ran.ip.is_broadcast()
        {
            return Err(Error::InvalidPeer);
        }
        let state = self.sessions.get_mut(key).ok_or(Error::UnknownSession)?;
        match *state {
            State::Provisioning(resources) => {
                *state = State::Active { resources, ran };
                Ok(resources)
            }
            State::Active { .. } => Err(Error::UnexpectedState),
        }
    }

    /// Look up resources only for active, correlated tunnels.
    pub fn active_by_teid(&self, teid: u32) -> Option<State> {
        let key = self.teid_owner.get(&teid)?;
        let state = *self.sessions.get(key)?;
        matches!(state, State::Active { .. }).then_some(state)
    }

    /// Downlink lookup, bounded by the configured session count.
    pub fn active_by_ue_ip(&self, ip: Ipv4Addr) -> Option<State> {
        self.sessions.values().copied().find(|state| {
            matches!(state,
            State::Active { resources, .. } if resources.ue_ipv4 == ip)
        })
    }

    /// Idempotent local cleanup after remote deletion or failed provisioning.
    /// Caller must handle remote cleanup errors; local release does not prove it.
    pub fn release(&mut self, key: &SessionKey) -> Option<Resources> {
        let resources = self.sessions.remove(key)?.resources();
        self.teid_owner.remove(&resources.upf_teid);
        self.pool.release(resources.ue_ipv4);
        Some(resources)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SLICE: Slice = Slice { sst: 1, sd: None };
    fn subscriber() -> Supi {
        Supi::from_imsi("999701234567890").unwrap()
    }
    fn authorization() -> Authorization {
        Authorization::from_trusted_policy(
            subscriber(),
            DnnPolicy::new("internet", SLICE, 9).unwrap(),
        )
    }
    fn key(psi: u8) -> SessionKey {
        SessionKey::new(subscriber(), psi).unwrap()
    }
    fn manager() -> Manager {
        Manager::new("10.45.0.0".parse().unwrap(), 29, 10).unwrap()
    }
    fn peer() -> RanPeer {
        RanPeer {
            ip: "192.0.2.1".parse().unwrap(),
            teid: 42,
        }
    }

    #[test]
    fn no_forwarding_until_remote_setup_confirmed() {
        let mut m = manager();
        let k = key(1);
        let a = m
            .prepare(k.clone(), "internet", SLICE, &authorization())
            .unwrap();
        assert_eq!(a.ue_ipv4, Ipv4Addr::new(10, 45, 0, 2));
        assert_eq!(a.gateway, Ipv4Addr::new(10, 45, 0, 1));
        assert_eq!(m.active_by_teid(a.upf_teid), None);
        assert_eq!(m.activate(&k, peer()), Ok(a));
        assert_eq!(
            m.active_by_teid(a.upf_teid),
            Some(State::Active {
                resources: a,
                ran: peer()
            })
        );
        assert_eq!(m.activate(&k, peer()), Err(Error::UnexpectedState));
    }
    #[test]
    fn rejects_wrong_subscription_and_duplicate_psi() {
        let mut m = manager();
        let auth = authorization();
        let k = key(1);
        assert_eq!(
            m.prepare(k.clone(), "ims", SLICE, &auth),
            Err(Error::NotAuthorized)
        );
        let other = SessionKey::new(Supi::from_imsi("999701234567891").unwrap(), 1).unwrap();
        assert_eq!(
            m.prepare(other, "internet", SLICE, &auth),
            Err(Error::NotAuthorized)
        );
        m.prepare(k.clone(), "internet", SLICE, &auth).unwrap();
        assert_eq!(
            m.prepare(k, "internet", SLICE, &auth),
            Err(Error::DuplicateSession)
        );
    }
    #[test]
    fn pool_exhaustion_release_and_no_teid_reuse() {
        let mut m = Manager::new("10.45.0.0".parse().unwrap(), 30, 2).unwrap();
        let first = m
            .prepare(key(1), "internet", SLICE, &authorization())
            .unwrap();
        assert_eq!(
            m.prepare(key(2), "internet", SLICE, &authorization()),
            Err(Error::PoolExhausted)
        );
        assert_eq!(m.release(&key(1)), Some(first));
        assert_eq!(m.release(&key(1)), None);
        let next = m
            .prepare(key(2), "internet", SLICE, &authorization())
            .unwrap();
        assert_eq!(first.ue_ipv4, next.ue_ipv4);
        assert_ne!(first.upf_teid, next.upf_teid);
        assert_eq!(m.active_by_teid(first.upf_teid), None);
    }
    #[test]
    fn rejects_invalid_pool_psi_dnn_peer() {
        assert!(Manager::new("10.45.0.1".parse().unwrap(), 24, 2).is_err());
        assert!(Manager::new("10.45.0.0".parse().unwrap(), 8, 2).is_err());
        assert!(SessionKey::new(subscriber(), 0).is_err());
        assert!(SessionKey::new(subscriber(), 16).is_err());
        assert!(DnnPolicy::new("bad..dnn", SLICE, 9).is_err());
        let mut m = manager();
        let k = key(1);
        m.prepare(k.clone(), "internet", SLICE, &authorization())
            .unwrap();
        assert_eq!(
            m.activate(
                &k,
                RanPeer {
                    ip: Ipv4Addr::UNSPECIFIED,
                    teid: 42
                }
            ),
            Err(Error::InvalidPeer)
        );
    }
    #[test]
    fn rollback_removes_tunnel_and_capacity() {
        let mut m = Manager::new("10.45.0.0".parse().unwrap(), 29, 1).unwrap();
        let a = m
            .prepare(key(1), "internet", SLICE, &authorization())
            .unwrap();
        assert_eq!(
            m.prepare(key(2), "internet", SLICE, &authorization()),
            Err(Error::Capacity)
        );
        assert_eq!(m.release(&key(1)), Some(a));
        assert_eq!(m.active_by_teid(a.upf_teid), None);
        assert!(m
            .prepare(key(2), "internet", SLICE, &authorization())
            .is_ok());
    }
}
