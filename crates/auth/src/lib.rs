#![forbid(unsafe_code)]
//! Synthetic UDM/ARPF and AUSF challenge lifecycle. TS 33.501 §6.1.3.2 and Annex A.
//! In-memory fixture and opt-in durable PostgreSQL/loopback SBI lab backend.
//! Durable backend supports bounded forward-only AUTS resynchronization.
//! No real credentials, SIDF/ECIES or live carrier services.

use icell_aka::{autn, derive_5g, milenage, verify_res_star, FiveGKeys};
use icell_identity::{Suci, Supi};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use zeroize::Zeroize;
pub mod pg;
pub mod sbi;

const MAX_SQN: u64 = (1 << 48) - 1;
const FIVE_G_AMF: [u8; 2] = [0x80, 0x00]; // separation bit set for 5G AKA
const CHALLENGE_LIFETIME: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    NullSchemeDisabled,
    IdentityUnsupported,
    UnknownSubscriber,
    NetworkNotAuthorized,
    SubscriberCapacity,
    PendingCapacity,
    DuplicateSubscriber,
    AlreadyPending,
    InvalidSqn,
    SqnExhausted,
    InvalidNetwork,
    RandomUnavailable,
    ChallengeIdExhausted,
    UnknownChallenge,
    ExpiredChallenge,
    AuthenticationFailed,
    DerivationFailed,
    BackendUnavailable,
    ResyncDenied,
}

// Lab policy: no rewind, move forward at least one 32-entry IND window
// relative to validated SQN_MS. Limit arbitrary leaps and fail closed at exhaustion.
fn resync_next(current: u64, sqn_ms: [u8; 6]) -> Result<u64, Error> {
    let mut b = [0; 8];
    b[2..].copy_from_slice(&sqn_ms);
    let peer = u64::from_be_bytes(b);
    let next = current.max(peer.checked_add(32).ok_or(Error::SqnExhausted)?);
    if next > MAX_SQN {
        return Err(Error::SqnExhausted);
    }
    if next - current > (1 << 24) {
        return Err(Error::ResyncDenied);
    }
    Ok(next)
}

/// Subscriber provisioning record, intentionally no Debug/Clone.
pub struct Subscriber {
    supi: Supi,
    key: [u8; 16],
    opc: [u8; 16],
    next_sqn: u64,
    serving_networks: Vec<String>,
}
impl Subscriber {
    pub fn new(
        supi: Supi,
        key: [u8; 16],
        opc: [u8; 16],
        next_sqn: u64,
        serving_networks: Vec<String>,
    ) -> Result<Self, Error> {
        if next_sqn > MAX_SQN {
            return Err(Error::InvalidSqn);
        }
        if serving_networks.is_empty() || serving_networks.iter().any(|v| !valid_network(v)) {
            return Err(Error::InvalidNetwork);
        }
        Ok(Self {
            supi,
            key,
            opc,
            next_sqn,
            serving_networks,
        })
    }
}
impl Drop for Subscriber {
    fn drop(&mut self) {
        self.key.zeroize();
        self.opc.zeroize();
    }
}

// Lab supports the PLMN serving-network-name format (not arbitrary SNPN names).
fn valid_network(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("5G:mnc") else {
        return false;
    };
    let Some((mnc, rest)) = rest.split_once(".mcc") else {
        return false;
    };
    let Some(mcc) = rest.strip_suffix(".3gppnetwork.org") else {
        return false;
    };
    mnc.len() == 3
        && mcc.len() == 3
        && mnc.bytes().all(|v| v.is_ascii_digit())
        && mcc.bytes().all(|v| v.is_ascii_digit())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChallengeId(u64);

/// Data sent to the serving network. XRES*, CK/IK, KAUSF and long-term keys stay private.
pub struct Challenge {
    pub id: ChallengeId,
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub hxres_star: [u8; 16],
}

struct Pending {
    supi: Supi,
    keys: FiveGKeys,
    expires_at: Instant,
}

/// Returned only on successful, single-use RES* confirmation.
pub struct Authenticated {
    supi: Supi,
    kseaf: [u8; 32],
}
impl Authenticated {
    pub fn supi(&self) -> &Supi {
        &self.supi
    }
    /// Explicit sensitive key access for the future SEAF/AMF KAMF adapter.
    pub fn kseaf(&self) -> &[u8; 32] {
        &self.kseaf
    }
}
impl Drop for Authenticated {
    fn drop(&mut self) {
        self.kseaf.zeroize();
    }
}

/// Single-process lab UDM/AUSF state. Refuses all null-SUCI unless the
/// constructor explicitly enables synthetic null-scheme test subscribers.
pub struct AuthService {
    subscribers: HashMap<Supi, Subscriber>,
    pending: HashMap<ChallengeId, Pending>,
    max_subscribers: usize,
    max_pending: usize,
    allow_lab_null_scheme: bool,
    next_id: u64,
}

impl AuthService {
    pub fn new(max_subscribers: usize, max_pending: usize, allow_lab_null_scheme: bool) -> Self {
        Self {
            subscribers: HashMap::new(),
            pending: HashMap::new(),
            max_subscribers,
            max_pending,
            allow_lab_null_scheme,
            next_id: 1,
        }
    }

    pub fn provision(&mut self, subscriber: Subscriber) -> Result<(), Error> {
        if self.subscribers.contains_key(&subscriber.supi) {
            return Err(Error::DuplicateSubscriber);
        }
        if self.subscribers.len() >= self.max_subscribers {
            return Err(Error::SubscriberCapacity);
        }
        self.subscribers.insert(subscriber.supi.clone(), subscriber);
        Ok(())
    }

    /// Generate RAND using the OS CSPRNG, not caller-provided or predictable bytes.
    pub fn begin(&mut self, suci: &Suci, serving_network: &str) -> Result<Challenge, Error> {
        let mut rand = [0u8; 16];
        getrandom::getrandom(&mut rand).map_err(|_| Error::RandomUnavailable)?;
        self.begin_at(suci, serving_network, rand, Instant::now())
    }

    fn purge_expired(&mut self, now: Instant) {
        self.pending.retain(|_, p| p.expires_at > now);
    }

    fn begin_at(
        &mut self,
        suci: &Suci,
        serving_network: &str,
        rand: [u8; 16],
        now: Instant,
    ) -> Result<Challenge, Error> {
        if !self.allow_lab_null_scheme {
            return Err(Error::NullSchemeDisabled);
        }
        if !valid_network(serving_network) {
            return Err(Error::InvalidNetwork);
        }
        let supi = suci
            .resolve_null()
            .map_err(|_| Error::IdentityUnsupported)?;
        self.purge_expired(now);
        let sub = self
            .subscribers
            .get_mut(&supi)
            .ok_or(Error::UnknownSubscriber)?;
        if !sub.serving_networks.iter().any(|v| v == serving_network) {
            return Err(Error::NetworkNotAuthorized);
        }
        if self.pending.values().any(|v| v.supi == supi) {
            return Err(Error::AlreadyPending);
        }
        if self.pending.len() >= self.max_pending {
            return Err(Error::PendingCapacity);
        }
        if sub.next_sqn > MAX_SQN {
            return Err(Error::SqnExhausted);
        }
        let id = ChallengeId(self.next_id);
        let next_id = self
            .next_id
            .checked_add(1)
            .ok_or(Error::ChallengeIdExhausted)?;
        // Reserve SQN before issuing a vector; never reuse it after failed auth or expiry.
        let be = sub.next_sqn.to_be_bytes();
        let sqn: [u8; 6] = be[2..].try_into().expect("six-byte sequence");
        sub.next_sqn += 1;
        let vector = milenage(&sub.key, &sub.opc, &rand, &sqn, &FIVE_G_AMF);
        let autn = autn(&sqn, &FIVE_G_AMF, &vector);
        let keys = derive_5g(&vector, &rand, &sqn, serving_network)
            .map_err(|_| Error::DerivationFailed)?;
        let challenge = Challenge {
            id,
            rand,
            autn,
            hxres_star: keys.hxres_star,
        };
        self.next_id = next_id;
        self.pending.insert(
            id,
            Pending {
                supi,
                keys,
                expires_at: now + CHALLENGE_LIFETIME,
            },
        );
        Ok(challenge)
    }

    /// A confirmation consumes the challenge whether or not RES* matches. This
    /// prevents replay and repeated guesses for the same challenge.
    pub fn finish(&mut self, id: ChallengeId, res_star: &[u8; 16]) -> Result<Authenticated, Error> {
        self.finish_at(id, res_star, Instant::now())
    }

    fn finish_at(
        &mut self,
        id: ChallengeId,
        res_star: &[u8; 16],
        now: Instant,
    ) -> Result<Authenticated, Error> {
        let pending = self.pending.remove(&id).ok_or(Error::UnknownChallenge)?;
        if now >= pending.expires_at {
            return Err(Error::ExpiredChallenge);
        }
        if !verify_res_star(&pending.keys.xres_star, res_star) {
            return Err(Error::AuthenticationFailed);
        }
        Ok(Authenticated {
            supi: pending.supi,
            kseaf: pending.keys.kseaf,
        })
    }

    pub fn cancel(&mut self, id: ChallengeId) -> bool {
        self.pending.remove(&id).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use icell_identity::Plmn;
    const KEY: [u8; 16] = [0x11; 16];
    const OPC: [u8; 16] = [0x22; 16];
    const SNN: &str = "5G:mnc070.mcc999.3gppnetwork.org";
    const RAND: [u8; 16] = [0x44; 16];

    fn suci() -> Suci {
        Suci::new_null(Plmn::new("999", "70").unwrap(), "0", "1234567890").unwrap()
    }
    fn service(allow: bool, sqn: u64) -> AuthService {
        let mut s = AuthService::new(2, 1, allow);
        s.provision(
            Subscriber::new(
                suci().resolve_null().unwrap(),
                KEY,
                OPC,
                sqn,
                vec![SNN.into()],
            )
            .unwrap(),
        )
        .unwrap();
        s
    }
    fn response(sqn: u64) -> [u8; 16] {
        let sq: [u8; 6] = sqn.to_be_bytes()[2..].try_into().unwrap();
        let m = milenage(&KEY, &OPC, &RAND, &sq, &FIVE_G_AMF);
        derive_5g(&m, &RAND, &sq, SNN).unwrap().xres_star
    }

    #[test]
    fn forward_only_resync_policy() {
        fn sqn(n: u64) -> [u8; 6] {
            n.to_be_bytes()[2..].try_into().unwrap()
        }
        assert_eq!(resync_next(2, sqn(0)), Ok(32));
        assert_eq!(resync_next(99, sqn(0)), Ok(99));
        assert_eq!(resync_next(1, sqn(1 << 24)), Err(Error::ResyncDenied));
        assert_eq!(resync_next(MAX_SQN, sqn(MAX_SQN)), Err(Error::SqnExhausted));
    }
    #[test]
    fn success_and_replay_rejected() {
        let now = Instant::now();
        let mut service = service(true, 7);
        let c = service.begin_at(&suci(), SNN, RAND, now).unwrap();
        let success = service.finish_at(c.id, &response(7), now).unwrap();
        assert_eq!(success.supi().imsi(), "999701234567890");
        assert_ne!(success.kseaf(), &[0; 32]);
        assert!(matches!(
            service.finish_at(c.id, &response(7), now),
            Err(Error::UnknownChallenge)
        ));
    }

    #[test]
    fn wrong_response_consumes_and_reserves_new_sqn() {
        let now = Instant::now();
        let mut service = service(true, 7);
        let c = service.begin_at(&suci(), SNN, RAND, now).unwrap();
        let mut bad = response(7);
        bad[0] ^= 1;
        assert!(matches!(
            service.finish_at(c.id, &bad, now),
            Err(Error::AuthenticationFailed)
        ));
        assert!(matches!(
            service.finish_at(c.id, &response(7), now),
            Err(Error::UnknownChallenge)
        ));
        let next = service.begin_at(&suci(), SNN, RAND, now).unwrap();
        assert_ne!(next.id, c.id);
        assert!(service.finish_at(next.id, &response(8), now).is_ok());
    }

    #[test]
    fn network_and_null_scheme_restrictions() {
        let now = Instant::now();
        let mut denied = service(false, 1);
        assert!(matches!(
            denied.begin_at(&suci(), SNN, RAND, now),
            Err(Error::NullSchemeDisabled)
        ));
        let mut service = service(true, 1);
        assert!(matches!(
            service.begin_at(&suci(), "5G:mnc001.mcc001.3gppnetwork.org", RAND, now),
            Err(Error::NetworkNotAuthorized)
        ));
        assert!(matches!(
            service.begin_at(&suci(), "invalid", RAND, now),
            Err(Error::InvalidNetwork)
        ));
    }

    #[test]
    fn pending_capacity_cancellation_and_timeout() {
        let now = Instant::now();
        let mut service = service(true, 1);
        let first = service.begin_at(&suci(), SNN, RAND, now).unwrap();
        assert!(matches!(
            service.begin_at(&suci(), SNN, RAND, now),
            Err(Error::AlreadyPending)
        ));
        assert!(service.cancel(first.id));
        let second = service.begin_at(&suci(), SNN, RAND, now).unwrap();
        assert!(matches!(
            service.finish_at(second.id, &response(2), now + CHALLENGE_LIFETIME),
            Err(Error::ExpiredChallenge)
        ));
        assert!(service
            .begin_at(&suci(), SNN, RAND, now + CHALLENGE_LIFETIME)
            .is_ok());
    }

    #[test]
    fn sqn_exhaustion_and_no_arbitrary_real_credentials() {
        let now = Instant::now();
        let mut service = service(true, MAX_SQN);
        let c = service.begin_at(&suci(), SNN, RAND, now).unwrap();
        service.cancel(c.id);
        assert!(matches!(
            service.begin_at(&suci(), SNN, RAND, now),
            Err(Error::SqnExhausted)
        ));
    }
}

/// Narrow SEAF client contract; both local and authenticated remote backends.
pub trait AuthBackend {
    fn begin(&mut self, suci: &Suci, serving_network: &str) -> Result<Challenge, Error>;
    fn finish(&mut self, id: ChallengeId, res_star: &[u8; 16]) -> Result<Authenticated, Error>;
    fn cancel(&mut self, id: ChallengeId) -> bool;
    /// Optional resynchronisation; fail closed when backend does not support it.
    fn resync(
        &mut self,
        id: ChallengeId,
        _rand: &[u8; 16],
        _auts: &[u8; 14],
    ) -> Result<Challenge, Error> {
        self.cancel(id);
        Err(Error::ResyncDenied)
    }
}
impl AuthBackend for AuthService {
    fn begin(&mut self, suci: &Suci, snn: &str) -> Result<Challenge, Error> {
        AuthService::begin(self, suci, snn)
    }
    fn finish(&mut self, id: ChallengeId, res: &[u8; 16]) -> Result<Authenticated, Error> {
        AuthService::finish(self, id, res)
    }
    fn cancel(&mut self, id: ChallengeId) -> bool {
        AuthService::cancel(self, id)
    }
}
