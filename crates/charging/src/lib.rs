#![forbid(unsafe_code)]
//! Transactional, bounded, single-process prepaid charging. Integer lab
//! credits, one immutable tariff/rating-group per session, delta usage.
//! Not a durable ledger, real-money system, or production billing system.
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Unit {
    Octets,
    Seconds,
    Events,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Initial,
    Update,
    Terminate,
    Event,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub session_id: String,
    pub subscriber: String,
    pub rating_group: u32,
    pub unit: Unit,
    pub phase: Phase,
    pub number: u32,
    pub used: u64,
    pub requested: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub granted: u64,
    pub charged: u64,
    pub available: u64,
    /// True when the requested quota was not fully granted.
    pub exhausted: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidRequest,
    UnknownSubscriber,
    UnknownTariff,
    Capacity,
    DuplicateConflict,
    OutOfOrder,
    UnknownSession,
    Closed,
    IdentityMismatch,
    UsageExceedsGrant,
    Overflow,
    InsufficientCredit,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Balance {
    pub available: u64,
    pub reserved: u64,
    pub debited: u64,
}
#[derive(Clone, Copy)]
struct Tariff {
    unit: Unit,
    price: u64,
}
struct Session {
    last: Request,
    decision: Decision,
    held_units: u64,
    price: u64,
    closed: bool,
}
pub struct Engine {
    accounts: HashMap<String, Balance>,
    tariffs: HashMap<u32, Tariff>,
    sessions: HashMap<String, Session>,
    max_accounts: usize,
    max_sessions: usize,
}
fn id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b.is_ascii_graphic())
}
impl Engine {
    pub fn new(max_accounts: usize, max_sessions: usize) -> Self {
        Self {
            accounts: HashMap::new(),
            tariffs: HashMap::new(),
            sessions: HashMap::new(),
            max_accounts,
            max_sessions,
        }
    }
    pub fn provision(&mut self, subscriber: &str, balance: u64) -> Result<(), Error> {
        if !id(subscriber) {
            return Err(Error::InvalidRequest);
        }
        if self.accounts.contains_key(subscriber) {
            return Err(Error::DuplicateConflict);
        }
        if self.accounts.len() >= self.max_accounts {
            return Err(Error::Capacity);
        }
        self.accounts.insert(
            subscriber.into(),
            Balance {
                available: balance,
                reserved: 0,
                debited: 0,
            },
        );
        Ok(())
    }
    pub fn top_up(&mut self, subscriber: &str, amount: u64) -> Result<Balance, Error> {
        if amount == 0 {
            return Err(Error::InvalidRequest);
        }
        let account = self
            .accounts
            .get_mut(subscriber)
            .ok_or(Error::UnknownSubscriber)?;
        // Keep lifetime credit conservation representable in a single u64.
        account
            .available
            .checked_add(account.reserved)
            .and_then(|v| v.checked_add(account.debited))
            .and_then(|v| v.checked_add(amount))
            .ok_or(Error::Overflow)?;
        account.available = account
            .available
            .checked_add(amount)
            .ok_or(Error::Overflow)?;
        Ok(*account)
    }
    pub fn balance(&self, subscriber: &str) -> Option<Balance> {
        self.accounts.get(subscriber).copied()
    }
    pub fn tariff(
        &mut self,
        rating_group: u32,
        unit: Unit,
        price_per_unit: u64,
    ) -> Result<(), Error> {
        if rating_group == 0 || price_per_unit == 0 {
            return Err(Error::InvalidRequest);
        }
        if self.tariffs.contains_key(&rating_group) {
            return Err(Error::DuplicateConflict);
        }
        if self.tariffs.len() >= 1024 {
            return Err(Error::Capacity);
        }
        self.tariffs.insert(
            rating_group,
            Tariff {
                unit,
                price: price_per_unit,
            },
        );
        Ok(())
    }
    /// Atomically rate a request. Exact retransmission of the most recent
    /// accepted request returns the previous decision without another debit.
    /// Closed records are retained within the bounded capacity; no implicit expiry.
    pub fn apply(&mut self, req: Request) -> Result<Decision, Error> {
        if !id(&req.session_id) || !id(&req.subscriber) || req.rating_group == 0 {
            return Err(Error::InvalidRequest);
        }
        let old = self.sessions.get(&req.session_id);
        if let Some(s) = old {
            if s.last.subscriber != req.subscriber
                || s.last.rating_group != req.rating_group
                || s.last.unit != req.unit
            {
                return Err(Error::IdentityMismatch);
            }
            if req.number == s.last.number {
                return if req == s.last {
                    Ok(s.decision)
                } else {
                    Err(Error::DuplicateConflict)
                };
            }
            if s.closed {
                return Err(Error::Closed);
            }
            if s.last.number.checked_add(1) != Some(req.number) {
                return Err(Error::OutOfOrder);
            }
            if !matches!(req.phase, Phase::Update | Phase::Terminate) {
                return Err(Error::InvalidRequest);
            }
        } else {
            if !matches!(req.phase, Phase::Initial | Phase::Event) {
                return Err(Error::UnknownSession);
            }
            if req.number != 0 || req.used != 0 || req.requested == 0 {
                return Err(Error::InvalidRequest);
            }
            if self.sessions.len() >= self.max_sessions {
                return Err(Error::Capacity);
            }
        }
        if req.phase == Phase::Terminate && req.requested != 0 {
            return Err(Error::InvalidRequest);
        }
        let tariff = self
            .tariffs
            .get(&req.rating_group)
            .ok_or(Error::UnknownTariff)?;
        if tariff.unit != req.unit {
            return Err(Error::InvalidRequest);
        }
        let price = tariff.price;
        let mut next = self
            .accounts
            .get(&req.subscriber)
            .copied()
            .ok_or(Error::UnknownSubscriber)?;
        let held = old.map(|s| s.held_units).unwrap_or(0);
        if old.is_some_and(|s| s.price != price) {
            return Err(Error::InvalidRequest);
        }
        if req.used > held {
            return Err(Error::UsageExceedsGrant);
        }
        let prior_hold = held.checked_mul(price).ok_or(Error::Overflow)?;
        let mut charged = req.used.checked_mul(price).ok_or(Error::Overflow)?;
        next.reserved = next
            .reserved
            .checked_sub(prior_hold)
            .ok_or(Error::Overflow)?;
        next.available = next
            .available
            .checked_add(prior_hold.checked_sub(charged).ok_or(Error::Overflow)?)
            .ok_or(Error::Overflow)?;
        let granted;
        let closed = matches!(req.phase, Phase::Terminate | Phase::Event);
        if req.phase == Phase::Event {
            // Direct debit: all or nothing. Never partially execute an event.
            charged = req.requested.checked_mul(price).ok_or(Error::Overflow)?;
            next.available = next
                .available
                .checked_sub(charged)
                .ok_or(Error::InsufficientCredit)?;
            granted = req.requested;
        } else {
            granted = req.requested.min(next.available / price);
            if req.phase == Phase::Initial && granted == 0 {
                return Err(Error::InsufficientCredit);
            }
            let hold = granted.checked_mul(price).ok_or(Error::Overflow)?;
            next.available = next.available.checked_sub(hold).ok_or(Error::Overflow)?;
            next.reserved = next.reserved.checked_add(hold).ok_or(Error::Overflow)?;
        }
        next.debited = next.debited.checked_add(charged).ok_or(Error::Overflow)?;
        let decision = Decision {
            granted,
            charged,
            available: next.available,
            exhausted: granted < req.requested,
        };
        // All operations validated against a local copy; no mutation on error.
        self.accounts.insert(req.subscriber.clone(), next);
        self.sessions.insert(
            req.session_id.clone(),
            Session {
                last: req,
                decision,
                held_units: if closed { 0 } else { granted },
                price,
                closed,
            },
        );
        Ok(decision)
    }
}

/// Transport-neutral asynchronous credit provider. A storage failure is not
/// an out-of-credit decision; callers must fail closed and retry safely.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendError {
    Domain(Error),
    Unavailable,
}
pub trait CreditBackend: Send {
    fn submit(
        &mut self,
        request: Request,
    ) -> impl std::future::Future<Output = Result<Decision, BackendError>> + Send;
}
impl CreditBackend for Engine {
    async fn submit(&mut self, request: Request) -> Result<Decision, BackendError> {
        self.apply(request).map_err(BackendError::Domain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn engine() -> Engine {
        let mut e = Engine::new(2, 8);
        e.provision("imsi-999701234567890", 100).unwrap();
        e.tariff(10, Unit::Octets, 2).unwrap();
        e.tariff(20, Unit::Seconds, 5).unwrap();
        e.tariff(30, Unit::Events, 10).unwrap();
        e
    }
    fn req(id: &str, phase: Phase, number: u32, used: u64, requested: u64) -> Request {
        Request {
            session_id: id.into(),
            subscriber: "imsi-999701234567890".into(),
            rating_group: 10,
            unit: Unit::Octets,
            phase,
            number,
            used,
            requested,
        }
    }
    fn balance(e: &Engine, a: u64, r: u64, d: u64) {
        assert_eq!(
            e.balance("imsi-999701234567890"),
            Some(Balance {
                available: a,
                reserved: r,
                debited: d
            })
        );
    }
    #[test]
    fn reserve_update_settle_release() {
        let mut e = engine();
        assert_eq!(
            e.apply(req("a", Phase::Initial, 0, 0, 20)).unwrap().granted,
            20
        );
        balance(&e, 60, 40, 0);
        let d = e.apply(req("a", Phase::Update, 1, 15, 30)).unwrap();
        assert_eq!(
            d,
            Decision {
                granted: 30,
                charged: 30,
                available: 10,
                exhausted: false
            }
        );
        balance(&e, 10, 60, 30);
        let d = e.apply(req("a", Phase::Terminate, 2, 12, 0)).unwrap();
        assert_eq!(d.charged, 24);
        balance(&e, 46, 0, 54);
        assert_eq!(e.apply(req("a", Phase::Terminate, 2, 12, 0)), Ok(d));
        balance(&e, 46, 0, 54);
        assert_eq!(
            e.apply(req("a", Phase::Update, 3, 0, 1)),
            Err(Error::Closed)
        );
    }
    #[test]
    fn concurrent_sessions_cannot_overspend() {
        let mut e = engine();
        assert_eq!(
            e.apply(req("a", Phase::Initial, 0, 0, 40)).unwrap().granted,
            40
        );
        let d = e.apply(req("b", Phase::Initial, 0, 0, 40)).unwrap();
        assert_eq!(d.granted, 10);
        assert!(d.exhausted);
        balance(&e, 0, 100, 0);
        assert_eq!(
            e.apply(req("c", Phase::Initial, 0, 0, 1)),
            Err(Error::InsufficientCredit)
        );
        let d = e.apply(req("a", Phase::Update, 1, 40, 99)).unwrap();
        assert_eq!(d.granted, 0);
        assert!(d.exhausted);
        balance(&e, 0, 20, 80);
        e.apply(req("b", Phase::Terminate, 1, 2, 0)).unwrap();
        balance(&e, 16, 0, 84);
    }
    #[test]
    fn replay_conflict_out_of_order_and_usage_are_atomic() {
        let mut e = engine();
        let init = req("a", Phase::Initial, 0, 0, 10);
        let d = e.apply(init.clone()).unwrap();
        assert_eq!(e.apply(init), Ok(d));
        balance(&e, 80, 20, 0);
        assert_eq!(
            e.apply(req("a", Phase::Initial, 0, 0, 20)),
            Err(Error::DuplicateConflict)
        );
        assert_eq!(
            e.apply(req("a", Phase::Update, 2, 1, 10)),
            Err(Error::OutOfOrder)
        );
        assert_eq!(
            e.apply(req("a", Phase::Update, 1, 11, 10)),
            Err(Error::UsageExceedsGrant)
        );
        let mut bad = req("a", Phase::Update, 1, 1, 10);
        bad.subscriber = "imsi-other".into();
        assert_eq!(e.apply(bad), Err(Error::IdentityMismatch));
        balance(&e, 80, 20, 0);
    }
    #[test]
    fn direct_event_is_all_or_nothing_idempotent() {
        let mut e = engine();
        let mut r = req("sms", Phase::Event, 0, 0, 3);
        r.unit = Unit::Events;
        r.rating_group = 30;
        let d = e.apply(r.clone()).unwrap();
        assert_eq!(d.charged, 30);
        balance(&e, 70, 0, 30);
        assert_eq!(e.apply(r.clone()), Ok(d));
        r.session_id = "sms2".into();
        r.requested = 8;
        assert_eq!(e.apply(r), Err(Error::InsufficientCredit));
        balance(&e, 70, 0, 30);
    }
    #[test]
    fn invalid_tariff_and_capacity_fail_closed() {
        let mut e = Engine::new(1, 1);
        e.provision("imsi-999701234567890", 100).unwrap();
        e.tariff(10, Unit::Octets, 2).unwrap();
        assert_eq!(e.provision("other", 100), Err(Error::Capacity));
        assert_eq!(e.tariff(10, Unit::Octets, 3), Err(Error::DuplicateConflict));
        let mut r = req("a", Phase::Initial, 0, 0, 1);
        r.unit = Unit::Seconds;
        assert_eq!(e.apply(r), Err(Error::InvalidRequest));
        e.apply(req("a", Phase::Initial, 0, 0, 1)).unwrap();
        e.apply(req("a", Phase::Terminate, 1, 0, 0)).unwrap();
        assert_eq!(
            e.apply(req("b", Phase::Initial, 0, 0, 1)),
            Err(Error::Capacity)
        );
        balance(&e, 100, 0, 0);
    }
    #[test]
    fn checked_integer_balance_and_topup() {
        let mut e = Engine::new(1, 2);
        e.provision("imsi-999701234567890", u64::MAX).unwrap();
        e.tariff(10, Unit::Octets, 1).unwrap();
        e.apply(req("a", Phase::Initial, 0, 0, u64::MAX)).unwrap();
        assert_eq!(e.top_up("imsi-999701234567890", 1), Err(Error::Overflow));
        e.apply(req("a", Phase::Terminate, 1, u64::MAX, 0)).unwrap();
        balance(&e, 0, 0, u64::MAX);
    }
    #[test]
    fn tariff_unknown_identity_and_voice_rating() {
        let mut e = engine();
        let mut r = req("voice", Phase::Initial, 0, 0, 30);
        r.unit = Unit::Seconds;
        r.rating_group = 20;
        let d = e.apply(r).unwrap();
        assert_eq!(d.granted, 20);
        assert!(d.exhausted);
        balance(&e, 0, 100, 0);
        let mut bad = req("c", Phase::Initial, 0, 0, 1);
        bad.rating_group = 111;
        assert_eq!(e.apply(bad), Err(Error::UnknownTariff));
        let mut bad = req("d", Phase::Initial, 0, 0, 1);
        bad.subscriber = "imsi-other".into();
        assert_eq!(e.apply(bad), Err(Error::UnknownSubscriber));
    }
}
