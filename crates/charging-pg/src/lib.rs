#![forbid(unsafe_code)]
//! PostgreSQL-backed lab charging; database operations are atomic. No real-money
//! accounting, network protocols or TLS configuration is supplied by this crate.
use icell_charging::{Balance, Decision, Error, Phase, Request, Unit};
use tokio_postgres::{Client, Row, Transaction};

pub const MIGRATION: &str = include_str!("../migrations/001_charging.sql");

#[derive(Debug)]
pub enum PgError {
    Domain(Error),
    Database(tokio_postgres::Error),
    CorruptData,
}
impl From<Error> for PgError {
    fn from(e: Error) -> Self {
        Self::Domain(e)
    }
}
impl From<tokio_postgres::Error> for PgError {
    fn from(e: tokio_postgres::Error) -> Self {
        Self::Database(e)
    }
}
impl std::fmt::Display for PgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Domain(e) => write!(f, "charging domain error: {e:?}"),
            Self::Database(_) => write!(f, "charging database operation failed"),
            Self::CorruptData => write!(f, "invalid persisted charging data"),
        }
    }
}
impl std::error::Error for PgError {}
pub type Result<T> = std::result::Result<T, PgError>;

pub struct PgEngine {
    client: Client,
    max_accounts: usize,
    max_sessions: usize,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b.is_ascii_graphic())
}
fn unit_wire(v: Unit) -> i16 {
    match v {
        Unit::Octets => 0,
        Unit::Seconds => 1,
        Unit::Events => 2,
    }
}
fn unit_parse(v: i16) -> Result<Unit> {
    match v {
        0 => Ok(Unit::Octets),
        1 => Ok(Unit::Seconds),
        2 => Ok(Unit::Events),
        _ => Err(PgError::CorruptData),
    }
}
fn phase_wire(v: Phase) -> i16 {
    match v {
        Phase::Initial => 0,
        Phase::Update => 1,
        Phase::Terminate => 2,
        Phase::Event => 3,
    }
}
fn phase_parse(v: i16) -> Result<Phase> {
    match v {
        0 => Ok(Phase::Initial),
        1 => Ok(Phase::Update),
        2 => Ok(Phase::Terminate),
        3 => Ok(Phase::Event),
        _ => Err(PgError::CorruptData),
    }
}
fn credit(row: &Row, index: usize) -> Result<u64> {
    row.try_get::<_, String>(index)?
        .parse()
        .map_err(|_| PgError::CorruptData)
}
fn read_balance(row: &Row) -> Result<Balance> {
    Ok(Balance {
        available: credit(row, 0)?,
        reserved: credit(row, 1)?,
        debited: credit(row, 2)?,
    })
}
fn domain<T>(e: Error) -> Result<T> {
    Err(e.into())
}
fn overflow<T>(v: Option<T>) -> Result<T> {
    v.ok_or_else(|| Error::Overflow.into())
}

struct Stored {
    last: Request,
    decision: Decision,
    held_units: u64,
    price: u64,
    closed: bool,
}
fn read_session(id: &str, row: &Row) -> Result<Stored> {
    let last = Request {
        session_id: id.to_owned(),
        subscriber: row.try_get(0)?,
        rating_group: u32::try_from(row.try_get::<_, i64>(1)?).map_err(|_| PgError::CorruptData)?,
        unit: unit_parse(row.try_get(2)?)?,
        phase: phase_parse(row.try_get(3)?)?,
        number: u32::try_from(row.try_get::<_, i64>(4)?).map_err(|_| PgError::CorruptData)?,
        used: credit(row, 5)?,
        requested: credit(row, 6)?,
    };
    let decision = Decision {
        granted: credit(row, 7)?,
        charged: credit(row, 8)?,
        available: credit(row, 9)?,
        exhausted: row.try_get(10)?,
    };
    Ok(Stored {
        last,
        decision,
        held_units: credit(row, 11)?,
        price: credit(row, 12)?,
        closed: row.try_get(13)?,
    })
}

// Separate advisory lock namespaces: two-integer keys for capacity/migration;
// bigint hashed session ID for a not-yet-existing row. Hash collisions only
// serialize unrelated requests, never merge their identity or data.
async fn capacity_lock(tx: &Transaction<'_>, kind: i32) -> Result<()> {
    tx.query_one(
        "SELECT pg_catalog.pg_advisory_xact_lock(194831222::integer,$1)",
        &[&kind],
    )
    .await?;
    Ok(())
}
async fn count(tx: &Transaction<'_>, query: &str) -> Result<u64> {
    let n = tx.query_one(query, &[]).await?.try_get::<_, i64>(0)?;
    u64::try_from(n).map_err(|_| PgError::CorruptData)
}
async fn lock_balance(tx: &Transaction<'_>, subscriber: &str) -> Result<Balance> {
    let r=tx.query_opt("SELECT available::text,reserved::text,debited::text FROM icell_charging.account WHERE subscriber=$1 FOR UPDATE",&[&subscriber]).await?.ok_or(Error::UnknownSubscriber)?;
    read_balance(&r)
}
async fn store_balance(tx: &Transaction<'_>, subscriber: &str, balance: Balance) -> Result<()> {
    let rows=tx.execute("UPDATE icell_charging.account SET available=$2::text::numeric,reserved=$3::text::numeric,debited=$4::text::numeric WHERE subscriber=$1",
        &[&subscriber,&balance.available.to_string(),&balance.reserved.to_string(),&balance.debited.to_string()]).await?;
    if rows != 1 {
        return Err(PgError::CorruptData);
    }
    Ok(())
}

impl PgEngine {
    /// Caller owns the connection task, TLS choice and credentials. Use one
    /// dedicated database and consistent limits for all PgEngine instances.
    pub fn new(client: Client, max_accounts: usize, max_sessions: usize) -> Self {
        Self {
            client,
            max_accounts,
            max_sessions,
        }
    }
    pub async fn migrate(&mut self) -> Result<()> {
        let tx = self.client.transaction().await?;
        capacity_lock(&tx, 0).await?;
        tx.batch_execute(MIGRATION).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn provision(&mut self, subscriber: &str, balance: u64) -> Result<()> {
        if !valid_id(subscriber) {
            return domain(Error::InvalidRequest);
        }
        let tx = self.client.transaction().await?;
        capacity_lock(&tx, 1).await?;
        if tx
            .query_opt(
                "SELECT 1 FROM icell_charging.account WHERE subscriber=$1",
                &[&subscriber],
            )
            .await?
            .is_some()
        {
            return domain(Error::DuplicateConflict);
        }
        if count(&tx, "SELECT count(*) FROM icell_charging.account").await? as u128
            >= self.max_accounts as u128
        {
            return domain(Error::Capacity);
        }
        tx.execute("INSERT INTO icell_charging.account(subscriber,available,reserved,debited) VALUES($1,$2::text::numeric,0,0)",&[&subscriber,&balance.to_string()]).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn tariff(&mut self, rating_group: u32, unit: Unit, price: u64) -> Result<()> {
        if rating_group == 0 || price == 0 {
            return domain(Error::InvalidRequest);
        }
        let tx = self.client.transaction().await?;
        capacity_lock(&tx, 2).await?;
        let group = i64::from(rating_group);
        if tx
            .query_opt(
                "SELECT 1 FROM icell_charging.tariff WHERE rating_group=$1",
                &[&group],
            )
            .await?
            .is_some()
        {
            return domain(Error::DuplicateConflict);
        }
        if count(&tx, "SELECT count(*) FROM icell_charging.tariff").await? >= 1024 {
            return domain(Error::Capacity);
        }
        tx.execute("INSERT INTO icell_charging.tariff(rating_group,unit,price) VALUES($1,$2,$3::text::numeric)",&[&group,&unit_wire(unit),&price.to_string()]).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn balance(&self, subscriber: &str) -> Result<Option<Balance>> {
        self.client.query_opt("SELECT available::text,reserved::text,debited::text FROM icell_charging.account WHERE subscriber=$1",&[&subscriber]).await?.as_ref().map(read_balance).transpose()
    }
    pub async fn top_up(&mut self, subscriber: &str, amount: u64) -> Result<Balance> {
        if amount == 0 {
            return domain(Error::InvalidRequest);
        }
        let tx = self.client.transaction().await?;
        let mut next = lock_balance(&tx, subscriber).await?;
        overflow(
            next.available
                .checked_add(next.reserved)
                .and_then(|v| v.checked_add(next.debited))
                .and_then(|v| v.checked_add(amount)),
        )?;
        next.available = overflow(next.available.checked_add(amount))?;
        store_balance(&tx, subscriber, next).await?;
        tx.commit().await?;
        Ok(next)
    }
    /// Last-request exact replay only. Session advisory lock covers absent
    /// rows; account row lock serializes competing credit allocations.
    pub async fn apply(&mut self, req: Request) -> Result<Decision> {
        if !valid_id(&req.session_id) || !valid_id(&req.subscriber) || req.rating_group == 0 {
            return domain(Error::InvalidRequest);
        }
        let tx = self.client.transaction().await?;
        tx.query_one("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1,194831222::bigint))",&[&req.session_id]).await?;
        let old=tx.query_opt("SELECT subscriber,rating_group,unit,last_phase,last_number,last_used::text,last_requested::text,last_granted::text,last_charged::text,last_available::text,last_exhausted,held_units::text,price::text,closed FROM icell_charging.session WHERE session_id=$1 FOR UPDATE",&[&req.session_id]).await?.as_ref().map(|r|read_session(&req.session_id,r)).transpose()?;
        if let Some(s) = old.as_ref() {
            if s.last.subscriber != req.subscriber
                || s.last.rating_group != req.rating_group
                || s.last.unit != req.unit
            {
                return domain(Error::IdentityMismatch);
            }
            if req.number == s.last.number {
                if req == s.last {
                    tx.commit().await?;
                    return Ok(s.decision);
                }
                return domain(Error::DuplicateConflict);
            }
            if s.closed {
                return domain(Error::Closed);
            }
            if s.last.number.checked_add(1) != Some(req.number) {
                return domain(Error::OutOfOrder);
            }
            if !matches!(req.phase, Phase::Update | Phase::Terminate) {
                return domain(Error::InvalidRequest);
            }
        } else {
            if !matches!(req.phase, Phase::Initial | Phase::Event) {
                return domain(Error::UnknownSession);
            }
            if req.number != 0 || req.used != 0 || req.requested == 0 {
                return domain(Error::InvalidRequest);
            }
            capacity_lock(&tx, 3).await?;
            if count(&tx, "SELECT count(*) FROM icell_charging.session").await? as u128
                >= self.max_sessions as u128
            {
                return domain(Error::Capacity);
            }
        }
        if req.phase == Phase::Terminate && req.requested != 0 {
            return domain(Error::InvalidRequest);
        }
        let group = i64::from(req.rating_group);
        let tariff = tx
            .query_opt(
                "SELECT unit,price::text FROM icell_charging.tariff WHERE rating_group=$1",
                &[&group],
            )
            .await?
            .ok_or(Error::UnknownTariff)?;
        if unit_parse(tariff.try_get(0)?)? != req.unit {
            return domain(Error::InvalidRequest);
        }
        let price = credit(&tariff, 1)?;
        if price == 0 {
            return Err(PgError::CorruptData);
        }
        let balance = lock_balance(&tx, &req.subscriber).await?;
        let held = old.as_ref().map(|s| s.held_units).unwrap_or(0);
        if old.as_ref().is_some_and(|s| s.price != price) {
            return domain(Error::InvalidRequest);
        }
        let (next, decision, held_after, closed) = rate(balance, &req, price, held)?;
        store_balance(&tx, &req.subscriber, next).await?;
        let used = req.used.to_string();
        let requested = req.requested.to_string();
        let granted = decision.granted.to_string();
        let charged = decision.charged.to_string();
        let available = decision.available.to_string();
        let held_after = held_after.to_string();
        let price_text = price.to_string();
        let phase = phase_wire(req.phase);
        let number = i64::from(req.number);
        let unit = unit_wire(req.unit);
        let n=tx.execute(
            "INSERT INTO icell_charging.session(session_id,subscriber,rating_group,unit,last_phase,last_number,last_used,last_requested,last_granted,last_charged,last_available,last_exhausted,held_units,price,closed)
             VALUES($1,$2,$3,$4,$5,$6,$7::text::numeric,$8::text::numeric,$9::text::numeric,$10::text::numeric,$11::text::numeric,$12,$13::text::numeric,$14::text::numeric,$15)
             ON CONFLICT(session_id) DO UPDATE SET last_phase=EXCLUDED.last_phase,last_number=EXCLUDED.last_number,last_used=EXCLUDED.last_used,last_requested=EXCLUDED.last_requested,last_granted=EXCLUDED.last_granted,last_charged=EXCLUDED.last_charged,last_available=EXCLUDED.last_available,last_exhausted=EXCLUDED.last_exhausted,held_units=EXCLUDED.held_units,closed=EXCLUDED.closed",
            &[&req.session_id,&req.subscriber,&group,&unit,&phase,&number,&used,&requested,&granted,&charged,&available,&decision.exhausted,&held_after,&price_text,&closed]).await?;
        if n != 1 {
            return Err(PgError::CorruptData);
        }
        tx.execute("INSERT INTO icell_charging.journal(session_id,request_number,phase,used,requested,granted,charged,available_after,exhausted)
            VALUES($1,$2,$3,$4::text::numeric,$5::text::numeric,$6::text::numeric,$7::text::numeric,$8::text::numeric,$9)",
            &[&req.session_id,&number,&phase,&used,&requested,&granted,&charged,&available,&decision.exhausted]).await?;
        tx.commit().await?;
        Ok(decision)
    }
}

fn rate(
    mut next: Balance,
    req: &Request,
    price: u64,
    held: u64,
) -> Result<(Balance, Decision, u64, bool)> {
    if req.used > held {
        return domain(Error::UsageExceedsGrant);
    }
    let prior_hold = overflow(held.checked_mul(price))?;
    let mut charged = overflow(req.used.checked_mul(price))?;
    next.reserved = overflow(next.reserved.checked_sub(prior_hold))?;
    next.available = overflow(
        next.available
            .checked_add(overflow(prior_hold.checked_sub(charged))?),
    )?;
    let granted;
    let closed = matches!(req.phase, Phase::Terminate | Phase::Event);
    if req.phase == Phase::Event {
        charged = overflow(req.requested.checked_mul(price))?;
        next.available = next
            .available
            .checked_sub(charged)
            .ok_or(Error::InsufficientCredit)?;
        granted = req.requested;
    } else {
        granted = req.requested.min(next.available / price);
        if req.phase == Phase::Initial && granted == 0 {
            return domain(Error::InsufficientCredit);
        }
        let hold = overflow(granted.checked_mul(price))?;
        next.available = overflow(next.available.checked_sub(hold))?;
        next.reserved = overflow(next.reserved.checked_add(hold))?;
    }
    next.debited = overflow(next.debited.checked_add(charged))?;
    let decision = Decision {
        granted,
        charged,
        available: next.available,
        exhausted: granted < req.requested,
    };
    Ok((next, decision, if closed { 0 } else { granted }, closed))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn req(phase: Phase, used: u64, requested: u64) -> Request {
        Request {
            session_id: "synthetic".into(),
            subscriber: "lab-ue".into(),
            rating_group: 1,
            unit: Unit::Octets,
            phase,
            number: 0,
            used,
            requested,
        }
    }
    #[test]
    fn bounded_rating_arithmetic() {
        let b = Balance {
            available: 100,
            reserved: 0,
            debited: 0,
        };
        let (b, d, h, _) = rate(b, &req(Phase::Initial, 0, 20), 2, 0).unwrap();
        assert_eq!((b.available, b.reserved, d.granted, h), (60, 40, 20, 20));
        let (b, d, h, _) = rate(b, &req(Phase::Update, 15, 30), 2, h).unwrap();
        assert_eq!(
            (b.available, b.reserved, b.debited, d.charged, h),
            (10, 60, 30, 30, 30)
        );
        let (b, d, h, c) = rate(b, &req(Phase::Terminate, 12, 0), 2, h).unwrap();
        assert_eq!(
            (b.available, b.reserved, b.debited, d.charged, h, c),
            (46, 0, 54, 24, 0, true)
        );
    }
    #[test]
    fn event_and_overflow() {
        let b = Balance {
            available: 100,
            reserved: 0,
            debited: 0,
        };
        assert!(matches!(
            rate(b, &req(Phase::Event, 0, 11), 10, 0),
            Err(PgError::Domain(Error::InsufficientCredit))
        ));
        assert!(matches!(
            rate(b, &req(Phase::Event, 0, u64::MAX), 2, 0),
            Err(PgError::Domain(Error::Overflow))
        ));
        assert!(matches!(
            rate(b, &req(Phase::Update, 1, 0), 2, 0),
            Err(PgError::Domain(Error::UsageExceedsGrant))
        ));
        assert!(matches!(
            rate(b, &req(Phase::Initial, 0, 1), 101, 0),
            Err(PgError::Domain(Error::InsufficientCredit))
        ));
    }
}

impl icell_charging::CreditBackend for PgEngine {
    async fn submit(
        &mut self,
        request: Request,
    ) -> std::result::Result<Decision, icell_charging::BackendError> {
        self.apply(request).await.map_err(|error| match error {
            PgError::Domain(e) => icell_charging::BackendError::Domain(e),
            PgError::Database(_) | PgError::CorruptData => {
                icell_charging::BackendError::Unavailable
            }
        })
    }
}
