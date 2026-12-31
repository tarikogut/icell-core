#![forbid(unsafe_code)]
//! Durable synthetic SMSC queue. No carrier route or real handset delivery.
use icell_smpp::{ShortMessage, SubmissionSink};
use tokio_postgres::{Client, Row};
const MIGRATION: &str = include_str!("../migrations/001_queue.sql");
const LIMIT: i64 = 4096;
#[derive(Debug)]
pub enum Error {
    Database,
    Invalid,
    Conflict,
    Capacity,
    Stale,
    Entropy,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Queued,
    Leased,
    Delivered,
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Delivered,
    Retry,
    Failed,
}
impl Outcome {
    fn name(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Retry => "retry",
            Self::Failed => "failed",
        }
    }
}
fn state(s: &str) -> Result<State, Error> {
    match s {
        "queued" => Ok(State::Queued),
        "leased" => Ok(State::Leased),
        "delivered" => Ok(State::Delivered),
        "failed" => Ok(State::Failed),
        _ => Err(Error::Database),
    }
}
fn db<T>(r: Result<T, tokio_postgres::Error>) -> Result<T, Error> {
    r.map_err(|_| Error::Database)
}
fn atom(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic())
}
pub struct Lease {
    pub id: i64,
    pub token: String,
    pub message: ShortMessage,
    pub attempts: u16,
}
pub struct Receipt {
    pub state: State,
    pub attempts: u16,
}
pub struct Repository {
    client: Client,
}
impl Repository {
    pub fn new(client: Client) -> Self {
        Self { client }
    }
    pub async fn migrate(&self) -> Result<(), Error> {
        db(self.client.batch_execute(MIGRATION).await)
    }
    /// Exactly one durable queue row per trusted application account+reference.
    /// A duplicate with differing payload/address/coding is a conflict.
    pub async fn enqueue(
        &mut self,
        account: &str,
        reference: &str,
        m: &ShortMessage,
    ) -> Result<i64, Error> {
        self.enqueue_with_context(account, reference, m, None).await
    }
    /// Bind protocol transaction metadata to the durable submission in the
    /// same transaction. A stable reference cannot be replayed with different
    /// control fields (including across independent repository connections).
    pub async fn enqueue_with_context(
        &mut self,
        account: &str,
        reference: &str,
        m: &ShortMessage,
        protocol_context: Option<&[u8]>,
    ) -> Result<i64, Error> {
        if !atom(account, 15)
            || !atom(reference, 160)
            || icell_smpp::validate_message(m).is_err()
            || protocol_context.is_some_and(|v| v.is_empty() || v.len() > 512)
        {
            return Err(Error::Invalid);
        }
        let tx = db(self.client.transaction().await)?;
        db(tx
            .batch_execute("LOCK TABLE icell_smsc.messages IN SHARE ROW EXCLUSIVE MODE")
            .await)?;
        if let Some(row)=db(tx.query_opt("SELECT id,source,destination,data_coding,payload,protocol_context FROM icell_smsc.messages WHERE account=$1 AND client_ref=$2",&[&account,&reference]).await)?{
            if row.get::<_,String>(1)!=m.source||row.get::<_,String>(2)!=m.destination||row.get::<_,i16>(3)!=m.data_coding as i16||row.get::<_,Vec<u8>>(4)!=m.payload||row.get::<_,Option<Vec<u8>>>(5).as_deref()!=protocol_context{return Err(Error::Conflict);}
            let id=row.get(0);db(tx.commit().await)?;return Ok(id);
        }
        let count: i64 = db(tx
            .query_one(
                "SELECT count(*) FROM icell_smsc.messages WHERE state IN ('queued','leased')",
                &[],
            )
            .await)?
        .get(0);
        if count >= LIMIT {
            return Err(Error::Capacity);
        }
        let id=db(tx.query_one("INSERT INTO icell_smsc.messages(account,client_ref,source,destination,data_coding,payload,protocol_context) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id",
            &[&account,&reference,&m.source,&m.destination,&(m.data_coding as i16),&m.payload,&protocol_context]).await)?.get(0);
        db(tx.commit().await)?;
        Ok(id)
    }
    /// Atomically lease one ready row (or expired lease) with at most 3 attempts.
    /// Locks prevent simultaneous workers receiving the same active lease.
    pub async fn lease(&mut self, lease_seconds: i32) -> Result<Option<Lease>, Error> {
        if !(1..=60).contains(&lease_seconds) {
            return Err(Error::Invalid);
        }
        let mut entropy = [0u8; 16];
        getrandom::fill(&mut entropy).map_err(|_| Error::Entropy)?;
        let token: String = entropy.iter().map(|b| format!("{b:02x}")).collect();
        let tx = db(self.client.transaction().await)?;
        // Exhausted, expired final attempts become failed and receive one durable final receipt.
        db(tx.execute("WITH exhausted AS (UPDATE icell_smsc.messages SET state='failed',lease_until=NULL,last_outcome='failed' WHERE state='leased' AND lease_until<=clock_timestamp() AND attempts>=3 RETURNING id,attempts) INSERT INTO icell_smsc.receipts(message_id,final_state,attempts) SELECT id,'failed',attempts FROM exhausted ON CONFLICT DO NOTHING",&[]).await)?;
        let row=db(tx.query_opt("WITH picked AS (SELECT id FROM icell_smsc.messages WHERE attempts<3 AND ((state='queued' AND available_at<=clock_timestamp()) OR (state='leased' AND lease_until<=clock_timestamp())) ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1) UPDATE icell_smsc.messages m SET state='leased',attempts=m.attempts+1,lease_token=$1,lease_until=clock_timestamp()+$2::int*interval '1 second',last_outcome=NULL FROM picked WHERE m.id=picked.id RETURNING m.id,m.source,m.destination,m.data_coding,m.payload,m.attempts",
            &[&token,&lease_seconds]).await)?;
        db(tx.commit().await)?;
        Ok(row.map(|row| row_lease(row, token)))
    }
    /// Ack/retry/fail only the matching still-valid lease. Duplicate same
    /// outcome is safe until a new lease replaces token; conflicting ack fails.
    pub async fn finish(
        &mut self,
        id: i64,
        token: &str,
        outcome: Outcome,
        retry_seconds: i32,
    ) -> Result<State, Error> {
        if !atom(token, 32) || !(0..=60).contains(&retry_seconds) {
            return Err(Error::Invalid);
        }
        let tx = db(self.client.transaction().await)?;
        let row=db(tx.query_opt("SELECT state,lease_token,last_outcome,attempts,COALESCE(lease_until>clock_timestamp(),false) FROM icell_smsc.messages WHERE id=$1 FOR UPDATE",&[&id]).await)?.ok_or(Error::Stale)?;
        let current = state(&row.get::<_, String>(0))?;
        let stored: Option<String> = row.get(1);
        let previous: Option<String> = row.get(2);
        let attempts: i16 = row.get(3);
        let valid: bool = row.get(4);
        if stored.as_deref() != Some(token) {
            return Err(Error::Stale);
        }
        if current != State::Leased {
            if previous.as_deref() != Some(outcome.name()) {
                return Err(Error::Stale);
            }
            db(tx.commit().await)?;
            return Ok(current);
        }
        if !valid {
            return Err(Error::Stale);
        }
        let next = match outcome {
            Outcome::Delivered => "delivered",
            Outcome::Failed => "failed",
            Outcome::Retry if attempts >= 3 => "failed",
            Outcome::Retry => "queued",
        };
        db(tx.execute("UPDATE icell_smsc.messages SET state=$2,lease_until=NULL,last_outcome=$3,available_at=clock_timestamp()+$4::int*interval '1 second' WHERE id=$1",&[&id,&next,&outcome.name(),&retry_seconds]).await)?;
        if next != "queued" {
            db(tx.execute("INSERT INTO icell_smsc.receipts(message_id,final_state,attempts) VALUES($1,$2,$3) ON CONFLICT DO NOTHING",&[&id,&next,&attempts]).await)?;
        }
        db(tx.commit().await)?;
        state(next)
    }
    pub async fn receipt(&self, id: i64) -> Result<Option<Receipt>, Error> {
        let row = db(self
            .client
            .query_opt(
                "SELECT final_state,attempts FROM icell_smsc.receipts WHERE message_id=$1",
                &[&id],
            )
            .await)?;
        row.map(|r| {
            Ok(Receipt {
                state: state(&r.get::<_, String>(0))?,
                attempts: r.get::<_, i16>(1) as u16,
            })
        })
        .transpose()
    }
}
fn row_lease(row: Row, token: String) -> Lease {
    Lease {
        id: row.get(0),
        token,
        message: ShortMessage {
            source: row.get(1),
            destination: row.get(2),
            data_coding: row.get::<_, i16>(3) as u8,
            payload: row.get(4),
        },
        attempts: row.get::<_, i16>(5) as u16,
    }
}
impl SubmissionSink for Repository {
    async fn submit(
        &mut self,
        account: &str,
        session_reference: &str,
        sequence: u32,
        message: &ShortMessage,
    ) -> Result<String, icell_smpp::Error> {
        // Application-supplied trusted session reference scopes SMPP sequence.
        let reference = format!("{}:{}", session_reference, sequence);
        let id = self
            .enqueue(account, &reference, message)
            .await
            .map_err(|_| icell_smpp::Error::State)?;
        Ok(format!("sms-{id}"))
    }
}
