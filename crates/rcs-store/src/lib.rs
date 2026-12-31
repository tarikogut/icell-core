//! Durable local application ledger for explicitly authorized CPIM/IMDN.
//! No automatic carrier delivery, retransmission queue, or GSMA claim.
use icell_msrp::imdn::{Content, Envelope, Status};
use tokio_postgres::Client;
const MIGRATION: &str = include_str!("../migrations/001_imdn.sql");
const LIMIT: i64 = 4096;
#[derive(Debug)]
pub enum Error {
    Database,
    Invalid,
    Policy,
    Conflict,
    Missing,
    Capacity,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    Pending,
    Delivered,
    Failed,
}
fn status(s: &str) -> Result<Delivery, Error> {
    match s {
        "pending" => Ok(Delivery::Pending),
        "delivered" => Ok(Delivery::Delivered),
        "failed" => Ok(Delivery::Failed),
        _ => Err(Error::Database),
    }
}
fn db<T>(r: Result<T, tokio_postgres::Error>) -> Result<T, Error> {
    r.map_err(|_| Error::Database)
}
fn session(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic())
}
pub struct Ledger {
    client: Client,
}
impl Ledger {
    pub fn new(client: Client) -> Self {
        Self { client }
    }
    pub async fn migrate(&self) -> Result<(), Error> {
        db(self.client.batch_execute(MIGRATION).await)
    }
    /// Persist a user-authorized application submission before transport.
    /// Scope the ID to a trusted SIP dialogue identifier and exact participants.
    /// Same ID+content is idempotent; same ID with changed content fails.
    pub async fn record_message(
        &mut self,
        session_id: &str,
        e: &Envelope,
    ) -> Result<Delivery, Error> {
        if !session(session_id) || e.encode().is_err() {
            return Err(Error::Invalid);
        }
        let Content::Text {
            message_id,
            datetime,
            text,
        } = &e.content
        else {
            return Err(Error::Invalid);
        };
        let tx = db(self.client.transaction().await)?;
        db(tx
            .batch_execute("LOCK TABLE icell_rcs.messages IN SHARE ROW EXCLUSIVE MODE")
            .await)?;
        if let Some(row)=db(tx.query_opt("SELECT sender,recipient,sent_datetime,text_body,status FROM icell_rcs.messages WHERE session_id=$1 AND message_id=$2",&[&session_id,&message_id]).await)?{
            if row.get::<_,String>(0)!=e.from||row.get::<_,String>(1)!=e.to||row.get::<_,String>(2)!=*datetime||row.get::<_,String>(3)!=*text{return Err(Error::Conflict);}
            let s=status(&row.get::<_,String>(4))?;db(tx.commit().await)?;return Ok(s);
        }
        let n: i64 = db(tx
            .query_one(
                "SELECT count(*) FROM icell_rcs.messages WHERE status='pending'",
                &[],
            )
            .await)?
        .get(0);
        if n >= LIMIT {
            return Err(Error::Capacity);
        }
        db(tx.execute("INSERT INTO icell_rcs.messages(session_id,message_id,sender,recipient,sent_datetime,text_body) VALUES($1,$2,$3,$4,$5,$6)",
            &[&session_id,&message_id,&e.from,&e.to,&datetime,&text]).await)?;
        db(tx.commit().await)?;
        Ok(Delivery::Pending)
    }
    /// A separately verified recipient IMDN (not MSRP 200) changes status.
    /// Caller binds this envelope to the authenticated session and checks peer.
    /// Same terminal receipt is idempotent; duplicate or conflicting receipt
    /// IDs, reversed identities or unknown original message are rejected.
    pub async fn record_report(
        &mut self,
        session_id: &str,
        e: &Envelope,
    ) -> Result<Delivery, Error> {
        if !session(session_id) || e.encode().is_err() {
            return Err(Error::Invalid);
        }
        let Content::Report {
            receipt_id,
            original_id,
            datetime,
            status: outcome,
        } = &e.content
        else {
            return Err(Error::Invalid);
        };
        let next = match outcome {
            Status::Delivered => "delivered",
            Status::Failed => "failed",
        };
        let tx = db(self.client.transaction().await)?;
        let row=db(tx.query_opt("SELECT sender,recipient,status,receipt_id,receipt_datetime FROM icell_rcs.messages WHERE session_id=$1 AND message_id=$2 FOR UPDATE",&[&session_id,&original_id]).await)?.ok_or(Error::Missing)?;
        if row.get::<_, String>(0) != e.to || row.get::<_, String>(1) != e.from {
            return Err(Error::Policy);
        }
        let current = row.get::<_, String>(2);
        if current != "pending" {
            if current != next
                || row.get::<_, Option<String>>(3).as_deref() != Some(receipt_id)
                || row.get::<_, Option<String>>(4).as_deref() != Some(datetime)
            {
                return Err(Error::Conflict);
            }
            db(tx.commit().await)?;
            return status(next);
        }
        let update=tx.execute("UPDATE icell_rcs.messages SET status=$3,receipt_id=$4,receipt_datetime=$5 WHERE session_id=$1 AND message_id=$2",&[&session_id,&original_id,&next,&receipt_id,&datetime]).await;
        if let Err(ref error) = update {
            if error
                .code()
                .is_some_and(|x| *x == tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
            {
                return Err(Error::Conflict);
            }
        }
        db(update)?;
        db(tx.commit().await)?;
        status(next)
    }
    pub async fn delivery(&self, session_id: &str, id: &str) -> Result<Option<Delivery>, Error> {
        let row = db(self
            .client
            .query_opt(
                "SELECT status FROM icell_rcs.messages WHERE session_id=$1 AND message_id=$2",
                &[&session_id, &id],
            )
            .await)?;
        row.map(|r| status(&r.get::<_, String>(0))).transpose()
    }
}
