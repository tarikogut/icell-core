#![forbid(unsafe_code)]
//! Bounded commercial repository. Trusted callers supply an authenticated
//! tenant and role, never user-supplied tenant IDs. No network activation or
//! real-money settlement is implied by these offline records.
use icell_mvno_pg::TenantId;
use tokio_postgres::{Client, GenericClient};
pub const MIGRATION: &str = include_str!("../migrations/001_bss.sql");
#[derive(Debug)]
pub enum Error {
    Denied,
    Invalid,
    Conflict,
    Missing,
    Db(tokio_postgres::Error),
}
impl From<tokio_postgres::Error> for Error {
    fn from(e: tokio_postgres::Error) -> Self {
        match e.code() {
            Some(code)
                if *code == tokio_postgres::error::SqlState::UNIQUE_VIOLATION
                    || *code == tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION =>
            {
                Self::Conflict
            }
            _ => Self::Db(e),
        }
    }
}
type Result<T> = std::result::Result<T, Error>;
#[derive(Clone, Debug)]
pub enum Role {
    Operator,
    Reseller(String),
    Retail(String),
    CallCenter,
}
#[derive(Clone, Debug)]
pub struct Scope {
    tenant: TenantId,
    role: Role,
}
impl Scope {
    pub fn from_authenticated(tenant: TenantId, role: Role) -> Result<Self> {
        if matches!(&role,Role::Reseller(id)|Role::Retail(id) if !slug(id)) {
            return Err(Error::Invalid);
        }
        Ok(Self { tenant, role })
    }
    fn tenant(&self) -> &str {
        self.tenant.as_str()
    }
    fn operator(&self) -> Result<()> {
        if matches!(self.role, Role::Operator) {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }
}
fn slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
}
fn digits(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}
fn currency(s: &str) -> bool {
    s.len() == 3 && s.bytes().all(|b| b.is_ascii_uppercase())
}
fn kind(s: &str) -> bool {
    matches!(s, "retail" | "reseller" | "vendor" | "wholesale")
}
fn service(s: &str) -> bool {
    matches!(s, "voice" | "sms")
}
fn ids(ids: &[&str]) -> Result<()> {
    if ids.iter().all(|x| slug(x)) {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}
async fn party_kind<C: GenericClient>(db: &C, tenant: &str, id: &str, want: &str) -> Result<()> {
    if db
        .query_opt(
            "SELECT 1 FROM icell_bss.party WHERE tenant=$1 AND id=$2 AND kind=$3",
            &[&tenant, &id, &want],
        )
        .await?
        .is_some()
    {
        Ok(())
    } else {
        Err(Error::Denied)
    }
}
async fn customer_allowed<C: GenericClient>(db: &C, scope: &Scope, id: &str) -> Result<()> {
    ids(&[id])?;
    let row = db
        .query_opt(
            "SELECT kind,parent FROM icell_bss.party WHERE tenant=$1 AND id=$2",
            &[&scope.tenant(), &id],
        )
        .await?
        .ok_or(Error::Denied)?;
    let kind: String = row.get(0);
    let parent: Option<String> = row.get(1);
    if !matches!(kind.as_str(), "retail" | "wholesale") {
        return Err(Error::Denied);
    }
    match &scope.role {
        Role::Operator | Role::CallCenter => Ok(()),
        Role::Reseller(r) if parent.as_deref() == Some(r.as_str()) => Ok(()),
        Role::Retail(r) if kind == "retail" && r == id => Ok(()),
        _ => Err(Error::Denied),
    }
}
async fn charging_account<C: GenericClient>(
    db: &C,
    s: &Scope,
    customer: &str,
    iccid: &str,
) -> Result<String> {
    customer_allowed(db, s, customer).await?;
    if !digits(iccid, 19, 20) {
        return Err(Error::Invalid);
    }
    let row=db.query_opt("SELECT m.charging_account FROM icell_bss.sim s JOIN icell_mvno.subscriber m ON s.tenant=m.tenant_id AND s.imsi=m.imsi WHERE s.tenant=$1 AND s.holder=$2 AND s.iccid=$3",&[&s.tenant(),&customer,&iccid]).await?.ok_or(Error::Denied)?;
    Ok(row.get(0))
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreditBalance {
    pub available: u64,
    pub reserved: u64,
    pub debited: u64,
}
pub struct Bss {
    db: Client,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inventory {
    pub iccid: String,
    pub msisdn: String,
    pub assigned: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rated {
    pub cost: i64,
    pub charge: i64,
    pub currency: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invoice {
    pub total: i64,
    pub items: i32,
    pub currency: String,
}
impl Bss {
    pub fn new(db: Client) -> Self {
        Self { db }
    }
    pub async fn migrate(&self) -> Result<()> {
        self.db.batch_execute(icell_mvno_pg::MIGRATION).await?;
        self.db.batch_execute(icell_charging_pg::MIGRATION).await?;
        self.db.batch_execute(MIGRATION).await?;
        Ok(())
    }
    pub async fn party(
        &self,
        s: &Scope,
        id: &str,
        k: &str,
        parent: Option<&str>,
        label: &str,
    ) -> Result<()> {
        ids(&[id])?;
        if !kind(k) || label.is_empty() || label.len() > 128 || label.chars().any(char::is_control)
        {
            return Err(Error::Invalid);
        }
        match &s.role {
            Role::Operator => {}
            Role::Reseller(r) if k == "retail" && parent == Some(r) => {}
            _ => return Err(Error::Denied),
        }
        if let Some(parent) = parent {
            if k != "retail" {
                return Err(Error::Invalid);
            }
            party_kind(&self.db, s.tenant(), parent, "reseller").await?;
        }
        self.db
            .execute(
                "INSERT INTO icell_bss.party(tenant,id,kind,parent,label) VALUES($1,$2,$3,$4,$5)",
                &[&s.tenant(), &id, &k, &parent, &label],
            )
            .await?;
        Ok(())
    }
    pub async fn stock(&self, s: &Scope, iccid: &str, imsi: &str, msisdn: &str) -> Result<()> {
        s.operator()?;
        if !digits(iccid, 19, 20) || !digits(imsi, 15, 15) || !digits(msisdn, 7, 15) {
            return Err(Error::Invalid);
        }
        self.db
            .execute(
                "INSERT INTO icell_bss.sim(tenant,iccid,imsi,msisdn) VALUES($1,$2,$3,$4)",
                &[&s.tenant(), &iccid, &imsi, &msisdn],
            )
            .await?;
        Ok(())
    }
    pub async fn assign(
        &mut self,
        s: &Scope,
        order: &str,
        customer: &str,
        iccid: &str,
    ) -> Result<()> {
        ids(&[order, customer])?;
        if !digits(iccid, 19, 20) {
            return Err(Error::Invalid);
        }
        if !matches!(s.role, Role::Operator | Role::Reseller(_)) {
            return Err(Error::Denied);
        }
        let tx = self.db.transaction().await?;
        customer_allowed(&tx, s, customer).await?;
        party_kind(&tx, s.tenant(), customer, "retail").await?;
        let tenant = s.tenant();
        tx.execute("INSERT INTO icell_bss.service_order(tenant,id,customer,sim,operation,state) VALUES($1,$2,$3,$4,'assign','pending') ON CONFLICT DO NOTHING",&[&tenant,&order,&customer,&iccid]).await?;
        let row=tx.query_one("SELECT customer,sim,state FROM icell_bss.service_order WHERE tenant=$1 AND id=$2 FOR UPDATE",&[&tenant,&order]).await?;
        if row.get::<_, String>(0) != customer || row.get::<_, String>(1) != iccid {
            return Err(Error::Conflict);
        }
        if row.get::<_, String>(2) == "completed" {
            tx.commit().await?;
            return Ok(());
        }
        if tx.execute("UPDATE icell_bss.sim SET holder=$3 WHERE tenant=$1 AND iccid=$2 AND holder IS NULL",&[&tenant,&iccid,&customer]).await?!=1{return Err(Error::Conflict);}
        tx.execute(
            "UPDATE icell_bss.service_order SET state='completed' WHERE tenant=$1 AND id=$2",
            &[&tenant, &order],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn customer_inventory(&self, s: &Scope, customer: &str) -> Result<Vec<Inventory>> {
        customer_allowed(&self.db, s, customer).await?;
        let rows=self.db.query("SELECT iccid,msisdn,holder IS NOT NULL FROM icell_bss.sim WHERE tenant=$1 AND holder=$2 ORDER BY iccid LIMIT 256",&[&s.tenant(),&customer]).await?;
        Ok(rows
            .into_iter()
            .map(|r| Inventory {
                iccid: r.get(0),
                msisdn: r.get(1),
                assigned: r.get(2),
            })
            .collect())
    }
    /// Read the tenant's assigned SIM charging identity, never a caller-supplied account.
    pub async fn balance(&self, s: &Scope, customer: &str, iccid: &str) -> Result<CreditBalance> {
        let account = charging_account(&self.db, s, customer, iccid).await?;
        let r=self.db.query_opt("SELECT available::text,reserved::text,debited::text FROM icell_charging.account WHERE subscriber=$1",&[&account]).await?.ok_or(Error::Missing)?;
        let parse = |i: usize| {
            r.get::<_, String>(i)
                .parse::<u64>()
                .map_err(|_| Error::Invalid)
        };
        Ok(CreditBalance {
            available: parse(0)?,
            reserved: parse(1)?,
            debited: parse(2)?,
        })
    }
    /// Explicit synthetic credit adjustment by an authenticated tenant operator.
    /// No collection, payment card, monetary deposit or actual funds transfer.
    pub async fn topup(
        &mut self,
        s: &Scope,
        id: &str,
        customer: &str,
        iccid: &str,
        amount: i64,
    ) -> Result<u64> {
        s.operator()?;
        ids(&[id])?;
        if amount <= 0 {
            return Err(Error::Invalid);
        }
        let tx = self.db.transaction().await?;
        let account = charging_account(&tx, s, customer, iccid).await?;
        let tenant = s.tenant();
        tx.query_one(
            "SELECT tenant_id FROM icell_mvno.tenant WHERE tenant_id=$1 FOR UPDATE",
            &[&tenant],
        )
        .await?;
        if let Some(row)=tx.query_opt("SELECT customer,iccid,account,amount,available_after::text FROM icell_bss.topup WHERE tenant=$1 AND id=$2",&[&tenant,&id]).await?{
            if row.get::<_,String>(0)!=customer||row.get::<_,String>(1)!=iccid||row.get::<_,String>(2)!=account||row.get::<_,i64>(3)!=amount{return Err(Error::Conflict);}
            let after=row.get::<_,String>(4).parse().map_err(|_|Error::Invalid)?;tx.commit().await?;return Ok(after);
        }
        let r=tx.query_opt("UPDATE icell_charging.account SET available=available+$2::bigint WHERE subscriber=$1 AND available+reserved+debited+$2::bigint<=18446744073709551615 RETURNING available::text",&[&account,&amount]).await?.ok_or(Error::Missing)?;
        let after: String = r.get(0);
        let result = after.parse().map_err(|_| Error::Invalid)?;
        tx.execute("INSERT INTO icell_bss.topup(tenant,id,customer,iccid,account,amount,available_after) VALUES($1,$2,$3,$4,$5,$6,$7::text::numeric)",&[&tenant,&id,&customer,&iccid,&account,&amount,&after]).await?;
        tx.commit().await?;
        Ok(result)
    }
    pub async fn rate(
        &self,
        s: &Scope,
        vendor: &str,
        svc: &str,
        prefix: &str,
        version: i32,
        buy: i64,
        sell: i64,
        cur: &str,
    ) -> Result<()> {
        s.operator()?;
        ids(&[vendor])?;
        if !service(svc)
            || !digits(prefix, 1, 15)
            || version <= 0
            || buy < 0
            || sell < 0
            || !currency(cur)
        {
            return Err(Error::Invalid);
        }
        party_kind(&self.db, s.tenant(), vendor, "vendor").await?;
        self.db.execute("INSERT INTO icell_bss.rate(tenant,vendor,service,prefix,version,buy,sell,currency) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",&[&s.tenant(),&vendor,&svc,&prefix,&version,&buy,&sell,&cur]).await?;
        Ok(())
    }
    pub async fn rate_cdr(
        &mut self,
        s: &Scope,
        id: &str,
        customer: &str,
        vendor: &str,
        svc: &str,
        dst: &str,
        units: i64,
        cur: &str,
    ) -> Result<Rated> {
        s.operator()?;
        ids(&[id, customer, vendor])?;
        if !service(svc) || !digits(dst, 1, 15) || units <= 0 || !currency(cur) {
            return Err(Error::Invalid);
        }
        let tx = self.db.transaction().await?;
        customer_allowed(&tx, s, customer).await?;
        party_kind(&tx, s.tenant(), vendor, "vendor").await?;
        let tenant = s.tenant();
        // Per-tenant row lock serializes rating/invoicing from independent DB clients.
        tx.query_one(
            "SELECT tenant_id FROM icell_mvno.tenant WHERE tenant_id=$1 FOR UPDATE",
            &[&tenant],
        )
        .await?;
        if let Some(r)=tx.query_opt("SELECT customer,vendor,service,destination,units,currency,cost,charge FROM icell_bss.cdr WHERE tenant=$1 AND id=$2",&[&tenant,&id]).await?{
            if r.get::<_,String>(0)!=customer||r.get::<_,String>(1)!=vendor||r.get::<_,String>(2)!=svc||r.get::<_,String>(3)!=dst||r.get::<_,i64>(4)!=units||r.get::<_,String>(5)!=cur{return Err(Error::Conflict);}
            let result=Rated{currency:cur.into(),cost:r.get(6),charge:r.get(7)};tx.commit().await?;return Ok(result)
        }
        let r=tx.query_opt("SELECT prefix,version,buy,sell FROM icell_bss.rate WHERE tenant=$1 AND vendor=$2 AND service=$3 AND currency=$4 AND left($5,length(prefix))=prefix ORDER BY length(prefix) DESC,version DESC LIMIT 1",&[&tenant,&vendor,&svc,&cur,&dst]).await?.ok_or(Error::Missing)?;
        let prefix: String = r.get(0);
        let version: i32 = r.get(1);
        let cost = r
            .get::<_, i64>(2)
            .checked_mul(units)
            .ok_or(Error::Invalid)?;
        let charge = r
            .get::<_, i64>(3)
            .checked_mul(units)
            .ok_or(Error::Invalid)?;
        tx.execute("INSERT INTO icell_bss.cdr(tenant,id,customer,vendor,service,destination,units,currency,rate_prefix,rate_version,cost,charge) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",&[&tenant,&id,&customer,&vendor,&svc,&dst,&units,&cur,&prefix,&version,&cost,&charge]).await?;
        tx.execute("INSERT INTO icell_bss.settlement(tenant,vendor,cdr,currency,amount) VALUES($1,$2,$3,$4,$5)",&[&tenant,&vendor,&id,&cur,&cost]).await?;
        tx.commit().await?;
        Ok(Rated {
            cost,
            charge,
            currency: cur.into(),
        })
    }
    pub async fn invoice(
        &mut self,
        s: &Scope,
        id: &str,
        customer: &str,
        cur: &str,
    ) -> Result<Invoice> {
        s.operator()?;
        ids(&[id, customer])?;
        if !currency(cur) {
            return Err(Error::Invalid);
        }
        let tx = self.db.transaction().await?;
        customer_allowed(&tx, s, customer).await?;
        let tenant = s.tenant();
        tx.query_one(
            "SELECT tenant_id FROM icell_mvno.tenant WHERE tenant_id=$1 FOR UPDATE",
            &[&tenant],
        )
        .await?;
        if let Some(r)=tx.query_opt("SELECT customer,currency,total,items FROM icell_bss.invoice WHERE tenant=$1 AND id=$2",&[&tenant,&id]).await?{
            if r.get::<_,String>(0)!=customer||r.get::<_,String>(1)!=cur{return Err(Error::Conflict);}let result=Invoice{currency:cur.into(),total:r.get(2),items:r.get(3)};tx.commit().await?;return Ok(result)
        }
        let r=tx.query_one("SELECT COALESCE(SUM(charge),0)::bigint,COUNT(*)::integer FROM icell_bss.cdr WHERE tenant=$1 AND customer=$2 AND currency=$3 AND invoice IS NULL",&[&tenant,&customer,&cur]).await?;
        let total: i64 = r.get(0);
        let items: i32 = r.get(1);
        if items == 0 {
            return Err(Error::Missing);
        }
        tx.execute("INSERT INTO icell_bss.invoice(tenant,id,customer,currency,total,items) VALUES($1,$2,$3,$4,$5,$6)",&[&tenant,&id,&customer,&cur,&total,&items]).await?;
        if tx.execute("UPDATE icell_bss.cdr SET invoice=$4 WHERE tenant=$1 AND customer=$2 AND currency=$3 AND invoice IS NULL",&[&tenant,&customer,&cur,&id]).await?!=items as u64{return Err(Error::Conflict);}
        tx.commit().await?;
        Ok(Invoice {
            total,
            items,
            currency: cur.into(),
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn input_validation() {
        assert!(slug("retail-1"));
        assert!(!slug("bad/party"));
        assert!(currency("TRY"));
        assert!(!currency("try"));
        assert!(digits("90555", 1, 15));
        assert!(!digits("+90555", 1, 15));
    }
}

pub mod http;
