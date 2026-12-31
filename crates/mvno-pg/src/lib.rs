#![forbid(unsafe_code)]
//! Lab-only tenant registry and access-policy decision. Caller must authenticate
//! operator and tenant before constructing a trusted scope.
use icell_identity::{Plmn, Supi};
use tokio_postgres::{Client, Row};

pub const MIGRATION: &str = include_str!("../migrations/001_mvno.sql");

#[derive(Debug)]
pub enum Error {
    InvalidInput,
    Conflict,
    Denied,
    Database(tokio_postgres::Error),
    CorruptData,
}
impl From<tokio_postgres::Error> for Error {
    fn from(e: tokio_postgres::Error) -> Self {
        use tokio_postgres::error::SqlState;
        match e.code() {
            Some(code)
                if *code == SqlState::UNIQUE_VIOLATION
                    || *code == SqlState::EXCLUSION_VIOLATION =>
            {
                Self::Conflict
            }
            _ => Self::Database(e),
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "invalid lab tenant profile",
            Self::Conflict => "registry conflict",
            Self::Denied => "tenant access denied",
            Self::Database(_) => "registry database unavailable",
            Self::CorruptData => "invalid persisted registry data",
        })
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

fn slug(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.as_bytes()[0].is_ascii_lowercase()
        || (1..=32).contains(&s.len()) && s.as_bytes()[0].is_ascii_digit()
}
fn valid_slug(s: &str) -> bool {
    slug(s)
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TenantId(String);
impl TenantId {
    pub fn new(s: &str) -> Result<Self> {
        if !valid_slug(s) {
            return Err(Error::InvalidInput);
        }
        Ok(Self(s.into()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OperatorId(String);
impl OperatorId {
    pub fn new(s: &str) -> Result<Self> {
        if !valid_slug(s) {
            return Err(Error::InvalidInput);
        }
        Ok(Self(s.into()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Dnn(String);
impl Dnn {
    /// Conservative shared APN/DNN label subset. Canonical lowercase.
    pub fn new(s: &str) -> Result<Self> {
        if s.is_empty()
            || s.len() > 63
            || !s.split('.').all(|p| {
                let b = p.as_bytes();
                !b.is_empty()
                    && b[0].is_ascii_alphanumeric()
                    && b[b.len() - 1].is_ascii_alphanumeric()
                    && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
            })
        {
            return Err(Error::InvalidInput);
        }
        let lower = s.to_ascii_lowercase();
        if ["rac", "lac", "sgsn", "rnc"]
            .iter()
            .any(|p| lower.starts_with(p))
            || lower.split('.').next_back() == Some("gprs")
        {
            return Err(Error::InvalidInput);
        }
        Ok(Self(lower))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ChargingAccount(String);
impl ChargingAccount {
    fn for_binding(tenant: &TenantId, imsi: &Supi) -> Self {
        Self(format!("mvno:{}:{}", tenant.as_str(), imsi.imsi()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl std::fmt::Debug for ChargingAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChargingAccount([REDACTED])")
    }
}

/// Capability marker for an already authenticated and authorized control-plane
/// administrator; NOT authentication by itself. Never construct from a request.
pub struct RegistryAdmin(());
impl RegistryAdmin {
    pub fn from_trusted_control_plane() -> Self {
        Self(())
    }
}
/// Scope marker obtained from the caller's authenticated tenant context.
/// A PLMN, IMSI, header, or raw user-supplied tenant ID is not such a context.
#[derive(Debug, Clone)]
pub struct TrustedTenant(TenantId);
impl TrustedTenant {
    pub fn from_authenticated_tenant(tenant: TenantId) -> Self {
        Self(tenant)
    }
    pub fn tenant(&self) -> &TenantId {
        &self.0
    }
}
#[derive(Debug, Clone)]
pub struct TenantPolicy {
    pub tenant: TenantId,
    pub host: OperatorId,
    pub home_plmn: Plmn,
    pub imsi_prefix: String,
    pub allowed_serving: Vec<Plmn>,
    pub allowed_dnns: Vec<Dnn>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub tenant: TenantId,
    pub imsi: Supi,
    pub dnn: Dnn,
    pub charging_account: ChargingAccount,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedAccess {
    pub binding: Binding,
    pub home_plmn: Plmn,
    pub host_plmn: Plmn,
    pub serving_plmn: Plmn,
    pub roaming: bool,
}

fn lab_plmn(p: &Plmn) -> bool {
    matches!(p.mcc(), "001" | "999")
}
fn valid_imsi(s: &Supi) -> bool {
    s.imsi().len() == 15 && matches!(&s.imsi()[..3], "001" | "999")
}
fn distinct<T: Eq + std::hash::Hash>(v: &[T]) -> bool {
    v.iter().collect::<std::collections::HashSet<_>>().len() == v.len()
}
fn validate_policy(p: &TenantPolicy) -> Result<()> {
    let prefix = &p.imsi_prefix;
    if !lab_plmn(&p.home_plmn)
        || prefix.len() > 14
        || prefix.len() <= p.home_plmn.mcc().len() + p.home_plmn.mnc().len()
        || !prefix.bytes().all(|b| b.is_ascii_digit())
        || !prefix.starts_with(&format!("{}{}", p.home_plmn.mcc(), p.home_plmn.mnc()))
        || !(1..=64).contains(&p.allowed_serving.len())
        || !(1..=64).contains(&p.allowed_dnns.len())
        || !p.allowed_serving.iter().all(lab_plmn)
        || !p.allowed_serving.contains(&p.home_plmn)
        || !distinct(&p.allowed_serving)
        || !distinct(&p.allowed_dnns)
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}
fn binding_from_row(tenant: &TenantId, imsi: &Supi, row: &Row) -> Result<Binding> {
    let dnn = Dnn::new(row.try_get(0)?).map_err(|_| Error::CorruptData)?;
    let stored: &str = row.try_get(1)?;
    let account = ChargingAccount::for_binding(tenant, imsi);
    if stored != account.as_str() {
        return Err(Error::CorruptData);
    }
    Ok(Binding {
        tenant: tenant.clone(),
        imsi: imsi.clone(),
        dnn,
        charging_account: account,
    })
}
fn plmn_from_row(row: &Row, mcc: usize, mnc: usize) -> Result<Plmn> {
    Plmn::new(row.try_get(mcc)?, row.try_get(mnc)?).map_err(|_| Error::CorruptData)
}

pub struct PgRegistry {
    client: Client,
}
impl PgRegistry {
    pub fn new(client: Client) -> Self {
        Self { client }
    }
    pub async fn migrate(&mut self) -> Result<()> {
        let tx = self.client.transaction().await?;
        tx.query_one(
            "SELECT pg_catalog.pg_advisory_xact_lock(194831223::integer,0::integer)",
            &[],
        )
        .await?;
        tx.batch_execute(MIGRATION).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn register_operator(
        &mut self,
        _admin: &RegistryAdmin,
        id: OperatorId,
        plmn: Plmn,
    ) -> Result<()> {
        if !lab_plmn(&plmn) {
            return Err(Error::InvalidInput);
        }
        self.client
            .execute(
                "INSERT INTO icell_mvno.operator(operator_id,mcc,mnc) VALUES($1,$2,$3)",
                &[&id.as_str(), &plmn.mcc(), &plmn.mnc()],
            )
            .await?;
        Ok(())
    }
    pub async fn register_tenant(
        &mut self,
        _admin: &RegistryAdmin,
        policy: TenantPolicy,
    ) -> Result<()> {
        validate_policy(&policy)?;
        let tx = self.client.transaction().await?;
        let host = tx
            .query_opt(
                "SELECT mcc,mnc FROM icell_mvno.operator WHERE operator_id=$1 FOR SHARE",
                &[&policy.host.as_str()],
            )
            .await?
            .ok_or(Error::Denied)?;
        let host = plmn_from_row(&host, 0, 1)?;
        if !policy.allowed_serving.contains(&host) {
            return Err(Error::InvalidInput);
        }
        tx.execute("INSERT INTO icell_mvno.tenant(tenant_id,host_operator,home_mcc,home_mnc,imsi_prefix) VALUES($1,$2,$3,$4,$5)",
            &[&policy.tenant.as_str(),&policy.host.as_str(),&policy.home_plmn.mcc(),&policy.home_plmn.mnc(),&policy.imsi_prefix]).await?;
        for p in &policy.allowed_serving {
            tx.execute(
                "INSERT INTO icell_mvno.serving_plmn(tenant_id,mcc,mnc) VALUES($1,$2,$3)",
                &[&policy.tenant.as_str(), &p.mcc(), &p.mnc()],
            )
            .await?;
        }
        for d in &policy.allowed_dnns {
            tx.execute(
                "INSERT INTO icell_mvno.data_network(tenant_id,dnn) VALUES($1,$2)",
                &[&policy.tenant.as_str(), &d.as_str()],
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
    /// One binding per subscriber; no tenant ID can be selected by the payload.
    /// A failed scope/prefix/DNN check returns generic Denied without revealing
    /// whether another tenant already owns this IMSI.
    pub async fn bind_subscriber(
        &mut self,
        scope: &TrustedTenant,
        imsi: &Supi,
        dnn: &Dnn,
    ) -> Result<Binding> {
        if !valid_imsi(imsi) {
            return Err(Error::InvalidInput);
        }
        let tenant = scope.tenant();
        let row = self
            .client
            .query_opt(
                "INSERT INTO icell_mvno.subscriber(tenant_id,imsi,imsi_prefix,dnn)
             SELECT t.tenant_id,$2,t.imsi_prefix,n.dnn FROM icell_mvno.tenant t
             JOIN icell_mvno.data_network n ON n.tenant_id=t.tenant_id
             WHERE t.tenant_id=$1 AND n.dnn=$3 AND left($2,length(t.imsi_prefix))=t.imsi_prefix
             RETURNING dnn,charging_account",
                &[&tenant.as_str(), &imsi.imsi(), &dnn.as_str()],
            )
            .await?
            .ok_or(Error::Denied)?;
        binding_from_row(tenant, imsi, &row)
    }
    pub async fn lookup(&self, scope: &TrustedTenant, imsi: &Supi) -> Result<Option<Binding>> {
        if !valid_imsi(imsi) {
            return Err(Error::InvalidInput);
        }
        let tenant = scope.tenant();
        self.client.query_opt("SELECT dnn,charging_account FROM icell_mvno.subscriber WHERE tenant_id=$1 AND imsi=$2",
            &[&tenant.as_str(),&imsi.imsi()]).await?.as_ref().map(|row|binding_from_row(tenant,imsi,row)).transpose()
    }
    /// Check the subscriber, exact provisioned APN/DNN and allowed serving PLMN
    /// in a single tenant-scoped database query. No roaming traffic is emitted.
    pub async fn authorize(
        &self,
        scope: &TrustedTenant,
        imsi: &Supi,
        serving: &Plmn,
        dnn: &Dnn,
    ) -> Result<AuthorizedAccess> {
        if !valid_imsi(imsi) || !lab_plmn(serving) {
            return Err(Error::InvalidInput);
        }
        let tenant = scope.tenant();
        let r = self
            .client
            .query_opt(
                "SELECT s.dnn,s.charging_account,t.home_mcc,t.home_mnc,o.mcc,o.mnc
             FROM icell_mvno.subscriber s
             JOIN icell_mvno.tenant t ON s.tenant_id=t.tenant_id
             JOIN icell_mvno.operator o ON t.host_operator=o.operator_id
             JOIN icell_mvno.serving_plmn p ON p.tenant_id=t.tenant_id
             WHERE s.tenant_id=$1 AND s.imsi=$2 AND s.dnn=$3 AND p.mcc=$4 AND p.mnc=$5",
                &[
                    &tenant.as_str(),
                    &imsi.imsi(),
                    &dnn.as_str(),
                    &serving.mcc(),
                    &serving.mnc(),
                ],
            )
            .await?
            .ok_or(Error::Denied)?;
        let home_plmn = plmn_from_row(&r, 2, 3)?;
        let host_plmn = plmn_from_row(&r, 4, 5)?;
        Ok(AuthorizedAccess {
            binding: binding_from_row(tenant, imsi, &r)?,
            roaming: home_plmn != *serving,
            home_plmn,
            host_plmn,
            serving_plmn: serving.clone(),
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_ids_and_dnn() {
        for i in ["", "a:b", "A", "-a", "a b", "a/", "a'"] {
            assert!(TenantId::new(i).is_err());
        }
        assert!(TenantId::new("mvno-one_2").is_ok());
        assert_eq!(Dnn::new("Data.Example").unwrap().as_str(), "data.example");
        for name in ["", "1..2", "-a", "a_", "test.", "racname", "foo.gprs"] {
            assert!(Dnn::new(name).is_err());
        }
    }
    #[test]
    fn redacted_namespace() {
        let t = TenantId::new("a").unwrap();
        let i = Supi::from_imsi("001011000000000").unwrap();
        let account = ChargingAccount::for_binding(&t, &i);
        assert_eq!(account.as_str(), "mvno:a:001011000000000");
        assert!(!format!("{account:?}").contains(i.imsi()));
    }
}
