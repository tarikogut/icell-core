#![forbid(unsafe_code)]
//! Synthetic-only PostgreSQL subscriber repository. Caller authenticates and
//! authorizes network peers and manages transport/TLS; this module sends no I/O
//! except SQL via the supplied client. No production secrets or user data.
use icell_aka::{autn, milenage};
use icell_eps_security::{derive_kasme, encode_plmn};
use std::sync::Arc;
use tokio_postgres::{error::SqlState, Client, Row};
use zeroize::{Zeroize, Zeroizing};

pub const SQN_LIMIT: u64 = 1 << 48; // one beyond the largest representable SQN
pub const MIGRATION: &str = include_str!("../migrations/001_subscribers.sql");
const PROFILE_COLUMNS:&str="imsi, apn, ambr_up, ambr_down, ims_private_identity, ims_public_identity, ims_enabled, serving_mme, scscf";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    UnknownOrUnauthorized,
    Duplicate,
    Database,
    Random,
    Data,
    Crypto,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
fn db_error(e: tokio_postgres::Error) -> Error {
    if e.code() == Some(&SqlState::UNIQUE_VIOLATION) {
        Error::Duplicate
    } else {
        Error::Database
    }
}

/// Synthetic IMSI + service profile. No K/OPc/SQN is exposed by lookup.
pub struct SubscriberProfile {
    pub imsi: String,
    pub apn: String,
    pub ambr_up: u64,
    pub ambr_down: u64,
    pub ims_private_identity: String,
    pub ims_public_identity: String,
    pub ims_enabled: bool,
    pub serving_mme: Option<String>,
    pub scscf: Option<String>,
}
/// Provisioning input; K/OPc are best-effort zeroized on drop. Insert never
/// overwrites an existing IMSI (would risk SQN/key reset).
pub struct SyntheticSubscriber {
    pub imsi: String,
    pub k: [u8; 16],
    pub opc: [u8; 16],
    pub initial_sqn: u64,
    pub allowed_plmns: Vec<String>,
    pub apn: String,
    pub ambr_up: u64,
    pub ambr_down: u64,
    pub ims_private_identity: String,
    pub ims_public_identity: String,
    pub ims_enabled: bool,
}
impl Drop for SyntheticSubscriber {
    fn drop(&mut self) {
        self.k.zeroize();
        self.opc.zeroize();
    }
}
/// EPS AV TS 33.401 §6.1.2. CK/IK never leave HSS in the EPS flow.
pub struct EpsVector {
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub xres: [u8; 8],
    pub kasme: [u8; 32],
}
impl Drop for EpsVector {
    fn drop(&mut self) {
        self.xres.zeroize();
        self.kasme.zeroize();
    }
}
/// IMS AV TS 33.203 §6.1; separate non-EPS AMF, one-use vectors.
pub struct ImsVector {
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub xres: [u8; 8],
    pub ck: [u8; 16],
    pub ik: [u8; 16],
}
impl Drop for ImsVector {
    fn drop(&mut self) {
        self.xres.zeroize();
        self.ck.zeroize();
        self.ik.zeroize();
    }
}

fn valid_imsi(imsi: &str) -> bool {
    (6..=15).contains(&imsi.len())
        && imsi.bytes().all(|b| b.is_ascii_digit())
        && (imsi.starts_with("001") || imsi.starts_with("999"))
}
fn plmn(mcc: &str, mnc: &str) -> Result<String, Error> {
    if !matches!(mcc, "001" | "999") || encode_plmn(mcc, mnc).is_err() {
        return Err(Error::InvalidInput);
    }
    Ok(format!("{mcc}{mnc}"))
}
fn valid_plmn_id(p: &str) -> bool {
    (5..=6).contains(&p.len()) && p.is_ascii() && plmn(&p[..3], &p[3..]).is_ok()
}
fn dns_name(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
fn valid_identity(private: &str, public: &str) -> bool {
    fn nai(s: &str) -> bool {
        let Some((local, realm)) = s.split_once('@') else {
            return false;
        };
        !local.is_empty()
            && local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
            && dns_name(realm, 253)
    }
    private.len() <= 255
        && public.len() <= 255
        && nai(private)
        && public.strip_prefix("sip:").is_some_and(nai)
}
fn validate_sub(s: &SyntheticSubscriber) -> Result<(), Error> {
    if !valid_imsi(&s.imsi)
        || s.initial_sqn >= SQN_LIMIT
        || s.allowed_plmns.is_empty()
        || s.allowed_plmns.len() > 32
        || !s.allowed_plmns.iter().all(|p| valid_plmn_id(p))
        || !dns_name(&s.apn, 100)
        || s.ambr_up == 0
        || s.ambr_down == 0
        || s.ambr_up > i64::MAX as u64
        || s.ambr_down > i64::MAX as u64
        || !valid_identity(&s.ims_private_identity, &s.ims_public_identity)
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}
fn profile(row: Row) -> Result<SubscriberProfile, Error> {
    let up: i64 = row.try_get("ambr_up").map_err(|_| Error::Data)?;
    let down: i64 = row.try_get("ambr_down").map_err(|_| Error::Data)?;
    Ok(SubscriberProfile {
        imsi: row.try_get("imsi").map_err(|_| Error::Data)?,
        apn: row.try_get("apn").map_err(|_| Error::Data)?,
        ambr_up: u64::try_from(up).map_err(|_| Error::Data)?,
        ambr_down: u64::try_from(down).map_err(|_| Error::Data)?,
        ims_private_identity: row
            .try_get("ims_private_identity")
            .map_err(|_| Error::Data)?,
        ims_public_identity: row
            .try_get("ims_public_identity")
            .map_err(|_| Error::Data)?,
        ims_enabled: row.try_get("ims_enabled").map_err(|_| Error::Data)?,
        serving_mme: row.try_get("serving_mme").map_err(|_| Error::Data)?,
        scscf: row.try_get("scscf").map_err(|_| Error::Data)?,
    })
}
struct Material {
    key: Zeroizing<[u8; 16]>,
    opc: Zeroizing<[u8; 16]>,
    sqn: [u8; 6],
}
fn material(row: Row) -> Result<Material, Error> {
    let k: Zeroizing<Vec<u8>> = Zeroizing::new(row.try_get("k").map_err(|_| Error::Data)?);
    let opc: Zeroizing<Vec<u8>> = Zeroizing::new(row.try_get("opc").map_err(|_| Error::Data)?);
    let sqn: i64 = row.try_get("allocated_sqn").map_err(|_| Error::Data)?;
    if sqn < 0 || sqn as u64 >= SQN_LIMIT {
        return Err(Error::Data);
    }
    Ok(Material {
        key: Zeroizing::new(k.as_slice().try_into().map_err(|_| Error::Data)?),
        opc: Zeroizing::new(opc.as_slice().try_into().map_err(|_| Error::Data)?),
        sqn: (sqn as u64).to_be_bytes()[2..]
            .try_into()
            .expect("fixed slice"),
    })
}
fn fresh_rand() -> Result<[u8; 16], Error> {
    let mut rand = [0; 16];
    getrandom::getrandom(&mut rand).map_err(|_| Error::Random)?;
    Ok(rand)
}
fn eps_vector(m: &Material, rand: [u8; 16], mcc: &str, mnc: &str) -> Result<EpsVector, Error> {
    // TS 33.401 §6.1.1/2: AMF separation bit is the leading bit.
    let amf = [0x80, 0x00];
    let v = milenage(&m.key, &m.opc, &rand, &m.sqn, &amf);
    let token = autn(&m.sqn, &amf, &v);
    let sqnak = token[..6].try_into().expect("fixed slice");
    let kasme = derive_kasme(&v.ck, &v.ik, mcc, mnc, &sqnak).map_err(|_| Error::Crypto)?;
    Ok(EpsVector {
        rand,
        autn: token,
        xres: v.res,
        kasme,
    })
}
fn ims_vector(m: &Material, rand: [u8; 16]) -> ImsVector {
    // Non-EPS IMS AKA: separation bit clear. TS 33.203 §6.1/33.102.
    let amf = [0, 0];
    let v = milenage(&m.key, &m.opc, &rand, &m.sqn, &amf);
    ImsVector {
        rand,
        autn: autn(&m.sqn, &amf, &v),
        xres: v.res,
        ck: v.ck,
        ik: v.ik,
    }
}

/// Async HSS repository, cloneable for concurrent trusted callers. It owns the
/// client handle but caller drives the tokio-postgres connection, configures
/// TLS, and authenticates the peer before invoking these operations.
#[derive(Clone)]
pub struct HssRepository {
    client: Arc<Client>,
}
impl HssRepository {
    pub fn new(client: Client) -> Self {
        Self {
            client: Arc::new(client),
        }
    }
    pub async fn migrate(&self) -> Result<(), Error> {
        self.client.batch_execute(MIGRATION).await.map_err(db_error)
    }
    pub async fn insert_synthetic_subscriber(&self, s: &SyntheticSubscriber) -> Result<(), Error> {
        validate_sub(s)?;
        let seq = s.initial_sqn as i64;
        let up = s.ambr_up as i64;
        let down = s.ambr_down as i64;
        self.client.execute("INSERT INTO icell_hss.subscribers (imsi,k,opc,next_sqn,allowed_plmns,apn,ambr_up,ambr_down,ims_private_identity,ims_public_identity,ims_enabled) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",&[&s.imsi,&&s.k[..],&&s.opc[..],&seq,&s.allowed_plmns,&s.apn,&up,&down,&s.ims_private_identity,&s.ims_public_identity,&s.ims_enabled]).await.map_err(db_error)?;
        Ok(())
    }
    pub async fn lookup(
        &self,
        imsi: &str,
        mcc: &str,
        mnc: &str,
    ) -> Result<Option<SubscriberProfile>, Error> {
        if !valid_imsi(imsi) {
            return Err(Error::InvalidInput);
        }
        let id = plmn(mcc, mnc)?;
        let sql=format!("SELECT {PROFILE_COLUMNS} FROM icell_hss.subscribers WHERE imsi=$1 AND enabled AND $2=ANY(allowed_plmns)");
        self.client
            .query_opt(&sql, &[&imsi, &id])
            .await
            .map_err(db_error)?
            .map(profile)
            .transpose()
    }
    pub async fn lookup_ims(
        &self,
        private_identity: &str,
        public_identity: &str,
    ) -> Result<Option<SubscriberProfile>, Error> {
        if !valid_identity(private_identity, public_identity) {
            return Err(Error::InvalidInput);
        }
        let sql=format!("SELECT {PROFILE_COLUMNS} FROM icell_hss.subscribers WHERE ims_private_identity=$1 AND ims_public_identity=$2 AND enabled AND ims_enabled");
        self.client
            .query_opt(&sql, &[&private_identity, &public_identity])
            .await
            .map_err(db_error)?
            .map(profile)
            .transpose()
    }
    pub async fn update_location(
        &self,
        imsi: &str,
        mcc: &str,
        mnc: &str,
        origin_host: &str,
    ) -> Result<Option<SubscriberProfile>, Error> {
        if !valid_imsi(imsi) || !dns_name(origin_host, 253) {
            return Err(Error::InvalidInput);
        }
        let id = plmn(mcc, mnc)?;
        let sql=format!("UPDATE icell_hss.subscribers SET serving_mme=$3 WHERE imsi=$1 AND enabled AND $2=ANY(allowed_plmns) RETURNING {PROFILE_COLUMNS}");
        self.client
            .query_opt(&sql, &[&imsi, &id, &origin_host])
            .await
            .map_err(db_error)?
            .map(profile)
            .transpose()
    }
    pub async fn assign_ims_server(
        &self,
        private_identity: &str,
        public_identity: &str,
        server: &str,
    ) -> Result<Option<SubscriberProfile>, Error> {
        let host = server.strip_prefix("sip:").unwrap_or(server);
        if !valid_identity(private_identity, public_identity) || !dns_name(host, 253) {
            return Err(Error::InvalidInput);
        }
        let sql=format!("UPDATE icell_hss.subscribers SET scscf=$3 WHERE ims_private_identity=$1 AND ims_public_identity=$2 AND enabled AND ims_enabled RETURNING {PROFILE_COLUMNS}");
        self.client
            .query_opt(&sql, &[&private_identity, &public_identity, &server])
            .await
            .map_err(db_error)?
            .map(profile)
            .transpose()
    }
    /// Conditional UPDATE performs the authorization and SQN allocation in one
    /// database statement. Concurrent requests cannot allocate the same SQN.
    /// No decrement/rollback after issuing; gaps on local failure are safe.
    pub async fn generate_eps_vector(
        &self,
        imsi: &str,
        mcc: &str,
        mnc: &str,
    ) -> Result<EpsVector, Error> {
        if !valid_imsi(imsi) {
            return Err(Error::InvalidInput);
        }
        let id = plmn(mcc, mnc)?;
        let rand = fresh_rand()?;
        let row=self.client.query_opt("UPDATE icell_hss.subscribers SET next_sqn=next_sqn+1 WHERE imsi=$1 AND enabled AND $2=ANY(allowed_plmns) AND next_sqn<281474976710656 RETURNING k,opc,next_sqn-1 AS allocated_sqn",&[&imsi,&id]).await.map_err(db_error)?.ok_or(Error::UnknownOrUnauthorized)?;
        eps_vector(&material(row)?, rand, mcc, mnc)
    }
    pub async fn generate_ims_vector(
        &self,
        private_identity: &str,
        public_identity: &str,
    ) -> Result<ImsVector, Error> {
        if !valid_identity(private_identity, public_identity) {
            return Err(Error::InvalidInput);
        }
        let rand = fresh_rand()?;
        let row=self.client.query_opt("UPDATE icell_hss.subscribers SET next_sqn=next_sqn+1 WHERE ims_private_identity=$1 AND ims_public_identity=$2 AND enabled AND ims_enabled AND next_sqn<281474976710656 RETURNING k,opc,next_sqn-1 AS allocated_sqn",&[&private_identity,&public_identity]).await.map_err(db_error)?.ok_or(Error::UnknownOrUnauthorized)?;
        Ok(ims_vector(&material(row)?, rand))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), N * 2);
        std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
    }
    fn subscriber() -> SyntheticSubscriber {
        SyntheticSubscriber {
            imsi: "999070000000001".into(),
            k: hex("465b5ce8b199b49faa5f0a2ee238a6bc"),
            opc: hex("cd63cb71954a9f4e48a5994e37a02baf"),
            initial_sqn: 7,
            allowed_plmns: vec!["999070".into()],
            apn: "internet".into(),
            ambr_up: 100000,
            ambr_down: 200000,
            ims_private_identity: "999070000000001@ims.mnc070.mcc999.3gppnetwork.org".into(),
            ims_public_identity: "sip:999070000000001@ims.mnc070.mcc999.3gppnetwork.org".into(),
            ims_enabled: true,
        }
    }
    #[test]
    fn synthetic_validation() {
        let mut s = subscriber();
        assert!(validate_sub(&s).is_ok());
        s.imsi = "310260000000001".into();
        assert_eq!(validate_sub(&s), Err(Error::InvalidInput));
        s.imsi = "999070000000001".into();
        s.allowed_plmns.push("9990a".into());
        assert_eq!(validate_sub(&s), Err(Error::InvalidInput));
        assert!(plmn("001", "01").is_ok());
        assert!(plmn("999", "070").is_ok());
        assert!(plmn("310", "260").is_err());
        assert!(!valid_identity(";drop@x", "sip:1@x"));
    }
    fn check_eps(s: &SyntheticSubscriber, v: &EpsVector) -> u64 {
        let amf: [u8; 2] = v.autn[6..8].try_into().unwrap();
        assert_eq!(amf, [0x80, 0]);
        let m = milenage(&s.k, &s.opc, &v.rand, &[0; 6], &amf);
        let sqn: [u8; 6] = std::array::from_fn(|i| v.autn[i] ^ m.ak[i]);
        let m = milenage(&s.k, &s.opc, &v.rand, &sqn, &amf);
        assert_eq!(autn(&sqn, &amf, &m), v.autn);
        assert_eq!(m.res, v.xres);
        assert_eq!(
            derive_kasme(&m.ck, &m.ik, "999", "070", &v.autn[..6].try_into().unwrap()).unwrap(),
            v.kasme
        );
        u64::from_be_bytes([0, 0, sqn[0], sqn[1], sqn[2], sqn[3], sqn[4], sqn[5]])
    }
    fn check_ims(s: &SyntheticSubscriber, v: &ImsVector) -> u64 {
        let amf: [u8; 2] = v.autn[6..8].try_into().unwrap();
        assert_eq!(amf, [0, 0]);
        let m = milenage(&s.k, &s.opc, &v.rand, &[0; 6], &amf);
        let sqn: [u8; 6] = std::array::from_fn(|i| v.autn[i] ^ m.ak[i]);
        let m = milenage(&s.k, &s.opc, &v.rand, &sqn, &amf);
        assert_eq!(autn(&sqn, &amf, &m), v.autn);
        assert_eq!(m.res, v.xres);
        assert_eq!(m.ck, v.ck);
        assert_eq!(m.ik, v.ik);
        u64::from_be_bytes([0, 0, sqn[0], sqn[1], sqn[2], sqn[3], sqn[4], sqn[5]])
    }
    #[test]
    fn eps_ims_material_and_separation() {
        let s = subscriber();
        let mat = Material {
            key: Zeroizing::new(s.k),
            opc: Zeroizing::new(s.opc),
            sqn: [0, 0, 0, 0, 0, 7],
        };
        let rand = hex("23553cbe9637a89d218ae64dae47bf35");
        let eps = eps_vector(&mat, rand, "999", "070").unwrap();
        let ims = ims_vector(&mat, rand);
        assert_eq!(check_eps(&s, &eps), 7);
        assert_eq!(check_ims(&s, &ims), 7);
        assert_ne!(eps.autn, ims.autn);
    }
    // Deliberate opt-in; only a fresh isolated Unix socket and dedicated test db.
    #[tokio::test]
    #[ignore = "needs a disposable PostgreSQL cluster without TCP"]
    async fn postgres_concurrency_and_profiles() {
        let path =
            std::env::var("ICELL_HSS_TEST_PG_SOCKET").expect("dedicated temporary socket required");
        let port = std::env::var("ICELL_HSS_TEST_PG_PORT")
            .unwrap_or_else(|_| "55972".into())
            .parse::<u16>()
            .unwrap();
        let mut config = tokio_postgres::Config::new();
        config.host_path(path);
        config.port(port);
        config.dbname("icell_hss_test");
        config.user(&std::env::var("USER").expect("local OS user"));
        let (client, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move {
            connection.await.expect("test connection");
        });
        let hss = HssRepository::new(client);
        hss.migrate().await.unwrap();
        hss.migrate().await.unwrap();
        let s = subscriber();
        hss.insert_synthetic_subscriber(&s).await.unwrap();
        assert_eq!(
            hss.insert_synthetic_subscriber(&s).await,
            Err(Error::Duplicate)
        );
        let p = hss.lookup(&s.imsi, "999", "070").await.unwrap().unwrap();
        assert_eq!(p.apn, "internet");
        assert_eq!(p.ambr_up, 100000);
        assert!(hss.lookup(&s.imsi, "999", "071").await.unwrap().is_none());
        assert!(matches!(
            hss.generate_eps_vector(&s.imsi, "999", "071").await,
            Err(Error::UnknownOrUnauthorized)
        ));
        assert!(hss
            .lookup_ims(
                &s.ims_private_identity,
                "sip:wrong@ims.mnc070.mcc999.3gppnetwork.org"
            )
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            hss.update_location(&s.imsi, "999", "070", "mme.lab.invalid")
                .await
                .unwrap()
                .unwrap()
                .serving_mme
                .as_deref(),
            Some("mme.lab.invalid")
        );
        assert_eq!(
            hss.assign_ims_server(
                &s.ims_private_identity,
                &s.ims_public_identity,
                "sip:scscf.lab.invalid"
            )
            .await
            .unwrap()
            .unwrap()
            .scscf
            .as_deref(),
            Some("sip:scscf.lab.invalid")
        );
        let mut tasks = Vec::new();
        for _ in 0..12 {
            let h = hss.clone();
            let imsi = s.imsi.clone();
            tasks.push(tokio::spawn(async move {
                h.generate_eps_vector(&imsi, "999", "070").await.unwrap()
            }));
        }
        let mut sqns = Vec::new();
        let mut rands = std::collections::HashSet::new();
        for task in tasks {
            let v = task.await.unwrap();
            sqns.push(check_eps(&s, &v));
            assert!(rands.insert(v.rand));
        }
        sqns.sort_unstable();
        assert_eq!(sqns, (7..19).collect::<Vec<_>>());
        let v = hss
            .generate_ims_vector(&s.ims_private_identity, &s.ims_public_identity)
            .await
            .unwrap();
        assert_eq!(check_ims(&s, &v), 19);
        let n = hss
            .generate_eps_vector(&s.imsi, "999", "070")
            .await
            .unwrap();
        assert_eq!(check_eps(&s, &n), 20);
        hss.client
            .execute(
                "UPDATE icell_hss.subscribers SET next_sqn=281474976710655 WHERE imsi=$1",
                &[&s.imsi],
            )
            .await
            .unwrap();
        let final_v = hss
            .generate_eps_vector(&s.imsi, "999", "070")
            .await
            .unwrap();
        assert_eq!(check_eps(&s, &final_v), SQN_LIMIT - 1);
        assert!(matches!(
            hss.generate_eps_vector(&s.imsi, "999", "070").await,
            Err(Error::UnknownOrUnauthorized)
        ));
    }
}
