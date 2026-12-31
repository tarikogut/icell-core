//! Lab UDR/UDM/AUSF storage; only synthetic identities and trusted peer scope.
use super::*;
use tokio_postgres::{config::Host, Client, Config, NoTls};
use zeroize::Zeroizing;
pub const MIGRATION: &str = include_str!("../migrations/001_udr.sql");
pub const RESYNC_MIGRATION: &str = include_str!("../migrations/002_resync.sql");
const LIMIT: i64 = 1 << 48;
fn tenant_id(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn synthetic_snn(v: &str) -> bool {
    valid_network(v) && matches!(&v[13..16], "001" | "999")
}
fn synthetic_imsi(v: &str) -> bool {
    (v.starts_with("001") || v.starts_with("999")) && Supi::from_imsi(v).is_ok()
}
fn valid_dnn(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 100
        && v.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
pub struct Scope {
    tenant: String,
    peer: String,
    snn: String,
}
impl Scope {
    pub fn trusted(tenant: &str, peer: &str, snn: &str) -> Result<Self, Error> {
        if !tenant_id(tenant) || !tenant_id(peer) || !synthetic_snn(snn) {
            return Err(Error::InvalidNetwork);
        }
        Ok(Self {
            tenant: tenant.into(),
            peer: peer.into(),
            snn: snn.into(),
        })
    }
}
pub struct Repository {
    client: Client,
}
impl Repository {
    pub async fn connect_local(dsn: &str) -> Result<Self, Error> {
        let cfg = dsn
            .parse::<Config>()
            .map_err(|_| Error::BackendUnavailable)?;
        if cfg.get_hosts().is_empty()
            || !cfg.get_hostaddrs().is_empty()
            || !cfg
                .get_hosts()
                .iter()
                .all(|h| matches!(h,Host::Unix(p) if p.is_absolute()))
        {
            return Err(Error::BackendUnavailable);
        }
        let (client, conn) = cfg
            .connect(NoTls)
            .await
            .map_err(|_| Error::BackendUnavailable)?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let r = client
            .query_one("SELECT inet_server_addr() IS NULL", &[])
            .await
            .map_err(|_| Error::BackendUnavailable)?;
        if !r.get::<_, bool>(0) {
            return Err(Error::BackendUnavailable);
        }
        Ok(Self { client })
    }
    pub async fn migrate(&self) -> Result<(), Error> {
        self.client
            .batch_execute(MIGRATION)
            .await
            .map_err(|_| Error::BackendUnavailable)?;
        self.client
            .batch_execute(RESYNC_MIGRATION)
            .await
            .map_err(|_| Error::BackendUnavailable)
    }
    pub async fn provision(&self, tenant: &str, sub: &Subscriber, dnn: &str) -> Result<(), Error> {
        if !tenant_id(tenant)
            || !synthetic_imsi(sub.supi.imsi())
            || !valid_dnn(dnn)
            || sub.serving_networks.len() > 32
            || !sub.serving_networks.iter().all(|n| synthetic_snn(n))
        {
            return Err(Error::InvalidNetwork);
        }
        let inserted=self.client.execute("INSERT INTO icell_5g_subscriber(imsi,tenant,k,opc,next_sqn,serving_networks,dnn) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING",&[&sub.supi.imsi(),&tenant,&&sub.key[..],&&sub.opc[..],&(sub.next_sqn as i64),&sub.serving_networks,&dnn]).await.map_err(|_|Error::BackendUnavailable)?;
        if inserted == 1 {
            Ok(())
        } else {
            Err(Error::DuplicateSubscriber)
        }
    }
    pub async fn profile(&self, scope: &Scope, supi: &Supi) -> Result<String, Error> {
        if !synthetic_imsi(supi.imsi()) {
            return Err(Error::UnknownSubscriber);
        }
        self.client.query_opt("SELECT dnn FROM icell_5g_subscriber WHERE imsi=$1 AND tenant=$2 AND $3=ANY(serving_networks)",&[&supi.imsi(),&scope.tenant,&scope.snn]).await.map_err(|_|Error::BackendUnavailable)?.map(|r|r.get(0)).ok_or(Error::UnknownSubscriber)
    }
    pub async fn begin(
        &mut self,
        scope: &Scope,
        suci: &Suci,
        snn: &str,
    ) -> Result<Challenge, Error> {
        if snn != scope.snn {
            return Err(Error::NetworkNotAuthorized);
        }
        let supi = suci
            .resolve_null()
            .map_err(|_| Error::IdentityUnsupported)?;
        if !synthetic_imsi(supi.imsi()) {
            return Err(Error::UnknownSubscriber);
        }
        let tx = self
            .client
            .transaction()
            .await
            .map_err(|_| Error::BackendUnavailable)?;
        let row=tx.query_opt("SELECT k,opc,next_sqn FROM icell_5g_subscriber WHERE imsi=$1 AND tenant=$2 AND $3=ANY(serving_networks) FOR UPDATE",&[&supi.imsi(),&scope.tenant,&snn]).await.map_err(|_|Error::BackendUnavailable)?.ok_or(Error::UnknownSubscriber)?;
        tx.execute(
            "DELETE FROM icell_5g_auth WHERE imsi=$1 AND expires<=clock_timestamp()",
            &[&supi.imsi()],
        )
        .await
        .map_err(|_| Error::BackendUnavailable)?;
        if tx
            .query_opt("SELECT 1 FROM icell_5g_auth WHERE imsi=$1", &[&supi.imsi()])
            .await
            .map_err(|_| Error::BackendUnavailable)?
            .is_some()
        {
            return Err(Error::AlreadyPending);
        }
        let n: i64 = row.get(2);
        let key = Zeroizing::new(row.get::<_, Vec<u8>>(0));
        let opc = Zeroizing::new(row.get::<_, Vec<u8>>(1));
        let c = issue(&tx, scope, &supi, n, &key, &opc, true).await?;
        tx.commit().await.map_err(|_| Error::BackendUnavailable)?;
        Ok(c)
    }
    /// AUTS validated against a persisted outstanding RAND and exact scope.
    /// One resync per challenge chain, never rewind reserved SQN.
    pub async fn resync(
        &mut self,
        scope: &Scope,
        id: ChallengeId,
        rand: &[u8; 16],
        auts: &[u8; 14],
    ) -> Result<Challenge, Error> {
        let id = i64::try_from(id.0).map_err(|_| Error::UnknownChallenge)?;
        let tx = self
            .client
            .transaction()
            .await
            .map_err(|_| Error::BackendUnavailable)?;
        // Acquire subscriber lock in the same order as begin. Confirm can race
        // but only one DELETE wins; a missing row cannot issue a new challenge.
        let sub=tx.query_opt("SELECT s.imsi,s.k,s.opc,s.next_sqn FROM icell_5g_subscriber s JOIN icell_5g_auth a ON a.imsi=s.imsi AND a.tenant=s.tenant WHERE a.challenge_id=$1 AND a.tenant=$2 AND a.peer=$3 AND a.snn=$4 AND $4=ANY(s.serving_networks) FOR UPDATE OF s",&[&id,&scope.tenant,&scope.peer,&scope.snn]).await.map_err(|_|Error::BackendUnavailable)?.ok_or(Error::UnknownChallenge)?;
        let row=tx.query_opt("DELETE FROM icell_5g_auth WHERE challenge_id=$1 AND tenant=$2 AND peer=$3 AND snn=$4 RETURNING rand,resync_allowed,expires>clock_timestamp()",&[&id,&scope.tenant,&scope.peer,&scope.snn]).await.map_err(|_|Error::BackendUnavailable)?.ok_or(Error::UnknownChallenge)?;
        let verified = (|| {
            let stored = row
                .get::<_, Option<Vec<u8>>>(0)
                .ok_or(Error::ResyncDenied)?;
            if !row.get::<_, bool>(1) || !row.get::<_, bool>(2) || stored.as_slice() != rand {
                return Err(Error::ResyncDenied);
            }
            let key = Zeroizing::new(sub.get::<_, Vec<u8>>(1));
            let opc = Zeroizing::new(sub.get::<_, Vec<u8>>(2));
            let sqn = icell_aka::verify_auts(
                key.as_slice()
                    .try_into()
                    .map_err(|_| Error::DerivationFailed)?,
                opc.as_slice()
                    .try_into()
                    .map_err(|_| Error::DerivationFailed)?,
                rand,
                auts,
            )
            .ok_or(Error::AuthenticationFailed)?;
            let current =
                u64::try_from(sub.get::<_, i64>(3)).map_err(|_| Error::DerivationFailed)?;
            let next = resync_next(current, sqn)?;
            let supi =
                Supi::from_imsi(sub.get::<_, &str>(0)).map_err(|_| Error::DerivationFailed)?;
            Ok((supi, next, key, opc))
        })();
        let (supi, next, key, opc) = match verified {
            Ok(v) => v,
            Err(e) => {
                tx.commit().await.map_err(|_| Error::BackendUnavailable)?;
                return Err(e);
            }
        };
        let c = issue(&tx, scope, &supi, next as i64, &key, &opc, false).await?;
        tx.commit().await.map_err(|_| Error::BackendUnavailable)?;
        Ok(c)
    }
    pub async fn finish(
        &self,
        scope: &Scope,
        id: ChallengeId,
        res: &[u8; 16],
    ) -> Result<Authenticated, Error> {
        let id = i64::try_from(id.0).map_err(|_| Error::UnknownChallenge)?;
        let row=self.client.query_opt("DELETE FROM icell_5g_auth WHERE challenge_id=$1 AND tenant=$2 AND peer=$3 AND snn=$4 RETURNING imsi,xres,kseaf,expires>clock_timestamp()",&[&id,&scope.tenant,&scope.peer,&scope.snn]).await.map_err(|_|Error::BackendUnavailable)?.ok_or(Error::UnknownChallenge)?;
        let x = Zeroizing::new(row.get::<_, Vec<u8>>(1));
        let k = Zeroizing::new(row.get::<_, Vec<u8>>(2));
        if !row.get::<_, bool>(3) {
            return Err(Error::ExpiredChallenge);
        }
        if !verify_res_star(
            x.as_slice()
                .try_into()
                .map_err(|_| Error::DerivationFailed)?,
            res,
        ) {
            return Err(Error::AuthenticationFailed);
        }
        Ok(Authenticated {
            supi: Supi::from_imsi(row.get::<_, &str>(0)).map_err(|_| Error::DerivationFailed)?,
            kseaf: k
                .as_slice()
                .try_into()
                .map_err(|_| Error::DerivationFailed)?,
        })
    }
    pub async fn cancel(&self, scope: &Scope, id: ChallengeId) -> Result<bool, Error> {
        let id = i64::try_from(id.0).map_err(|_| Error::UnknownChallenge)?;
        self.client.execute("DELETE FROM icell_5g_auth WHERE challenge_id=$1 AND tenant=$2 AND peer=$3 AND snn=$4",&[&id,&scope.tenant,&scope.peer,&scope.snn]).await.map(|n|n==1).map_err(|_|Error::BackendUnavailable)
    }
}

async fn issue(
    tx: &tokio_postgres::Transaction<'_>,
    scope: &Scope,
    supi: &Supi,
    n: i64,
    key: &[u8],
    opc: &[u8],
    resync_allowed: bool,
) -> Result<Challenge, Error> {
    let snn = &scope.snn;

    if !(0..LIMIT).contains(&n) {
        return Err(Error::SqnExhausted);
    }

    let sqn = n.to_be_bytes()[2..].try_into().unwrap();
    let mut rand = [0; 16];
    let mut rid = [0; 8];
    getrandom::getrandom(&mut rand).map_err(|_| Error::RandomUnavailable)?;
    getrandom::getrandom(&mut rid).map_err(|_| Error::RandomUnavailable)?;
    let id = (u64::from_be_bytes(rid) as i64) & i64::MAX;
    if id == 0 {
        return Err(Error::RandomUnavailable);
    }
    let vector = milenage(
        key.try_into().map_err(|_| Error::DerivationFailed)?,
        opc.try_into().map_err(|_| Error::DerivationFailed)?,
        &rand,
        &sqn,
        &FIVE_G_AMF,
    );
    let keys = derive_5g(&vector, &rand, &sqn, snn).map_err(|_| Error::DerivationFailed)?;
    tx.execute(
        "UPDATE icell_5g_subscriber SET next_sqn=$3 WHERE imsi=$1 AND tenant=$2",
        &[&supi.imsi(), &scope.tenant, &(n + 1)],
    )
    .await
    .map_err(|_| Error::BackendUnavailable)?;
    tx.execute("INSERT INTO icell_5g_auth(challenge_id,imsi,tenant,peer,snn,xres,kseaf,expires,rand,resync_allowed) VALUES($1,$2,$3,$4,$5,$6,$7,clock_timestamp()+interval '30 seconds',$8,$9)",&[&id,&supi.imsi(),&scope.tenant,&scope.peer,&snn,&&keys.xres_star[..],&&keys.kseaf[..],&&rand[..],&resync_allowed]).await.map_err(|_|Error::BackendUnavailable)?;

    Ok(Challenge {
        id: ChallengeId(id as u64),
        rand,
        autn: autn(&sqn, &FIVE_G_AMF, &vector),
        hxres_star: keys.hxres_star,
    })
}
