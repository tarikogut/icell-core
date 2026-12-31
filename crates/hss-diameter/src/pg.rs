//! Concrete PostgreSQL HSS repository adapter.
use super::*;
use icell_hss_pg::{Error as PgError, HssRepository, SubscriberProfile};

fn error(e: PgError) -> BackendError {
    match e {
        PgError::UnknownOrUnauthorized | PgError::InvalidInput => BackendError::Denied,
        _ => BackendError::Unavailable,
    }
}
fn profile(p: Option<SubscriberProfile>) -> Result<Profile, BackendError> {
    let p = p.ok_or(BackendError::Denied)?;
    Ok(Profile {
        apn: p.apn,
        ambr_up: p.ambr_up,
        ambr_down: p.ambr_down,
        private: p.ims_private_identity,
        public: p.ims_public_identity,
        scscf: p.scscf,
    })
}
impl Backend for HssRepository {
    async fn eps_vector(
        &self,
        imsi: &str,
        mcc: &str,
        mnc: &str,
    ) -> Result<EpsVector, BackendError> {
        let v = self
            .generate_eps_vector(imsi, mcc, mnc)
            .await
            .map_err(error)?;
        Ok(EpsVector {
            rand: v.rand,
            xres: v.xres,
            autn: v.autn,
            kasme: v.kasme,
        })
    }
    async fn update_location(
        &self,
        imsi: &str,
        mcc: &str,
        mnc: &str,
        host: &str,
    ) -> Result<Profile, BackendError> {
        profile(
            self.update_location(imsi, mcc, mnc, host)
                .await
                .map_err(error)?,
        )
    }
    async fn ims_lookup(&self, private: &str, public: &str) -> Result<Profile, BackendError> {
        profile(self.lookup_ims(private, public).await.map_err(error)?)
    }
    async fn ims_vector(&self, private: &str, public: &str) -> Result<ImsVector, BackendError> {
        let v = self
            .generate_ims_vector(private, public)
            .await
            .map_err(error)?;
        Ok(ImsVector {
            rand: v.rand,
            xres: v.xres,
            autn: v.autn,
            ck: v.ck,
            ik: v.ik,
        })
    }
    async fn assign_server(
        &self,
        private: &str,
        public: &str,
        server: &str,
    ) -> Result<Profile, BackendError> {
        profile(
            self.assign_ims_server(private, public, server)
                .await
                .map_err(error)?,
        )
    }
}
