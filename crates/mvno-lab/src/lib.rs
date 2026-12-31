#![forbid(unsafe_code)]
//! Tenant authorization boundary for a trusted synthetic MVNO lab process.
//! Tenant and administrator capabilities originate at the authenticated server
//! boundary, never in caller-controlled NAS/HTTP/Diameter bodies. No transport.
use async_trait::async_trait;
use icell_charging::{Balance, Decision, Engine, Phase, Request, Unit};
use icell_charging_pg::PgEngine;
use icell_hss_pg::{EpsVector, HssRepository, ImsVector, SubscriberProfile, SyntheticSubscriber};
use icell_identity::{Plmn, Supi};
use icell_mvno_pg::{Dnn, PgRegistry, RegistryAdmin, TenantId, TrustedTenant};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Denied,
    InvalidInput,
    RegistryUnavailable,
    InconsistentBinding,
    MissingProfile,
    TariffNotConfigured,
    Backend,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

/// Trusted adapter output. The gate independently checks the requested
/// tenant, subscriber, DNN, serving PLMN and account namespace against it.
pub struct AccessGrant {
    pub tenant: String,
    pub imsi: String,
    pub dnn: String,
    pub charging_account: String,
    pub home_plmn: Plmn,
    pub serving_plmn: Plmn,
}
#[async_trait]
pub trait Registry: Send {
    async fn authorize(
        &mut self,
        tenant: &TrustedTenant,
        supi: &Supi,
        serving: &Plmn,
        dnn: &Dnn,
    ) -> Result<AccessGrant, Error>;
}
#[async_trait]
impl Registry for PgRegistry {
    async fn authorize(
        &mut self,
        tenant: &TrustedTenant,
        supi: &Supi,
        serving: &Plmn,
        dnn: &Dnn,
    ) -> Result<AccessGrant, Error> {
        let a = PgRegistry::authorize(self, tenant, supi, serving, dnn)
            .await
            .map_err(|e| match e {
                icell_mvno_pg::Error::Denied => Error::Denied,
                _ => Error::RegistryUnavailable,
            })?;
        Ok(AccessGrant {
            tenant: a.binding.tenant.as_str().into(),
            imsi: a.binding.imsi.imsi().into(),
            dnn: a.binding.dnn.as_str().into(),
            charging_account: a.binding.charging_account.as_str().into(),
            home_plmn: a.home_plmn,
            serving_plmn: a.serving_plmn,
        })
    }
}
#[async_trait]
pub trait HssBackend: Send {
    async fn provision(&mut self, s: &SyntheticSubscriber) -> Result<(), Error>;
    async fn lookup(&mut self, imsi: &str, plmn: &Plmn)
        -> Result<Option<SubscriberProfile>, Error>;
    async fn eps(&mut self, imsi: &str, plmn: &Plmn) -> Result<EpsVector, Error>;
    async fn lookup_ims(
        &mut self,
        private: &str,
        public: &str,
    ) -> Result<Option<SubscriberProfile>, Error>;
    async fn ims(&mut self, private: &str, public: &str) -> Result<ImsVector, Error>;
}
#[async_trait]
impl HssBackend for HssRepository {
    async fn provision(&mut self, s: &SyntheticSubscriber) -> Result<(), Error> {
        self.insert_synthetic_subscriber(s)
            .await
            .map_err(|_| Error::Backend)
    }
    async fn lookup(
        &mut self,
        imsi: &str,
        plmn: &Plmn,
    ) -> Result<Option<SubscriberProfile>, Error> {
        HssRepository::lookup(self, imsi, plmn.mcc(), plmn.mnc())
            .await
            .map_err(|_| Error::Backend)
    }
    async fn eps(&mut self, imsi: &str, plmn: &Plmn) -> Result<EpsVector, Error> {
        self.generate_eps_vector(imsi, plmn.mcc(), plmn.mnc())
            .await
            .map_err(|_| Error::Backend)
    }
    async fn lookup_ims(
        &mut self,
        private: &str,
        public: &str,
    ) -> Result<Option<SubscriberProfile>, Error> {
        HssRepository::lookup_ims(self, private, public)
            .await
            .map_err(|_| Error::Backend)
    }
    async fn ims(&mut self, private: &str, public: &str) -> Result<ImsVector, Error> {
        self.generate_ims_vector(private, public)
            .await
            .map_err(|_| Error::Backend)
    }
}
#[async_trait]
pub trait ChargingBackend: Send {
    async fn provision(&mut self, account: &str, balance: u64) -> Result<(), Error>;
    async fn top_up(&mut self, account: &str, amount: u64) -> Result<Balance, Error>;
    async fn balance(&mut self, account: &str) -> Result<Option<Balance>, Error>;
    async fn apply(&mut self, req: Request) -> Result<Decision, Error>;
}
#[async_trait]
impl ChargingBackend for PgEngine {
    async fn provision(&mut self, account: &str, balance: u64) -> Result<(), Error> {
        PgEngine::provision(self, account, balance)
            .await
            .map_err(|_| Error::Backend)
    }
    async fn top_up(&mut self, account: &str, amount: u64) -> Result<Balance, Error> {
        PgEngine::top_up(self, account, amount)
            .await
            .map_err(|_| Error::Backend)
    }
    async fn balance(&mut self, account: &str) -> Result<Option<Balance>, Error> {
        PgEngine::balance(self, account)
            .await
            .map_err(|_| Error::Backend)
    }
    async fn apply(&mut self, req: Request) -> Result<Decision, Error> {
        PgEngine::apply(self, req).await.map_err(|_| Error::Backend)
    }
}
#[async_trait]
impl ChargingBackend for Engine {
    async fn provision(&mut self, account: &str, balance: u64) -> Result<(), Error> {
        Engine::provision(self, account, balance).map_err(|_| Error::Backend)
    }
    async fn top_up(&mut self, account: &str, amount: u64) -> Result<Balance, Error> {
        Engine::top_up(self, account, amount).map_err(|_| Error::Backend)
    }
    async fn balance(&mut self, account: &str) -> Result<Option<Balance>, Error> {
        Ok(Engine::balance(self, account))
    }
    async fn apply(&mut self, req: Request) -> Result<Decision, Error> {
        Engine::apply(self, req).map_err(|_| Error::Backend)
    }
}
/// Configured only by trusted control plane; charging backend tariffs must be
/// provisioned separately. One rating group per tenant/unit, globally unique.
pub struct TenantTariff {
    pub tenant: TenantId,
    pub unit: Unit,
    pub rating_group: u32,
}
/// Untrusted usage body intentionally lacks account and rating group fields.
/// The local session identifier is namespaced by authenticated tenant+IMSI.
pub struct Usage {
    pub session_id: String,
    pub unit: Unit,
    pub phase: Phase,
    pub number: u32,
    pub used: u64,
    pub requested: u64,
}

pub struct TenantGate<R, H, C> {
    registry: R,
    hss: H,
    charging: C,
    tariffs: HashMap<(String, Unit), u32>,
    roaming: Option<icell_roaming_policy::Registry>,
}
impl<R: Registry, H: HssBackend, C: ChargingBackend> TenantGate<R, H, C> {
    pub fn new(
        _admin: &RegistryAdmin,
        registry: R,
        hss: H,
        charging: C,
        tariffs: Vec<TenantTariff>,
    ) -> Result<Self, Error> {
        let mut configured = HashMap::new();
        let mut groups = HashSet::new();
        if tariffs.len() > 1024 {
            return Err(Error::InvalidInput);
        }
        for tariff in tariffs {
            if tariff.rating_group == 0
                || !groups.insert(tariff.rating_group)
                || configured
                    .insert(
                        (tariff.tenant.as_str().into(), tariff.unit),
                        tariff.rating_group,
                    )
                    .is_some()
            {
                return Err(Error::InvalidInput);
            }
        }
        Ok(Self {
            registry,
            hss,
            charging,
            tariffs: configured,
            roaming: None,
        })
    }
    /// Install an independently validated roaming agreement registry from the
    /// trusted control plane. With no policy configured, routes are denied.
    pub fn with_roaming_policy(
        mut self,
        _admin: &RegistryAdmin,
        registry: icell_roaming_policy::Registry,
    ) -> Self {
        self.roaming = Some(registry);
        self
    }
    /// Outbound route decision only: require both MVNO tenant binding and an
    /// explicit agreement for the exact home/visited PLMN, realm and service.
    /// `partner_realm` comes from a trusted route target/authenticated peer, not
    /// an unauthenticated protocol header. This does not perform routing I/O.
    pub async fn authorize_roaming(
        &mut self,
        tenant: &TrustedTenant,
        supi: &Supi,
        visited: &Plmn,
        dnn: &Dnn,
        partner_realm: &str,
        service: icell_roaming_policy::Service,
    ) -> Result<icell_roaming_policy::Decision, Error> {
        let grant = self.grant(tenant, supi, visited, dnn).await?;
        self.profile(&grant).await?;
        if grant.home_plmn == grant.serving_plmn {
            return Err(Error::Denied);
        }
        let policy = self.roaming.as_ref().ok_or(Error::Denied)?;
        let home = icell_roaming_policy::Plmn::new(grant.home_plmn.mcc(), grant.home_plmn.mnc())
            .map_err(|_| Error::Denied)?;
        let remote =
            icell_roaming_policy::Plmn::new(grant.serving_plmn.mcc(), grant.serving_plmn.mnc())
                .map_err(|_| Error::Denied)?;
        policy
            .authorize(&icell_roaming_policy::Request {
                tenant: tenant.tenant().as_str(),
                direction: icell_roaming_policy::Direction::Outbound,
                home,
                visited: remote,
                partner_realm,
                service,
            })
            .map_err(|_| Error::Denied)
    }
    async fn grant(
        &mut self,
        tenant: &TrustedTenant,
        supi: &Supi,
        serving: &Plmn,
        dnn: &Dnn,
    ) -> Result<AccessGrant, Error> {
        let g = self.registry.authorize(tenant, supi, serving, dnn).await?;
        let id = tenant.tenant().as_str();
        let expected = format!("mvno:{id}:{}", supi.imsi());
        if g.tenant != id
            || g.imsi != supi.imsi()
            || g.dnn != dnn.as_str()
            || &g.serving_plmn != serving
            || g.charging_account != expected
        {
            return Err(Error::InconsistentBinding);
        }
        if !supi
            .imsi()
            .starts_with(&format!("{}{}", g.home_plmn.mcc(), g.home_plmn.mnc()))
        {
            return Err(Error::InconsistentBinding);
        }
        Ok(g)
    }
    fn check_profile(g: &AccessGrant, p: &SubscriberProfile) -> Result<(), Error> {
        if p.imsi != g.imsi || p.apn != g.dnn {
            return Err(Error::InconsistentBinding);
        }
        Ok(())
    }
    async fn profile(&mut self, g: &AccessGrant) -> Result<SubscriberProfile, Error> {
        let p = self
            .hss
            .lookup(&g.imsi, &g.serving_plmn)
            .await?
            .ok_or(Error::MissingProfile)?;
        Self::check_profile(g, &p)?;
        Ok(p)
    }
    /// Initial HSS provisioning requires previously bound registry ownership,
    /// a trusted control-plane capability, exact allowed PLMN/DNN and canonical
    /// IMS identities. HSS rejects duplicates (does not replace K or SQN).
    pub async fn provision_hss(
        &mut self,
        _admin: &RegistryAdmin,
        tenant: &TrustedTenant,
        supi: &Supi,
        serving: &Plmn,
        dnn: &Dnn,
        s: &SyntheticSubscriber,
    ) -> Result<(), Error> {
        let g = self.grant(tenant, supi, serving, dnn).await?;
        if s.imsi != g.imsi
            || s.apn != g.dnn
            || s.allowed_plmns.is_empty()
            || s.allowed_plmns.len() > 32
        {
            return Err(Error::Denied);
        }
        let (private, public) = canonical_ims(&g.imsi, &g.home_plmn);
        if s.ims_private_identity != private || s.ims_public_identity != public {
            return Err(Error::Denied);
        }
        let mut includes_serving = false;
        for p in &s.allowed_plmns {
            if !(5..=6).contains(&p.len()) || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::InvalidInput);
            }
            let plmn = Plmn::new(&p[..3], &p[3..]).map_err(|_| Error::InvalidInput)?;
            let other = self.grant(tenant, supi, &plmn, dnn).await?;
            if g.home_plmn != other.home_plmn || g.charging_account != other.charging_account {
                return Err(Error::InconsistentBinding);
            }
            includes_serving |= &plmn == serving;
        }
        if !includes_serving {
            return Err(Error::Denied);
        }
        self.hss.provision(s).await
    }
    /// Explicit separate provisioning stage: no distributed transaction between
    /// HSS and charging DB. Requires existing matching HSS profile.
    pub async fn provision_charging_account(
        &mut self,
        _admin: &RegistryAdmin,
        tenant: &TrustedTenant,
        supi: &Supi,
        serving: &Plmn,
        dnn: &Dnn,
        balance: u64,
    ) -> Result<(), Error> {
        let g = self.grant(tenant, supi, serving, dnn).await?;
        self.profile(&g).await?;
        self.charging.provision(&g.charging_account, balance).await
    }
    pub async fn top_up(
        &mut self,
        _admin: &RegistryAdmin,
        tenant: &TrustedTenant,
        supi: &Supi,
        serving: &Plmn,
        dnn: &Dnn,
        amount: u64,
    ) -> Result<Balance, Error> {
        let g = self.grant(tenant, supi, serving, dnn).await?;
        self.profile(&g).await?;
        self.charging.top_up(&g.charging_account, amount).await
    }
    pub async fn balance(
        &mut self,
        tenant: &TrustedTenant,
        supi: &Supi,
        serving: &Plmn,
        dnn: &Dnn,
    ) -> Result<Option<Balance>, Error> {
        let g = self.grant(tenant, supi, serving, dnn).await?;
        self.profile(&g).await?;
        self.charging.balance(&g.charging_account).await
    }
    pub async fn eps_authenticate(
        &mut self,
        tenant: &TrustedTenant,
        supi: &Supi,
        serving: &Plmn,
        dnn: &Dnn,
    ) -> Result<EpsVector, Error> {
        let g = self.grant(tenant, supi, serving, dnn).await?;
        self.profile(&g).await?;
        self.hss.eps(&g.imsi, &g.serving_plmn).await
    }
    pub async fn ims_authenticate(
        &mut self,
        tenant: &TrustedTenant,
        supi: &Supi,
        serving: &Plmn,
        dnn: &Dnn,
    ) -> Result<ImsVector, Error> {
        let g = self.grant(tenant, supi, serving, dnn).await?;
        let p = self.profile(&g).await?;
        let (private, public) = canonical_ims(&g.imsi, &g.home_plmn);
        if !p.ims_enabled || p.ims_private_identity != private || p.ims_public_identity != public {
            return Err(Error::Denied);
        }
        let ims = self
            .hss
            .lookup_ims(&private, &public)
            .await?
            .ok_or(Error::MissingProfile)?;
        Self::check_profile(&g, &ims)?;
        if !ims.ims_enabled
            || ims.ims_private_identity != private
            || ims.ims_public_identity != public
        {
            return Err(Error::InconsistentBinding);
        }
        self.hss.ims(&private, &public).await
    }
    pub async fn charge(
        &mut self,
        tenant: &TrustedTenant,
        supi: &Supi,
        serving: &Plmn,
        dnn: &Dnn,
        usage: Usage,
    ) -> Result<Decision, Error> {
        let g = self.grant(tenant, supi, serving, dnn).await?;
        self.profile(&g).await?;
        if usage.session_id.is_empty()
            || usage.session_id.len() > 96
            || !usage
                .session_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(Error::InvalidInput);
        }
        let rating_group = *self
            .tariffs
            .get(&(g.tenant.clone(), usage.unit))
            .ok_or(Error::TariffNotConfigured)?;
        let session_id = format!("{}:{}", g.charging_account, usage.session_id);
        self.charging
            .apply(Request {
                session_id,
                subscriber: g.charging_account,
                rating_group,
                unit: usage.unit,
                phase: usage.phase,
                number: usage.number,
                used: usage.used,
                requested: usage.requested,
            })
            .await
    }
}
/// Deterministic native IMS identities, preventing a subscriber from claiming
/// another IMSI's IMPI/IMPU during provisioning. This limited lab only supports
/// IMSI-derived identities, not arbitrary SIP aliases or MSISDN mapping.
pub fn canonical_ims(imsi: &str, home: &Plmn) -> (String, String) {
    let private = format!(
        "{imsi}@ims.mnc{:0>3}.mcc{}.3gppnetwork.org",
        home.mnc(),
        home.mcc()
    );
    let public = format!("sip:{private}");
    (private, public)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    struct FakeBinding {
        tenant: String,
        imsi: String,
        dnn: String,
        home: Plmn,
        serving: Plmn,
    }
    struct FakeRegistry {
        bindings: Vec<FakeBinding>,
        corrupt_account: bool,
    }
    #[async_trait]
    impl Registry for FakeRegistry {
        async fn authorize(
            &mut self,
            t: &TrustedTenant,
            s: &Supi,
            p: &Plmn,
            d: &Dnn,
        ) -> Result<AccessGrant, Error> {
            let b = self
                .bindings
                .iter()
                .find(|b| {
                    b.tenant == t.tenant().as_str()
                        && b.imsi == s.imsi()
                        && b.dnn == d.as_str()
                        && &b.serving == p
                })
                .ok_or(Error::Denied)?;
            Ok(AccessGrant {
                tenant: b.tenant.clone(),
                imsi: b.imsi.clone(),
                dnn: b.dnn.clone(),
                charging_account: if self.corrupt_account {
                    "mvno:other:999070000000001".into()
                } else {
                    format!("mvno:{}:{}", b.tenant, b.imsi)
                },
                home_plmn: b.home.clone(),
                serving_plmn: b.serving.clone(),
            })
        }
    }
    #[derive(Clone)]
    struct Profile {
        imsi: String,
        dnn: String,
        private: String,
        public: String,
        enabled: bool,
        allowed: Vec<String>,
    }
    impl Profile {
        fn to_public(&self) -> SubscriberProfile {
            SubscriberProfile {
                imsi: self.imsi.clone(),
                apn: self.dnn.clone(),
                ambr_up: 100000,
                ambr_down: 200000,
                ims_private_identity: self.private.clone(),
                ims_public_identity: self.public.clone(),
                ims_enabled: self.enabled,
                serving_mme: None,
                scscf: None,
            }
        }
    }
    struct FakeHss {
        profiles: HashMap<String, Profile>,
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl HssBackend for FakeHss {
        async fn provision(&mut self, s: &SyntheticSubscriber) -> Result<(), Error> {
            if self.profiles.contains_key(&s.imsi) {
                return Err(Error::Backend);
            }
            self.profiles.insert(
                s.imsi.clone(),
                Profile {
                    imsi: s.imsi.clone(),
                    dnn: s.apn.clone(),
                    private: s.ims_private_identity.clone(),
                    public: s.ims_public_identity.clone(),
                    enabled: s.ims_enabled,
                    allowed: s.allowed_plmns.clone(),
                },
            );
            Ok(())
        }
        async fn lookup(
            &mut self,
            imsi: &str,
            p: &Plmn,
        ) -> Result<Option<SubscriberProfile>, Error> {
            Ok(self
                .profiles
                .get(imsi)
                .filter(|v| v.allowed.contains(&format!("{}{}", p.mcc(), p.mnc())))
                .map(Profile::to_public))
        }
        async fn eps(&mut self, _: &str, _: &Plmn) -> Result<EpsVector, Error> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(EpsVector {
                rand: [0; 16],
                autn: [0; 16],
                xres: [0; 8],
                kasme: [0; 32],
            })
        }
        async fn lookup_ims(
            &mut self,
            private: &str,
            public: &str,
        ) -> Result<Option<SubscriberProfile>, Error> {
            Ok(self
                .profiles
                .values()
                .find(|v| v.enabled && v.private == private && v.public == public)
                .map(Profile::to_public))
        }
        async fn ims(&mut self, _: &str, _: &str) -> Result<ImsVector, Error> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(ImsVector {
                rand: [0; 16],
                autn: [0; 16],
                xres: [0; 8],
                ck: [0; 16],
                ik: [0; 16],
            })
        }
    }
    fn context(name: &str) -> TrustedTenant {
        TrustedTenant::from_authenticated_tenant(TenantId::new(name).unwrap())
    }
    fn supi(s: &str) -> Supi {
        Supi::from_imsi(s).unwrap()
    }
    fn fake_registry(corrupt: bool) -> FakeRegistry {
        FakeRegistry {
            corrupt_account: corrupt,
            bindings: vec![
                FakeBinding {
                    tenant: "alpha".into(),
                    imsi: "999070000000001".into(),
                    dnn: "internet".into(),
                    home: Plmn::new("999", "070").unwrap(),
                    serving: Plmn::new("999", "001").unwrap(),
                },
                FakeBinding {
                    tenant: "beta".into(),
                    imsi: "999071000000001".into(),
                    dnn: "internet".into(),
                    home: Plmn::new("999", "071").unwrap(),
                    serving: Plmn::new("999", "001").unwrap(),
                },
            ],
        }
    }
    fn fake_hss(calls: Arc<AtomicUsize>) -> FakeHss {
        FakeHss {
            profiles: HashMap::new(),
            calls,
        }
    }
    fn sub(s: &Supi, home: &Plmn) -> SyntheticSubscriber {
        let (private, public) = canonical_ims(s.imsi(), home);
        SyntheticSubscriber {
            imsi: s.imsi().into(),
            k: [1; 16],
            opc: [2; 16],
            initial_sqn: 0,
            allowed_plmns: vec!["999001".into()],
            apn: "internet".into(),
            ambr_up: 100000,
            ambr_down: 200000,
            ims_private_identity: private,
            ims_public_identity: public,
            ims_enabled: true,
        }
    }
    fn usage(session: &str, phase: Phase, number: u32, used: u64, requested: u64) -> Usage {
        Usage {
            session_id: session.into(),
            unit: Unit::Octets,
            phase,
            number,
            used,
            requested,
        }
    }
    fn tariffs() -> Vec<TenantTariff> {
        vec![
            TenantTariff {
                tenant: TenantId::new("alpha").unwrap(),
                unit: Unit::Octets,
                rating_group: 1001,
            },
            TenantTariff {
                tenant: TenantId::new("beta").unwrap(),
                unit: Unit::Octets,
                rating_group: 1002,
            },
        ]
    }
    #[tokio::test]
    async fn tenant_isolation_provisioning_auth_and_charging() {
        let admin = RegistryAdmin::from_trusted_control_plane();
        let alpha = context("alpha");
        let beta = context("beta");
        let a = supi("999070000000001");
        let b = supi("999071000000001");
        let home_a = Plmn::new("999", "070").unwrap();
        let home_b = Plmn::new("999", "071").unwrap();
        let serving = Plmn::new("999", "001").unwrap();
        let wrong = Plmn::new("999", "002").unwrap();
        let d = Dnn::new("internet").unwrap();
        let bad_dnn = Dnn::new("private").unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut charging = Engine::new(10, 10);
        charging.tariff(1001, Unit::Octets, 1).unwrap();
        charging.tariff(1002, Unit::Octets, 2).unwrap();
        let mut g = TenantGate::new(
            &admin,
            fake_registry(false),
            fake_hss(calls.clone()),
            charging,
            tariffs(),
        )
        .unwrap();
        assert_eq!(
            g.provision_hss(&admin, &alpha, &b, &serving, &d, &sub(&b, &home_b))
                .await,
            Err(Error::Denied)
        );
        let mut evil = sub(&a, &home_a);
        evil.ims_private_identity = sub(&b, &home_b).ims_private_identity.clone();
        assert_eq!(
            g.provision_hss(&admin, &alpha, &a, &serving, &d, &evil)
                .await,
            Err(Error::Denied)
        );
        evil = sub(&a, &home_a);
        evil.allowed_plmns.push("999002".into());
        assert_eq!(
            g.provision_hss(&admin, &alpha, &a, &serving, &d, &evil)
                .await,
            Err(Error::Denied)
        );
        g.provision_hss(&admin, &alpha, &a, &serving, &d, &sub(&a, &home_a))
            .await
            .unwrap();
        g.provision_hss(&admin, &beta, &b, &serving, &d, &sub(&b, &home_b))
            .await
            .unwrap();
        g.provision_charging_account(&admin, &alpha, &a, &serving, &d, 100)
            .await
            .unwrap();
        g.provision_charging_account(&admin, &beta, &b, &serving, &d, 200)
            .await
            .unwrap();
        assert!(matches!(
            g.eps_authenticate(&alpha, &b, &serving, &d).await,
            Err(Error::Denied)
        ));
        assert!(matches!(
            g.eps_authenticate(&alpha, &a, &wrong, &d).await,
            Err(Error::Denied)
        ));
        assert!(matches!(
            g.eps_authenticate(&alpha, &a, &serving, &bad_dnn).await,
            Err(Error::Denied)
        ));
        assert!(matches!(
            g.ims_authenticate(&beta, &a, &serving, &d).await,
            Err(Error::Denied)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        g.eps_authenticate(&alpha, &a, &serving, &d).await.unwrap();
        g.ims_authenticate(&beta, &b, &serving, &d).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            g.charge(
                &alpha,
                &b,
                &serving,
                &d,
                usage("same", Phase::Initial, 0, 0, 50)
            )
            .await,
            Err(Error::Denied)
        );
        assert_eq!(
            g.charge(
                &alpha,
                &a,
                &serving,
                &d,
                usage("mvno:beta:forged", Phase::Initial, 0, 0, 50)
            )
            .await,
            Err(Error::InvalidInput)
        );
        // Same caller-local session label maps to distinct account+session namespaces
        // and trusted different tariffs. Both grants must succeed, no shared ledger.
        assert_eq!(
            g.charge(
                &alpha,
                &a,
                &serving,
                &d,
                usage("same", Phase::Initial, 0, 0, 50)
            )
            .await
            .unwrap()
            .granted,
            50
        );
        assert_eq!(
            g.charge(
                &beta,
                &b,
                &serving,
                &d,
                usage("same", Phase::Initial, 0, 0, 50)
            )
            .await
            .unwrap()
            .granted,
            50
        );
        g.charge(
            &alpha,
            &a,
            &serving,
            &d,
            usage("same", Phase::Terminate, 1, 10, 0),
        )
        .await
        .unwrap();
        g.charge(
            &beta,
            &b,
            &serving,
            &d,
            usage("same", Phase::Terminate, 1, 10, 0),
        )
        .await
        .unwrap();
        assert_eq!(
            g.balance(&alpha, &a, &serving, &d)
                .await
                .unwrap()
                .unwrap()
                .available,
            90
        );
        assert_eq!(
            g.balance(&beta, &b, &serving, &d)
                .await
                .unwrap()
                .unwrap()
                .available,
            180
        );
        assert_eq!(
            g.top_up(&admin, &alpha, &b, &serving, &d, 100).await,
            Err(Error::Denied)
        );
        assert_eq!(
            g.balance(&beta, &b, &serving, &d)
                .await
                .unwrap()
                .unwrap()
                .available,
            180
        );
    }
    #[tokio::test]
    async fn rejects_inconsistent_registry_account_before_backend() {
        let admin = RegistryAdmin::from_trusted_control_plane();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut g = TenantGate::new(
            &admin,
            fake_registry(true),
            fake_hss(calls.clone()),
            Engine::new(1, 1),
            tariffs(),
        )
        .unwrap();
        assert!(matches!(
            g.eps_authenticate(
                &context("alpha"),
                &supi("999070000000001"),
                &Plmn::new("999", "001").unwrap(),
                &Dnn::new("internet").unwrap()
            )
            .await,
            Err(Error::InconsistentBinding)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn rejects_cross_tenant_shared_tariff_group() {
        let admin = RegistryAdmin::from_trusted_control_plane();
        let mut t = tariffs();
        t[1].rating_group = t[0].rating_group;
        assert!(matches!(
            TenantGate::new(
                &admin,
                fake_registry(false),
                fake_hss(Arc::new(AtomicUsize::new(0))),
                Engine::new(1, 1),
                t
            ),
            Err(Error::InvalidInput)
        ));
    }

    async fn pg_client() -> tokio_postgres::Client {
        let path = std::env::var("ICELL_MVNO_GATE_TEST_PG_SOCKET")
            .expect("dedicated temporary socket required");
        let port = std::env::var("ICELL_MVNO_GATE_TEST_PG_PORT")
            .unwrap_or_else(|_| "55973".into())
            .parse::<u16>()
            .unwrap();
        let mut config = tokio_postgres::Config::new();
        config.host_path(path);
        config.port(port);
        config.dbname("icell_mvno_gate_test");
        config.user(&std::env::var("USER").expect("OS user"));
        let (client, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move {
            connection.await.expect("test connection");
        });
        client
    }
    #[tokio::test]
    #[ignore = "needs a dedicated disposable Unix-only PostgreSQL cluster"]
    async fn postgres_mvno_hss_charging_end_to_end() {
        use icell_mvno_pg::{OperatorId, TenantPolicy};
        let admin = RegistryAdmin::from_trusted_control_plane();
        let alpha = context("alpha");
        let beta = context("beta");
        let a = supi("999070000000001");
        let b = supi("999071000000001");
        let host = OperatorId::new("host").unwrap();
        let serving = Plmn::new("999", "001").unwrap();
        let home_a = Plmn::new("999", "070").unwrap();
        let home_b = Plmn::new("999", "071").unwrap();
        let d = Dnn::new("internet").unwrap();
        let wrong_dnn = Dnn::new("private").unwrap();
        let mut registry = PgRegistry::new(pg_client().await);
        registry.migrate().await.unwrap();
        registry
            .register_operator(&admin, host.clone(), serving.clone())
            .await
            .unwrap();
        for (tenant, home, prefix) in [
            (alpha.tenant().clone(), home_a.clone(), "9990700"),
            (beta.tenant().clone(), home_b.clone(), "9990710"),
        ] {
            registry
                .register_tenant(
                    &admin,
                    TenantPolicy {
                        tenant,
                        host: host.clone(),
                        home_plmn: home.clone(),
                        imsi_prefix: prefix.into(),
                        allowed_serving: vec![home, serving.clone()],
                        allowed_dnns: vec![d.clone()],
                    },
                )
                .await
                .unwrap();
        }
        let ba = registry.bind_subscriber(&alpha, &a, &d).await.unwrap();
        let bb = registry.bind_subscriber(&beta, &b, &d).await.unwrap();
        assert_eq!(ba.charging_account.as_str(), "mvno:alpha:999070000000001");
        assert_eq!(bb.charging_account.as_str(), "mvno:beta:999071000000001");
        assert_ne!(ba.charging_account, bb.charging_account);
        assert!(registry.bind_subscriber(&alpha, &b, &d).await.is_err());
        let hss = HssRepository::new(pg_client().await);
        hss.migrate().await.unwrap();
        let mut charging = PgEngine::new(pg_client().await, 20, 20);
        charging.migrate().await.unwrap();
        charging.tariff(1001, Unit::Octets, 1).await.unwrap();
        charging.tariff(1002, Unit::Octets, 2).await.unwrap();
        let mut gate = TenantGate::new(&admin, registry, hss, charging, tariffs()).unwrap();
        gate.provision_hss(&admin, &alpha, &a, &serving, &d, &sub(&a, &home_a))
            .await
            .unwrap();
        gate.provision_hss(&admin, &beta, &b, &serving, &d, &sub(&b, &home_b))
            .await
            .unwrap();
        gate.provision_charging_account(&admin, &alpha, &a, &serving, &d, 100)
            .await
            .unwrap();
        gate.provision_charging_account(&admin, &beta, &b, &serving, &d, 200)
            .await
            .unwrap();
        assert!(matches!(
            gate.eps_authenticate(&alpha, &b, &serving, &d).await,
            Err(Error::Denied)
        ));
        assert!(matches!(
            gate.eps_authenticate(&alpha, &a, &serving, &wrong_dnn)
                .await,
            Err(Error::Denied)
        ));
        assert!(matches!(
            gate.ims_authenticate(&beta, &a, &serving, &d).await,
            Err(Error::Denied)
        ));
        // Read counters with a separate test-only DB connection to establish
        // cross-tenant denials never reach vector allocation.
        let audit = pg_client().await;
        let seq = |r: tokio_postgres::Row| r.get::<_, i64>(0);
        let qa = "SELECT next_sqn FROM icell_hss.subscribers WHERE imsi=$1";
        assert_eq!(seq(audit.query_one(qa, &[&a.imsi()]).await.unwrap()), 0);
        assert_eq!(seq(audit.query_one(qa, &[&b.imsi()]).await.unwrap()), 0);
        let va = gate
            .eps_authenticate(&alpha, &a, &serving, &d)
            .await
            .unwrap();
        let vb = gate
            .eps_authenticate(&beta, &b, &serving, &d)
            .await
            .unwrap();
        assert_ne!(va.rand, vb.rand);
        assert_eq!(va.autn[6], 0x80);
        assert_eq!(vb.autn[6], 0x80);
        let ims = gate
            .ims_authenticate(&alpha, &a, &serving, &d)
            .await
            .unwrap();
        assert_eq!(ims.autn[6], 0);
        assert_eq!(seq(audit.query_one(qa, &[&a.imsi()]).await.unwrap()), 2);
        assert_eq!(seq(audit.query_one(qa, &[&b.imsi()]).await.unwrap()), 1);
        assert_eq!(
            gate.charge(
                &alpha,
                &b,
                &serving,
                &d,
                usage("same", Phase::Initial, 0, 0, 50)
            )
            .await,
            Err(Error::Denied)
        );
        assert_eq!(
            gate.charge(
                &alpha,
                &a,
                &serving,
                &wrong_dnn,
                usage("same", Phase::Initial, 0, 0, 50)
            )
            .await,
            Err(Error::Denied)
        );
        gate.charge(
            &alpha,
            &a,
            &serving,
            &d,
            usage("same", Phase::Initial, 0, 0, 50),
        )
        .await
        .unwrap();
        gate.charge(
            &alpha,
            &a,
            &serving,
            &d,
            usage("same", Phase::Terminate, 1, 10, 0),
        )
        .await
        .unwrap();
        assert_eq!(
            gate.balance(&alpha, &a, &serving, &d)
                .await
                .unwrap()
                .unwrap()
                .available,
            90
        );
        assert_eq!(
            gate.balance(&beta, &b, &serving, &d)
                .await
                .unwrap()
                .unwrap()
                .available,
            200
        );
        gate.charge(
            &beta,
            &b,
            &serving,
            &d,
            usage("same", Phase::Initial, 0, 0, 50),
        )
        .await
        .unwrap();
        gate.charge(
            &beta,
            &b,
            &serving,
            &d,
            usage("same", Phase::Terminate, 1, 10, 0),
        )
        .await
        .unwrap();
        assert_eq!(
            gate.balance(&beta, &b, &serving, &d)
                .await
                .unwrap()
                .unwrap()
                .available,
            180
        );
        assert_eq!(
            gate.balance(&alpha, &a, &serving, &d)
                .await
                .unwrap()
                .unwrap()
                .available,
            90
        );
    }

    #[tokio::test]
    async fn roaming_requires_registry_binding_and_exact_agreement() {
        use icell_roaming_policy::{Breakout, Registry as RoamingRegistry, Service};
        let admin = RegistryAdmin::from_trusted_control_plane();
        let alpha = context("alpha");
        let beta = context("beta");
        let a = supi("999070000000001");
        let b = supi("999071000000001");
        let home = Plmn::new("999", "070").unwrap();
        let visited = Plmn::new("999", "001").unwrap();
        let d = Dnn::new("internet").unwrap();
        let bad = Dnn::new("bad").unwrap();
        let mut gate = TenantGate::new(
            &admin,
            fake_registry(false),
            fake_hss(Arc::new(AtomicUsize::new(0))),
            Engine::new(1, 1),
            tariffs(),
        )
        .unwrap();
        gate.provision_hss(&admin, &alpha, &a, &visited, &d, &sub(&a, &home))
            .await
            .unwrap();
        assert!(matches!(
            gate.authorize_roaming(&alpha, &a, &visited, &d, "partner.lab.invalid", Service::S8)
                .await,
            Err(Error::Denied)
        ));
        let policy=RoamingRegistry::from_json(r#"{"tenants":[{"id":"alpha","local_plmns":[{"mcc":"999","mnc":"070"}]}],"partners":[{"realm":"partner.lab.invalid","plmns":[{"mcc":"999","mnc":"001"}]}],"agreements":[{"tenant":"alpha","direction":"outbound","home":{"mcc":"999","mnc":"070"},"visited":{"mcc":"999","mnc":"001"},"partner_realm":"partner.lab.invalid","services":["S8"],"breakout":"home_routed"}]}"#).unwrap();
        let mut gate = gate.with_roaming_policy(&admin, policy);
        let decision = gate
            .authorize_roaming(&alpha, &a, &visited, &d, "partner.lab.invalid", Service::S8)
            .await
            .unwrap();
        assert_eq!(decision.breakout, Breakout::HomeRouted);
        assert_eq!(decision.partner_plmn.mnc(), "001");
        assert!(matches!(
            gate.authorize_roaming(
                &alpha,
                &a,
                &visited,
                &bad,
                "partner.lab.invalid",
                Service::S8
            )
            .await,
            Err(Error::Denied)
        ));
        assert!(matches!(
            gate.authorize_roaming(&beta, &a, &visited, &d, "partner.lab.invalid", Service::S8)
                .await,
            Err(Error::Denied)
        ));
        assert!(matches!(
            gate.authorize_roaming(&alpha, &b, &visited, &d, "partner.lab.invalid", Service::S8)
                .await,
            Err(Error::Denied)
        ));
        assert!(matches!(
            gate.authorize_roaming(&alpha, &a, &visited, &d, "evil.lab.invalid", Service::S8)
                .await,
            Err(Error::Denied)
        ));
        assert!(matches!(
            gate.authorize_roaming(&alpha, &a, &visited, &d, "partner.lab.invalid", Service::N9)
                .await,
            Err(Error::Denied)
        ));
    }
}
