//! One authenticated LTE S1AP/NAS transaction through verified Security Mode
//! Complete. No S1 Context Setup, E-RAB or attachment success is claimed.
use crate::{DownlinkNasTransport, InitialUeMessage, Location, UplinkNasTransport};
use icell_eps_nas::AttachRequest;
use icell_eps_security::{derive_nas_keys, EpsSecurity, Role};
use icell_hss_diameter::EpsVector;
use icell_identity::{Plmn, Supi};
use icell_mme_state::{Action, AttachLab, Event, Phase};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Profile,
    Identity,
    Correlation,
    Authentication,
    Security,
    State,
}
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    WaitRes,
    WaitSmc,
    Authenticated,
    Failed,
}
pub fn imsi_from_attach(data: &[u8]) -> Result<Supi> {
    let a = AttachRequest::decode(data).map_err(|_| Error::Profile)?;
    let i = a.mobile_identity;
    if i.len() != 8 || i[0] & 15 != 9 || i[0] >> 4 > 9 {
        return Err(Error::Identity);
    }
    let mut digits = String::new();
    digits.push(char::from(b'0' + (i[0] >> 4)));
    for b in &i[1..] {
        if b & 15 > 9 || b >> 4 > 9 {
            return Err(Error::Identity);
        }
        digits.push(char::from(b'0' + (b & 15)));
        digits.push(char::from(b'0' + (b >> 4)));
    }
    if !digits.starts_with("001") && !digits.starts_with("999") {
        return Err(Error::Identity);
    }
    Supi::from_imsi(&digits).map_err(|_| Error::Identity)
}
pub struct MmeAuthentication {
    mme_ue_id: u32,
    enb_ue_id: u32,
    location: Location,
    eksi: u8,
    capabilities: Vec<u8>,
    xres: Zeroizing<[u8; 8]>,
    kasme: Zeroizing<[u8; 32]>,
    state: AttachLab,
    step: Step,
    security: Option<EpsSecurity>,
    smc_uplink_count: Option<u32>,
}
impl MmeAuthentication {
    /// Trusted caller supplies fresh authorized HSS vector bound to the expected
    /// IMSI, serving PLMN and eKSI. No SIM keys accepted over S1AP.
    pub fn begin(
        initial: InitialUeMessage,
        mme_ue_id: u32,
        expected: &Supi,
        serving: &Plmn,
        eksi: u8,
        vector: &EpsVector,
    ) -> Result<(Self, DownlinkNasTransport)> {
        Self::begin_inner(
            initial, mme_ue_id, expected, serving, eksi, vector, false, false,
        )
    }
    /// Auth-only path allows recognized optional capability fields from a real
    /// LTE UE. Does not authorize PDN/session creation or ignore requested services.
    pub fn begin_authentication_only(
        initial: InitialUeMessage,
        mme_ue_id: u32,
        expected: &Supi,
        serving: &Plmn,
        eksi: u8,
        vector: &EpsVector,
    ) -> Result<(Self, DownlinkNasTransport)> {
        Self::begin_inner(
            initial, mme_ue_id, expected, serving, eksi, vector, true, false,
        )
    }
    /// Fully decoded ordinary IPv4 PDN path: still must perform trusted
    /// subscription and genuine S11 allocation before access acceptance.
    pub fn begin_validated_attach(
        initial: InitialUeMessage,
        mme_ue_id: u32,
        expected: &Supi,
        serving: &Plmn,
        eksi: u8,
        vector: &EpsVector,
    ) -> Result<(Self, DownlinkNasTransport)> {
        icell_eps_nas::pdn::decode_request(
            AttachRequest::decode(&initial.nas)
                .map_err(|_| Error::Profile)?
                .esm_container,
        )
        .map_err(|_| Error::Profile)?;
        Self::begin_inner(
            initial, mme_ue_id, expected, serving, eksi, vector, true, true,
        )
    }
    fn begin_inner(
        initial: InitialUeMessage,
        mme_ue_id: u32,
        expected: &Supi,
        serving: &Plmn,
        eksi: u8,
        vector: &EpsVector,
        auth_only: bool,
        validated: bool,
    ) -> Result<(Self, DownlinkNasTransport)> {
        if mme_ue_id == 0
            || initial.enb_ue_id >= 1 << 24
            || initial.location.tai_plmn != *serving
            || initial.location.cgi_plmn != *serving
            || eksi > 6
        {
            return Err(Error::Profile);
        }
        if imsi_from_attach(&initial.nas)? != *expected {
            return Err(Error::Identity);
        }
        let a = AttachRequest::decode(&initial.nas).map_err(|_| Error::Profile)?;
        if a.nas_ksi != 7 || (!auth_only && a.network_capability.len() != 2) {
            return Err(Error::Profile);
        }
        let capabilities = security_capabilities(a.network_capability, a.optional_ies)?;
        let (state, action) = if validated {
            AttachLab::start_validated_initial(&initial.nas)
        } else if auth_only {
            AttachLab::start_authentication_only(&initial.nas)
        } else {
            AttachLab::start(&initial.nas)
        }
        .map_err(|_| Error::Profile)?;
        if action != Action::VerifyAuthentication {
            return Err(Error::State);
        }
        let nas =
            icell_eps_auth_nas::encode_authentication_request(eksi, &vector.rand, &vector.autn)
                .map_err(|_| Error::Profile)?;
        let down = DownlinkNasTransport {
            mme_ue_id,
            enb_ue_id: initial.enb_ue_id,
            nas,
        };
        Ok((
            Self {
                mme_ue_id,
                enb_ue_id: initial.enb_ue_id,
                location: initial.location,
                eksi,
                capabilities,
                xres: Zeroizing::new(vector.xres),
                kasme: Zeroizing::new(vector.kasme),
                state,
                step: Step::WaitRes,
                security: None,
                smc_uplink_count: None,
            },
            down,
        ))
    }
    fn correlate(&self, msg: &UplinkNasTransport) -> Result<()> {
        if msg.mme_ue_id != self.mme_ue_id
            || msg.enb_ue_id != self.enb_ue_id
            || msg.location != self.location
        {
            return Err(Error::Correlation);
        }
        Ok(())
    }
    fn reject<T>(&mut self, e: Error) -> Result<T> {
        self.step = Step::Failed;
        self.state.advance(Event::Denied);
        self.security = None;
        use zeroize::Zeroize;
        self.xres.zeroize();
        self.kasme.zeroize();
        Err(e)
    }
    pub fn receive_res(&mut self, msg: UplinkNasTransport) -> Result<DownlinkNasTransport> {
        if self.step != Step::WaitRes {
            return Err(Error::State);
        }
        if let Err(e) = self.correlate(&msg) {
            return self.reject(e);
        }
        let res = match icell_eps_auth_nas::decode_authentication_response(&msg.nas) {
            Ok(v) => v,
            Err(_) => return self.reject(Error::Authentication),
        };
        if res.len() != 8 || !bool::from(self.xres.as_slice().ct_eq(res)) {
            return self.reject(Error::Authentication);
        }
        use zeroize::Zeroize;
        self.xres.zeroize();
        if self.state.advance(Event::AuthenticationVerified) != Action::EstablishSecurity {
            return self.reject(Error::State);
        }
        let keys = match derive_nas_keys(&self.kasme, 2, 2) {
            Ok(k) => k,
            Err(_) => return self.reject(Error::Security),
        };
        let mut security = EpsSecurity::new_initial(keys, Role::Mme);
        let command = match icell_eps_auth_nas::encode_security_mode_command(
            self.eksi,
            &self.capabilities,
            false,
        ) {
            Ok(c) => c,
            Err(_) => return self.reject(Error::Security),
        };
        let nas = match security.protect_security_mode_command(&command) {
            Ok(c) => c,
            Err(_) => return self.reject(Error::Security),
        };
        self.security = Some(security);
        self.step = Step::WaitSmc;
        Ok(DownlinkNasTransport {
            mme_ue_id: self.mme_ue_id,
            enb_ue_id: self.enb_ue_id,
            nas,
        })
    }
    pub fn receive_smc_complete(&mut self, msg: UplinkNasTransport) -> Result<()> {
        if self.step != Step::WaitSmc {
            return Err(Error::State);
        }
        if let Err(e) = self.correlate(&msg) {
            return self.reject(e);
        }
        let Some(sec) = self.security.as_mut() else {
            return self.reject(Error::State);
        };
        let plain = match sec.unprotect_security_mode_complete(&msg.nas) {
            Ok(p) => p,
            Err(_) => return self.reject(Error::Security),
        };
        if icell_eps_auth_nas::decode_security_mode_complete(&plain).is_err() {
            return self.reject(Error::Security);
        }
        if self.state.advance(Event::SecurityEstablished) != Action::CheckSubscription {
            return self.reject(Error::State);
        }
        // TS 33.401 7.2.6.2: when NAS SMC establishes the context, use its
        // verified UL COUNT for KeNB, NOT any intervening ESM message COUNT.
        self.smc_uplink_count = sec.rx_count().checked_sub(1);
        self.step = Step::Authenticated;
        Ok(())
    }
    pub fn authenticated(&self) -> bool {
        self.step == Step::Authenticated
            && !matches!(self.state.phase(), Phase::Rejected)
            && self.security.as_ref().is_some_and(EpsSecurity::is_active)
    }
    pub fn advance_authorized(&mut self, event: Event) -> Result<Action> {
        if !self.authenticated() {
            return Err(Error::State);
        }
        let action = self.state.advance(event);
        if matches!(action, Action::Reject { .. } | Action::IgnoreTerminalEvent) {
            return Err(Error::State);
        }
        Ok(action)
    }
    pub fn protect_nas(&mut self, plain: &[u8]) -> Result<DownlinkNasTransport> {
        if !self.authenticated() {
            return Err(Error::State);
        }
        let nas = self
            .security
            .as_mut()
            .ok_or(Error::State)?
            .protect(plain)
            .map_err(|_| Error::Security)?;
        Ok(DownlinkNasTransport {
            mme_ue_id: self.mme_ue_id,
            enb_ue_id: self.enb_ue_id,
            nas,
        })
    }
    pub fn unprotect_nas(&mut self, msg: &UplinkNasTransport) -> Result<Vec<u8>> {
        if !self.authenticated() {
            return Err(Error::State);
        }
        self.correlate(msg)?;
        self.security
            .as_mut()
            .ok_or(Error::State)?
            .unprotect(&msg.nas)
            .map_err(|_| Error::Security)
    }
    pub fn kenb(&self) -> Result<Zeroizing<[u8; 32]>> {
        if !self.authenticated() {
            return Err(Error::State);
        }
        let count = self.smc_uplink_count.ok_or(Error::State)?;
        Ok(Zeroizing::new(
            icell_eps_security::derive_kenb(&self.kasme, count).map_err(|_| Error::Security)?,
        ))
    }
    pub fn enb_ue_id(&self) -> u32 {
        self.enb_ue_id
    }
    pub fn s1_security_capability(&self) -> (u16, u16) {
        (
            (u16::from(self.capabilities[0] & 0x7f)) << 9,
            (u16::from(self.capabilities[1] & 0x7f)) << 9,
        )
    }
    pub fn phase(&self) -> Phase {
        self.state.phase()
    }
}

/// TS24.301 9.9.3.34/36 maps the UE network capability security part to
/// replayed EPS/UTRA/Gb algorithms. TS24.008 10.5.5.12 defines GEA flags.
pub fn security_capabilities(network: &[u8], mut optional: &[u8]) -> Result<Vec<u8>> {
    if network.len() < 2 || network[0] & 0x20 == 0 || network[1] & 0x20 == 0 || network.len() == 3 {
        return Err(Error::Profile);
    }
    let mut gea = 0;
    let mut seen = std::collections::HashSet::new();
    while !optional.is_empty() {
        let id = optional[0];
        let code = if id >= 0x80 { id & 0xf0 } else { id };
        if !seen.insert(code) {
            return Err(Error::Profile);
        }
        let (skip, body) = match code {
            0x19 => (4, None),
            0x52 | 0x13 => (6, None),
            0x5c => (3, None),
            0x90 | 0xf0 | 0xd0 | 0xe0 | 0xc0 => (1, None),
            0x50 | 0x31 | 0x11 | 0x20 | 0x40 | 0x5d => {
                if optional.len() < 2 {
                    return Err(Error::Profile);
                }
                let len = optional[1] as usize;
                if optional.len() < len + 2 {
                    return Err(Error::Profile);
                }
                (len + 2, Some(&optional[2..len + 2]))
            }
            _ => return Err(Error::Profile),
        };
        if optional.len() < skip {
            return Err(Error::Profile);
        }
        if id == 0x31 {
            let b = body.ok_or(Error::Profile)?;
            if !(2..=8).contains(&b.len()) {
                return Err(Error::Profile);
            }
            gea = ((b[0] & 0x80) >> 1) | ((b[1] & 0x7e) >> 1);
        }
        optional = &optional[skip..];
    }
    let mut cap = network[..2].to_vec();
    let uea = network.get(2).copied().unwrap_or(0);
    let uia = network.get(3).copied().unwrap_or(0) & 0x7f;
    if uea != 0 || uia != 0 || gea != 0 {
        cap.extend([uea, uia]);
    }
    if gea != 0 {
        cap.push(gea);
    }
    Ok(cap)
}
