#![forbid(unsafe_code)]
pub mod bearer;
pub mod gateway;
use bearer::BearerBackend;
use icell_eps_nas::{
    attach_accept::{self, AttachAccept, DefaultBearer, Guti},
    pdn, AttachRequest,
};
use icell_gtpv2c::{s11::EstablishedS11, Fteid};
use icell_hss_diameter::EpsVector;
use icell_identity::{Plmn, Supi};
use icell_mme_state::{Action, Event};
use icell_s1ap::{
    auth::MmeAuthentication, InitialUeMessage, SetupRequest, SetupResponse, UplinkNasTransport,
};
use ran_codec::s1context::{
    decode_initial_context_setup_response, encode_initial_context_setup_request, ErabSetup,
    InitialContextSetupRequest,
};
use std::io;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    SetupComplete,
    AuthenticationChallenge,
    SecurityModeCommand,
    SecurityVerified,
    EsmInformationRequest,
    InitialContextSetup,
    AccessCompletionPending,
    UeCapabilityReceived,
    Attached,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Config,
    Setup,
    Authentication,
    Security,
    State,
    Scope,
    RandomUnavailable,
    SequenceExhausted,
    Codec,
    Bearer,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MME authentication endpoint: {self:?}")
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;
pub struct Output {
    pub stream: u16,
    pub payload: Vec<u8>,
    pub status: Status,
}
#[derive(Clone)]
pub struct Profile {
    pub plmn: Plmn,
    pub enb_id: u32,
    pub tac: u16,
    pub mme_group: u16,
    pub mme_code: u8,
    pub relative_capacity: u8,
    pub imsi: Supi,
}
impl Profile {
    pub fn from_config(
        c: &icell_config::Config,
        enb_id: u32,
        mme_group: u16,
        mme_code: u8,
    ) -> Result<Self> {
        c.ensure_synthetic_subscriber().map_err(|_| Error::Config)?;
        let plmn = Plmn::new(&c.network.mcc, &c.network.mnc).map_err(|_| Error::Config)?;
        let imsi = Supi::from_imsi(&c.imsi()).map_err(|_| Error::Config)?;
        if enb_id >= 1 << 20 || c.network.tac > u16::MAX as u32 {
            return Err(Error::Config);
        }
        Ok(Self {
            plmn,
            enb_id,
            tac: c.network.tac as u16,
            mme_group,
            mme_code,
            relative_capacity: c.network.relative_capacity,
            imsi,
        })
    }
}
pub struct Mme {
    profile: Profile,
    key: Zeroizing<[u8; 16]>,
    opc: Zeroizing<[u8; 16]>,
    sqn: u64,
    state: Stage,
    ue_stream: Option<u16>,
    auth: Option<MmeAuthentication>,
    full: Option<FullAttach>,
}
struct FullAttach {
    backend: Box<dyn BearerBackend>,
    apn: String,
    request: Option<pdn::PdnRequest>,
    cell: u32,
    session: Option<EstablishedS11>,
    radio: Option<Fteid>,
    ue_complete: bool,
    capability_seen: bool,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Setup,
    Initial,
    Res,
    Smc,
    Info,
    Access,
    Attached,
    Verified,
    Failed,
}
impl Mme {
    pub fn new(profile: Profile, key: [u8; 16], opc: [u8; 16], sqn: u64) -> Result<Self> {
        let key = Zeroizing::new(key);
        let opc = Zeroizing::new(opc);
        if !matches!(profile.plmn.mcc(), "001" | "999")
            || profile.enb_id >= 1 << 20
            || profile.imsi.imsi().len() != 15
            || !profile.imsi.imsi().starts_with(&format!(
                "{}{}",
                profile.plmn.mcc(),
                profile.plmn.mnc()
            ))
            || sqn >= 1 << 48
        {
            return Err(Error::Config);
        }
        Ok(Self {
            profile,
            key,
            opc,
            sqn,
            state: Stage::Setup,
            ue_stream: None,
            auth: None,
            full: None,
        })
    }
    /// Explicit opt-in. Authorization is bound to configured synthetic IMSI/APN
    /// and actual successful S11 responses from the provided backend.
    pub fn enable_full_attach(&mut self, apn: &str, backend: Box<dyn BearerBackend>) -> Result<()> {
        if self.state != Stage::Setup
            || self.full.is_some()
            || apn.is_empty()
            || apn.len() > 63
            || !apn
                .split('.')
                .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err(Error::Config);
        }
        self.full = Some(FullAttach {
            backend,
            apn: apn.to_ascii_lowercase(),
            request: None,
            cell: 0,
            session: None,
            radio: None,
            ue_complete: false,
            capability_seen: false,
        });
        Ok(())
    }
    pub fn attached(&self) -> bool {
        self.state == Stage::Attached
    }
    pub fn release(&mut self) -> Result<()> {
        if let Some(f) = self.full.as_mut() {
            if let Some(s) = f.session.as_ref() {
                f.backend.delete(s)?;
                f.session = None;
            }
            f.radio = None;
        }
        self.state = Stage::Failed;
        self.auth = None;
        Ok(())
    }
    fn vector(&mut self) -> Result<EpsVector> {
        if self.sqn >= ((1u64 << 48) - 1) {
            return Err(Error::SequenceExhausted);
        }
        self.sqn += 1;
        let sqn: [u8; 6] = self.sqn.to_be_bytes()[2..].try_into().unwrap();
        let mut rand = [0; 16];
        getrandom::getrandom(&mut rand).map_err(|_| Error::RandomUnavailable)?;
        let amf = [0x80, 0];
        let m = icell_aka::milenage(&self.key, &self.opc, &rand, &sqn, &amf);
        let autn = icell_aka::autn(&sqn, &amf, &m);
        let kasme = icell_eps_security::derive_kasme(
            &m.ck,
            &m.ik,
            self.profile.plmn.mcc(),
            self.profile.plmn.mnc(),
            autn[..6].try_into().unwrap(),
        )
        .map_err(|_| Error::Security)?;
        Ok(EpsVector {
            rand,
            xres: m.res,
            autn,
            kasme,
        })
    }
    pub fn verified(&self) -> bool {
        self.state == Stage::Verified
            && self
                .auth
                .as_ref()
                .is_some_and(MmeAuthentication::authenticated)
    }
    pub fn handle(&mut self, stream: u16, wire: &[u8]) -> Result<Output> {
        let result = self.inner(stream, wire);
        if result.is_err() {
            let _ = self.release();
            self.state = Stage::Failed;
            self.auth = None;
            self.key.zeroize();
            self.opc.zeroize();
        }
        result
    }
    fn inner(&mut self, stream: u16, wire: &[u8]) -> Result<Output> {
        match self.state {
            Stage::Setup => {
                if stream != 0 {
                    return Err(Error::Scope);
                }
                let req = SetupRequest::decode(wire).map_err(|_| Error::Codec)?;
                if req.plmn != self.profile.plmn
                    || req.enb_id != self.profile.enb_id
                    || req.tac != self.profile.tac
                {
                    return Err(Error::Setup);
                }
                let resp = SetupResponse {
                    plmn: self.profile.plmn.clone(),
                    group_id: self.profile.mme_group,
                    mme_code: self.profile.mme_code,
                    capacity: self.profile.relative_capacity,
                }
                .encode()
                .map_err(|_| Error::Codec)?;
                self.state = Stage::Initial;
                Ok(Output {
                    stream,
                    payload: resp,
                    status: Status::SetupComplete,
                })
            }
            Stage::Initial => {
                if stream == 0 {
                    return Err(Error::Scope);
                }
                let req = InitialUeMessage::decode(wire).map_err(|_| Error::Codec)?;
                if req.location.tai_plmn != self.profile.plmn
                    || req.location.cgi_plmn != self.profile.plmn
                    || req.location.tac != self.profile.tac
                    || req.location.cell_id >> 8 != self.profile.enb_id
                    || icell_s1ap::auth::imsi_from_attach(&req.nas)
                        .map_err(|_| Error::Authentication)?
                        != self.profile.imsi
                {
                    return Err(Error::Scope);
                }
                if let Some(full) = self.full.as_mut() {
                    let a = AttachRequest::decode(&req.nas).map_err(|_| Error::Codec)?;
                    let pdn = pdn::decode_request(a.esm_container).map_err(|_| Error::Codec)?;
                    if pdn.apn.as_deref().is_some_and(|a| a != full.apn) {
                        return Err(Error::Scope);
                    }
                    full.request = Some(pdn);
                    full.cell = req.location.cell_id;
                }
                let mut v = self.vector()?;
                let result = if self.full.is_some() {
                    MmeAuthentication::begin_validated_attach(
                        req,
                        1,
                        &self.profile.imsi,
                        &self.profile.plmn,
                        1,
                        &v,
                    )
                } else {
                    MmeAuthentication::begin_authentication_only(
                        req,
                        1,
                        &self.profile.imsi,
                        &self.profile.plmn,
                        1,
                        &v,
                    )
                };
                v.rand.zeroize();
                v.xres.zeroize();
                v.autn.zeroize();
                v.kasme.zeroize();
                let (auth, challenge) = result.map_err(|_| Error::Authentication)?;
                self.auth = Some(auth);
                self.ue_stream = Some(stream);
                self.state = Stage::Res;
                Ok(Output {
                    stream,
                    payload: challenge.encode().map_err(|_| Error::Codec)?,
                    status: Status::AuthenticationChallenge,
                })
            }
            Stage::Res => {
                if Some(stream) != self.ue_stream {
                    return Err(Error::Scope);
                }
                let up = UplinkNasTransport::decode(wire).map_err(|_| Error::Codec)?;
                let smc = self
                    .auth
                    .as_mut()
                    .ok_or(Error::State)?
                    .receive_res(up)
                    .map_err(|_| Error::Authentication)?;
                self.state = Stage::Smc;
                Ok(Output {
                    stream,
                    payload: smc.encode().map_err(|_| Error::Codec)?,
                    status: Status::SecurityModeCommand,
                })
            }
            Stage::Smc => {
                if Some(stream) != self.ue_stream {
                    return Err(Error::Scope);
                }
                let up = UplinkNasTransport::decode(wire).map_err(|_| Error::Codec)?;
                self.auth
                    .as_mut()
                    .ok_or(Error::State)?
                    .receive_smc_complete(up)
                    .map_err(|_| Error::Security)?;
                self.state = Stage::Verified;
                self.key.zeroize();
                self.opc.zeroize();
                if !self.verified() {
                    return Err(Error::State);
                }
                if let Some(full) = self.full.as_ref() {
                    let request = full.request.as_ref().ok_or(Error::State)?;
                    if request.information_transfer {
                        let plain = pdn::encode_information_request(request.pti)
                            .map_err(|_| Error::Codec)?;
                        let down = self
                            .auth
                            .as_mut()
                            .ok_or(Error::State)?
                            .protect_nas(&plain)
                            .map_err(|_| Error::Security)?;
                        self.state = Stage::Info;
                        return Ok(Output {
                            stream,
                            payload: down.encode().map_err(|_| Error::Codec)?,
                            status: Status::EsmInformationRequest,
                        });
                    }
                    return self.initial_context(stream);
                }
                Ok(Output {
                    stream,
                    payload: Vec::new(),
                    status: Status::SecurityVerified,
                })
            }
            Stage::Info => {
                if Some(stream) != self.ue_stream {
                    return Err(Error::Scope);
                }
                let up = UplinkNasTransport::decode(wire).map_err(|_| Error::Codec)?;
                let plain = self
                    .auth
                    .as_mut()
                    .ok_or(Error::State)?
                    .unprotect_nas(&up)
                    .map_err(|_| Error::Security)?;
                let info = pdn::decode_information_response(&plain).map_err(|_| Error::Codec)?;
                let f = self.full.as_mut().ok_or(Error::State)?;
                let req = f.request.as_mut().ok_or(Error::State)?;
                if info.pti != req.pti || info.apn.as_deref().is_some_and(|a| a != f.apn) {
                    return Err(Error::Scope);
                }
                req.apn = info.apn.or(req.apn.take());
                req.pco = info.pco.or(req.pco.take());
                self.initial_context(stream)
            }
            Stage::Access => self.access_complete(stream, wire),
            _ => Err(Error::State),
        }
    }
    fn initial_context(&mut self, stream: u16) -> Result<Output> {
        let auth = self.auth.as_mut().ok_or(Error::State)?;
        let f = self.full.as_mut().ok_or(Error::State)?;
        let request = f.request.as_ref().ok_or(Error::State)?;
        if auth
            .advance_authorized(Event::SubscriptionAuthorized)
            .map_err(|_| Error::State)?
            != Action::CreateSession
        {
            return Err(Error::State);
        }
        let session = f.backend.create(&self.profile, &f.apn, f.cell)?;
        f.session = Some(session);
        if auth
            .advance_authorized(Event::SessionCreated)
            .map_err(|_| Error::State)?
            != Action::RequestInitialContextAndAttachAccept
        {
            return Err(Error::State);
        }
        let mut m_tmsi = [0; 4];
        getrandom::getrandom(&mut m_tmsi).map_err(|_| Error::RandomUnavailable)?;
        let m_tmsi = u32::from_be_bytes(m_tmsi).clamp(1, u32::MAX - 1);
        let nas = attach_accept::encode_attach_accept(&AttachAccept {
            plmn: self.profile.plmn.encode(),
            tac: self.profile.tac,
            t3412: 0x21,
            guti: Some(Guti {
                plmn: self.profile.plmn.encode(),
                mme_group_id: self.profile.mme_group,
                mme_code: self.profile.mme_code,
                m_tmsi,
            }),
            bearer: DefaultBearer {
                ebi: session.ebi,
                pti: request.pti,
                qci: 9,
                apn: f.apn.clone(),
                ipv4: session.paa,
            },
        })
        .map_err(|_| Error::Codec)?;
        let down = auth.protect_nas(&nas).map_err(|_| Error::Security)?;
        let (enc, int) = auth.s1_security_capability();
        let key = auth.kenb().map_err(|_| Error::Security)?;
        let ctx = InitialContextSetupRequest {
            mme_ue_id: down.mme_ue_id,
            enb_ue_id: down.enb_ue_id,
            ambr_downlink: 1_000_000,
            ambr_uplink: 1_000_000,
            security_encryption: enc,
            security_integrity: int,
            security_key: *key,
            bearer: ErabSetup {
                ebi: session.ebi,
                qci: 9,
                arp_priority: 9,
                uplink_ipv4: session.sgw_s1_user.ipv4,
                uplink_teid: session.sgw_s1_user.teid,
                nas: Some(down.nas),
            },
        };
        let payload = encode_initial_context_setup_request(&ctx).map_err(|_| Error::Codec)?;
        self.state = Stage::Access;
        Ok(Output {
            stream,
            payload,
            status: Status::InitialContextSetup,
        })
    }
    fn access_complete(&mut self, stream: u16, wire: &[u8]) -> Result<Output> {
        if Some(stream) != self.ue_stream {
            return Err(Error::Scope);
        }
        let auth = self.auth.as_mut().ok_or(Error::State)?;
        let f = self.full.as_mut().ok_or(Error::State)?;
        let session = f.session.as_ref().ok_or(Error::State)?;
        if let Ok(cap) = icell_s1ap::UeCapabilityInfo::decode(wire) {
            if f.capability_seen || cap.mme_ue_id != 1 || cap.enb_ue_id != auth.enb_ue_id() {
                return Err(Error::Scope);
            }
            f.capability_seen = true;
            return Ok(Output {
                stream,
                payload: Vec::new(),
                status: Status::UeCapabilityReceived,
            });
        }
        let action = if let Ok(response) = decode_initial_context_setup_response(wire) {
            if response.mme_ue_id != 1
                || response.enb_ue_id != auth.enb_ue_id()
                || response.ebi != session.ebi
                || f.radio.is_some()
            {
                return Err(Error::Scope);
            }
            let enb = Fteid {
                interface_type: 0,
                teid: response.downlink_teid,
                ipv4: response.downlink_ipv4,
            };
            if !std::net::Ipv4Addr::from(enb.ipv4).is_loopback() {
                return Err(Error::Scope);
            }
            f.radio = Some(enb);
            auth.advance_authorized(Event::RadioContextReady)
                .map_err(|_| Error::State)?
        } else {
            if f.ue_complete {
                return Err(Error::State);
            }
            let up = UplinkNasTransport::decode(wire).map_err(|_| Error::Codec)?;
            let plain = auth.unprotect_nas(&up).map_err(|_| Error::Security)?;
            let complete =
                attach_accept::decode_attach_complete(&plain).map_err(|_| Error::Codec)?;
            if complete.ebi != session.ebi || complete.pti != 0 {
                return Err(Error::Scope);
            }
            f.ue_complete = true;
            auth.advance_authorized(Event::UeAttachComplete)
                .map_err(|_| Error::State)?
        };
        if action == Action::ModifyBearer {
            f.backend.modify(session, f.radio.ok_or(Error::State)?)?;
            if auth
                .advance_authorized(Event::BearerModified)
                .map_err(|_| Error::State)?
                != Action::LabComplete
            {
                return Err(Error::State);
            }
            self.state = Stage::Attached;
            Ok(Output {
                stream,
                payload: Vec::new(),
                status: Status::Attached,
            })
        } else if action == Action::WaitForOtherCompletion {
            Ok(Output {
                stream,
                payload: Vec::new(),
                status: Status::AccessCompletionPending,
            })
        } else {
            Err(Error::State)
        }
    }
}
pub fn read_credential(name: &str) -> io::Result<Zeroizing<[u8; 16]>> {
    let s = Zeroizing::new(
        std::env::var(name)
            .map_err(|_| io::Error::other("missing explicit synthetic SIM credential"))?,
    );
    if s.len() != 32 || !s.is_ascii() {
        return Err(io::Error::other("invalid synthetic SIM credential"));
    }
    let mut key = Zeroizing::new([0; 16]);
    for (i, b) in key.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| io::Error::other("invalid synthetic SIM credential"))?;
    }
    Ok(key)
}
