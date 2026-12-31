//! Multiple independent synthetic UE contexts on one authenticated lab RAN
//! association. Shared subscriber backend, session manager and PFCP client.
#![forbid(unsafe_code)]
use icell_amf_nas::Controller;
use icell_amf_state::State;
use icell_auth::{AuthService, Subscriber};
use icell_config::Config;
use icell_identity::{Guti, Plmn, Supi};
use icell_nas_accept::{RegistrationAccept, Slice};
use icell_pfcp_session as pfcp;
use icell_session::{
    Authorization, DnnPolicy, Manager, RanPeer, Resources, SessionKey, Slice as SmSlice,
};
use icell_smf_session::{self as smf, AwaitingRan};
use icell_upf::client::Client;
use ran_codec::{
    self as ran, context,
    nas::{self, DownlinkNasTransport, NrLocation},
    ng::{LabProfile, NgSetupResponseConfig},
};
use std::{
    collections::{BTreeMap, HashMap},
    net::Ipv4Addr,
};
use zeroize::Zeroize;

type Result<T> = std::result::Result<T, Error>;
#[derive(Debug)]
pub enum Error {
    Config,
    State,
    Correlation,
    Limit,
    Wire(ran::Error),
    Nas(icell_amf_nas::Error),
    Auth(icell_auth::Error),
    Session(icell_session::Error),
    Smf(smf::Error),
    Pfcp(icell_upf::Error),
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "multi-AMF: {self:?}")
    }
}
impl std::error::Error for Error {}
macro_rules! convert {
    ($src:ty,$var:ident) => {
        impl From<$src> for Error {
            fn from(e: $src) -> Self {
                Self::$var(e)
            }
        }
    };
}
convert!(ran::Error, Wire);
convert!(icell_amf_nas::Error, Nas);
convert!(icell_auth::Error, Auth);
convert!(icell_session::Error, Session);
convert!(smf::Error, Smf);
convert!(icell_upf::Error, Pfcp);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Setup,
    AuthenticationRequested,
    SecurityModeRequested,
    InitialContextRequested,
    ContextEstablished,
    Registered,
    SessionSetupRequested,
    SessionActive,
}
pub struct Output {
    pub stream: u16,
    pub payload: Vec<u8>,
    pub status: Status,
    pub amf_ue_id: Option<u64>,
}
struct Ue {
    ran: u32,
    amf: u64,
    stream: u16,
    controller: Controller,
    context_requested: bool,
    context_established: bool,
    pending: Option<(AwaitingRan, u64)>,
    active: Option<(SessionKey, u64)>,
}
pub struct MultiAmf {
    profile: LabProfile,
    setup_response: Vec<u8>,
    setup: bool,
    plmn: Plmn,
    snn: String,
    guami: context::Guami,
    auth: AuthService,
    policies: HashMap<Supi, Authorization>,
    manager: Manager,
    pfcp: Client,
    upf_n3: Ipv4Addr,
    ran_n3: Ipv4Addr,
    contexts: BTreeMap<u32, Ue>,
    next_amf: u64,
    max_ues: usize,
}
impl MultiAmf {
    pub fn new(
        config: &Config,
        subscribers: Vec<Supi>,
        key: [u8; 16],
        opc: [u8; 16],
        sqn: u64,
    ) -> Result<Self> {
        config
            .ensure_synthetic_subscriber()
            .map_err(|_| Error::Config)?;
        if !(2..=16).contains(&subscribers.len()) {
            return Err(Error::Config);
        }
        let plmn = config.network.plmn().map_err(|_| Error::Config)?;
        let prefix = format!("{}{}", plmn.mcc(), plmn.mnc());
        if subscribers
            .iter()
            .any(|s| s.imsi().len() != 15 || !s.imsi().starts_with(&prefix))
        {
            return Err(Error::Config);
        }
        let n = &config.network;
        let snn = plmn.serving_network_name();
        let profile = LabProfile {
            plmn: plmn.encode(),
            gnb_id: config.ran.gnb_id,
            gnb_id_bits: usize::from(config.ran.gnb_id_bits),
            tac: n.tac_bytes(),
            sst: n.sst,
        };
        let setup_response = ran::ng::encode_ng_setup_response(&NgSetupResponseConfig {
            plmn: profile.plmn,
            amf_name: n.amf_name.clone(),
            amf_region_id: n.amf_region_id,
            amf_set_id: n.amf_set_id,
            amf_pointer: n.amf_pointer,
            relative_capacity: n.relative_capacity,
            sst: n.sst,
        })?;
        let guami = context::Guami {
            plmn: profile.plmn,
            region: n.amf_region_id,
            set_id: n.amf_set_id,
            pointer: n.amf_pointer,
        };
        let max_ues = subscribers.len();
        let mut auth = AuthService::new(max_ues, max_ues, true);
        let mut policies = HashMap::new();
        let policy = DnnPolicy::new(
            &config.subscriber.dnn,
            SmSlice {
                sst: n.sst,
                sd: None,
            },
            9,
        )?;
        for supi in subscribers {
            if policies.contains_key(&supi) {
                return Err(Error::Config);
            }
            auth.provision(Subscriber::new(
                supi.clone(),
                key,
                opc,
                sqn,
                vec![snn.clone()],
            )?)?;
            policies.insert(
                supi.clone(),
                Authorization::from_trusted_policy(supi, policy.clone()),
            );
        }
        let manager = Manager::new(
            config.subscriber.ue_pool,
            config.subscriber.ue_prefix,
            max_ues,
        )?;
        let n4_cp = *config.planned.get("smf_pfcp").ok_or(Error::Config)?;
        let n4_up = *config.planned.get("upf_pfcp").ok_or(Error::Config)?;
        let upf = *config.planned.get("upf_gtpu").ok_or(Error::Config)?;
        let ran_n3 = config.ran.user_plane_peer;
        if n4_cp.port() != 8805
            || n4_up.port() != 8805
            || upf.port() != 2152
            || !n4_cp.ip().is_loopback()
            || !n4_up.ip().is_loopback()
            || !upf.ip().is_loopback()
            || !ran_n3.is_loopback()
            || *upf.ip() == ran_n3
        {
            return Err(Error::Config);
        }
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Config)?
            .as_secs();
        let pfcp = Client::connect(n4_cp, n4_up, unix.wrapping_add(2_208_988_800) as u32)?;
        Ok(Self {
            profile,
            setup_response,
            setup: false,
            plmn,
            snn,
            guami,
            auth,
            policies,
            manager,
            pfcp,
            upf_n3: *upf.ip(),
            ran_n3,
            contexts: BTreeMap::new(),
            next_amf: 1,
            max_ues,
        })
    }
    pub fn active_count(&self) -> usize {
        self.contexts
            .values()
            .filter(|ue| ue.active.is_some())
            .count()
    }
    pub fn registered_count(&self) -> usize {
        self.contexts
            .values()
            .filter(|ue| ue.controller.registered_supi().is_some())
            .count()
    }
    pub fn heartbeat(&mut self) -> Result<()> {
        Ok(self.pfcp.heartbeat()?)
    }
    pub fn handle(&mut self, stream: u16, wire: &[u8]) -> Result<Output> {
        match ran::decode_pdu(wire)? {
            ran::Pdu::Initiating(message) => match message.procedure {
                ran::NG_SETUP => {
                    if self.setup || stream != 0 {
                        return Err(Error::State);
                    }
                    ran::ng::validate_ng_setup_request(wire, &self.profile)?;
                    self.setup = true;
                    Ok(Output {
                        stream,
                        payload: self.setup_response.clone(),
                        status: Status::Setup,
                        amf_ue_id: None,
                    })
                }
                nas::INITIAL_UE_MESSAGE => self.initial(stream, wire),
                nas::UPLINK_NAS_TRANSPORT => self.uplink(stream, wire),
                _ => Err(Error::State),
            },
            ran::Pdu::Successful(message) => self.success(stream, wire, message.procedure),
            _ => Err(Error::State),
        }
    }
    fn initial(&mut self, stream: u16, wire: &[u8]) -> Result<Output> {
        if !self.setup || stream == 0 || self.contexts.len() >= self.max_ues {
            return Err(Error::Limit);
        }
        let msg = nas::decode_initial_ue_message(wire)?;
        location(&self.profile, &msg.location)?;
        if self.contexts.contains_key(&msg.ran_ue_id) {
            return Err(Error::Correlation);
        }
        let amf = self.next_amf;
        self.next_amf = amf
            .checked_add(1)
            .filter(|id| *id <= u32::MAX as u64)
            .ok_or(Error::Limit)?;
        let mut controller = Controller::default();
        let auth = controller.begin(&mut self.auth, &msg.nas, &self.snn)?;
        let ue = Ue {
            ran: msg.ran_ue_id,
            amf,
            stream,
            controller,
            context_requested: false,
            context_established: false,
            pending: None,
            active: None,
        };
        let out = downlink(&ue, auth, Status::AuthenticationRequested)?;
        self.contexts.insert(ue.ran, ue);
        Ok(out)
    }
    fn uplink(&mut self, stream: u16, wire: &[u8]) -> Result<Output> {
        let msg = nas::decode_uplink_nas_transport(wire)?;
        location(&self.profile, &msg.location)?;
        let ue = self
            .contexts
            .get_mut(&msg.ran_ue_id)
            .ok_or(Error::Correlation)?;
        correlate(ue, stream, msg.amf_ue_id, msg.ran_ue_id)?;
        match ue.controller.state() {
            State::AwaitingAuthentication(_) => {
                let nas = ue
                    .controller
                    .authentication_response(&mut self.auth, &msg.nas)?;
                let status = if matches!(ue.controller.state(), State::AwaitingAuthentication(_)) {
                    Status::AuthenticationRequested
                } else {
                    Status::SecurityModeRequested
                };
                downlink(ue, nas, status)
            }
            State::AwaitingSecurityMode(_) => {
                let accept = RegistrationAccept::new(
                    Guti::new(
                        self.plmn.clone(),
                        self.guami.region,
                        self.guami.set_id,
                        self.guami.pointer,
                        ue.amf as u32,
                    )
                    .map_err(|_| Error::Config)?,
                    self.plmn.clone(),
                    self.profile.tac,
                    Slice {
                        sst: self.profile.sst,
                        sd: None,
                    },
                    1,
                )
                .map_err(|_| Error::Config)?;
                let nas = ue.controller.security_mode_complete(&msg.nas, &accept)?;
                let key = ue
                    .controller
                    .take_access_security_key()
                    .ok_or(Error::State)?;
                let caps = ue
                    .controller
                    .verified_ue_security_capabilities()
                    .ok_or(Error::State)?;
                if caps.len() < 2 {
                    return Err(Error::State);
                }
                let bitmap = |v: u8| u16::from(v & 0x7f) << 9;
                let mut request = context::InitialContextSetupRequest {
                    amf_ue_id: ue.amf,
                    ran_ue_id: ue.ran,
                    guami: self.guami,
                    allowed_sst: self.profile.sst,
                    allowed_sd: None,
                    security: context::SecurityCapabilities {
                        nr_encryption: bitmap(caps[0]),
                        nr_integrity: bitmap(caps[1]),
                        eutra_encryption: bitmap(*caps.get(2).unwrap_or(&0)),
                        eutra_integrity: bitmap(*caps.get(3).unwrap_or(&0)),
                    },
                    security_key: *key,
                    ambr: Some(context::Ambr {
                        uplink: 10_000_000,
                        downlink: 10_000_000,
                    }),
                    nas: Some(nas),
                };
                let payload = context::encode_initial_context_setup_request(&request);
                request.security_key.zeroize();
                ue.context_requested = true;
                Ok(out(ue, payload?, Status::InitialContextRequested))
            }
            State::AwaitingRegistrationComplete(_) => {
                ue.controller.registration_complete(&msg.nas)?;
                let supi = ue.controller.registered_supi().ok_or(Error::State)?;
                if !self.policies.contains_key(supi) {
                    return Err(Error::Correlation);
                }
                Ok(out(ue, vec![], Status::Registered))
            }
            State::Registered(_) => {
                if !ue.context_established || ue.pending.is_some() || ue.active.is_some() {
                    return Err(Error::State);
                }
                let supi = ue.controller.registered_supi().ok_or(Error::State)?;
                let policy = self.policies.get(supi).ok_or(Error::Correlation)?;
                let pending =
                    smf::prepare(&mut ue.controller, &mut self.manager, &msg.nas, policy)?;
                let pending = smf::build_accept(
                    &mut ue.controller,
                    &mut self.manager,
                    pending,
                    icell_nas_session::Ambr { unit: 6, value: 10 },
                )?;
                let r = pending.resources();
                let seid = match self
                    .pfcp
                    .establish(u64::from(r.upf_teid), drop_rules(r, self.upf_n3))
                {
                    Ok(seid) => seid,
                    Err(e) => {
                        smf::abort_awaiting(&mut self.manager, pending);
                        return Err(e.into());
                    }
                };
                let payload = context::encode_pdu_session_resource_setup_request(
                    &context::SessionSetupRequest {
                        amf_ue_id: ue.amf,
                        ran_ue_id: ue.ran,
                        psi: pending.session_id(),
                        sst: self.profile.sst,
                        sd: None,
                        nas: Some(pending.nas().to_vec()),
                        uplink: context::Tunnel {
                            ipv4: self.upf_n3.octets(),
                            teid: r.upf_teid,
                        },
                        qfi: r.default_qfi,
                        five_qi: r.default_five_qi,
                        arp_priority: 8,
                        ambr: Some(context::Ambr {
                            uplink: 10_000_000,
                            downlink: 10_000_000,
                        }),
                    },
                );
                match payload {
                    Ok(payload) => {
                        ue.pending = Some((pending, seid));
                        Ok(out(ue, payload, Status::SessionSetupRequested))
                    }
                    Err(e) => {
                        let _ = self.pfcp.delete(seid);
                        smf::abort_awaiting(&mut self.manager, pending);
                        Err(e.into())
                    }
                }
            }
            _ => Err(Error::State),
        }
    }
    fn success(&mut self, stream: u16, wire: &[u8], procedure: u8) -> Result<Output> {
        match procedure {
            context::INITIAL_CONTEXT_SETUP => {
                let r = context::decode_initial_context_setup_response(wire)?;
                let ue = self
                    .contexts
                    .get_mut(&r.ran_ue_id)
                    .ok_or(Error::Correlation)?;
                correlate(ue, stream, r.amf_ue_id, r.ran_ue_id)?;
                if !ue.context_requested || ue.context_established {
                    return Err(Error::State);
                }
                ue.context_established = true;
                Ok(out(ue, vec![], Status::ContextEstablished))
            }
            context::PDU_SESSION_RESOURCE_SETUP => {
                let r = context::decode_pdu_session_resource_setup_response(wire)?;
                let ue = self
                    .contexts
                    .get_mut(&r.ran_ue_id)
                    .ok_or(Error::Correlation)?;
                correlate(ue, stream, r.amf_ue_id, r.ran_ue_id)?;
                let (pending, seid) = ue.pending.take().ok_or(Error::State)?;
                if r.psi != pending.session_id()
                    || r.qfi != pending.resources().default_qfi
                    || Ipv4Addr::from(r.downlink.ipv4) != self.ran_n3
                    || r.downlink.teid == 0
                {
                    let _ = self.pfcp.delete(seid);
                    smf::abort_awaiting(&mut self.manager, pending);
                    return Err(Error::Correlation);
                }
                let supi = match ue.controller.registered_supi() {
                    Some(supi) => supi.clone(),
                    None => {
                        let _ = self.pfcp.delete(seid);
                        smf::abort_awaiting(&mut self.manager, pending);
                        return Err(Error::State);
                    }
                };
                let key = match SessionKey::new(supi, pending.session_id()) {
                    Ok(key) => key,
                    Err(e) => {
                        let _ = self.pfcp.delete(seid);
                        smf::abort_awaiting(&mut self.manager, pending);
                        return Err(e.into());
                    }
                };
                let ran = RanPeer {
                    ip: self.ran_n3,
                    teid: r.downlink.teid,
                };
                if let Err(e) = self.pfcp.modify(seid, forward_changes(ran)) {
                    let _ = self.pfcp.delete(seid);
                    smf::abort_awaiting(&mut self.manager, pending);
                    return Err(e.into());
                }
                if let Err(e) = smf::activate(&ue.controller, &mut self.manager, pending, ran) {
                    let _ = self.pfcp.delete(seid);
                    return Err(e.into());
                }
                ue.active = Some((key, seid));
                Ok(out(ue, vec![], Status::SessionActive))
            }
            _ => Err(Error::State),
        }
    }
    pub fn finish_all(&mut self) -> Result<()> {
        let mut result = Ok(());
        for ue in self.contexts.values_mut() {
            if let Some((p, s)) = ue.pending.take() {
                smf::abort_awaiting(&mut self.manager, p);
                if let Err(e) = self.pfcp.delete(s) {
                    result = Err(e.into());
                }
            }
            if let Some((key, s)) = ue.active.take() {
                self.manager.release(&key);
                if let Err(e) = self.pfcp.delete(s) {
                    result = Err(e.into());
                }
            }
        }
        if self.pfcp.associated() {
            if let Err(e) = self.pfcp.release() {
                result = Err(e.into());
            }
        }
        result
    }
}
impl Drop for MultiAmf {
    fn drop(&mut self) {
        let _ = self.finish_all();
    }
}
fn location(profile: &LabProfile, loc: &NrLocation) -> Result<()> {
    if loc.cgi_plmn != profile.plmn
        || loc.tai_plmn != profile.plmn
        || loc.tac != profile.tac
        || loc.nr_cell_id >> (36 - profile.gnb_id_bits) != u64::from(profile.gnb_id)
    {
        Err(Error::Correlation)
    } else {
        Ok(())
    }
}
fn correlate(ue: &Ue, stream: u16, amf: u64, ran: u32) -> Result<()> {
    if stream != ue.stream || amf != ue.amf || ran != ue.ran {
        Err(Error::Correlation)
    } else {
        Ok(())
    }
}
fn out(ue: &Ue, payload: Vec<u8>, status: Status) -> Output {
    Output {
        stream: ue.stream,
        payload,
        status,
        amf_ue_id: Some(ue.amf),
    }
}
fn downlink(ue: &Ue, nas: Vec<u8>, status: Status) -> Result<Output> {
    Ok(out(
        ue,
        nas::encode_downlink_nas_transport(&DownlinkNasTransport {
            amf_ue_id: ue.amf,
            ran_ue_id: ue.ran,
            nas,
        })?,
        status,
    ))
}
fn drop_rules(r: Resources, upf: Ipv4Addr) -> pfcp::Rules {
    let qfi = Some(r.default_qfi);
    pfcp::Rules {
        pdrs: vec![
            pfcp::Pdr {
                id: 1,
                precedence: 100,
                pdi: pfcp::Pdi {
                    source: pfcp::Interface::Access,
                    fteid: Some(pfcp::FTeid {
                        teid: r.upf_teid,
                        ipv4: upf,
                    }),
                    ue: pfcp::UeAddress::Source(r.ue_ipv4),
                    qfi,
                },
                outer_removal: true,
                far_id: 1,
            },
            pfcp::Pdr {
                id: 2,
                precedence: 100,
                pdi: pfcp::Pdi {
                    source: pfcp::Interface::Core,
                    fteid: None,
                    ue: pfcp::UeAddress::Destination(r.ue_ipv4),
                    qfi,
                },
                outer_removal: false,
                far_id: 2,
            },
        ],
        fars: vec![
            pfcp::Far {
                id: 1,
                action: pfcp::Action::Drop,
            },
            pfcp::Far {
                id: 2,
                action: pfcp::Action::Drop,
            },
        ],
    }
}
fn forward_changes(ran: RanPeer) -> Vec<pfcp::Change> {
    vec![
        pfcp::Change::UpdateFar(pfcp::Far {
            id: 1,
            action: pfcp::Action::Forward {
                destination: pfcp::Interface::Core,
                outer: None,
            },
        }),
        pfcp::Change::UpdateFar(pfcp::Far {
            id: 2,
            action: pfcp::Action::Forward {
                destination: pfcp::Interface::Access,
                outer: Some(pfcp::FTeid {
                    teid: ran.teid,
                    ipv4: ran.ip,
                }),
            },
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn location_and_context_correlation_reject_cross_ue_inputs() {
        let profile = LabProfile {
            plmn: [0x99, 0xf9, 0x07],
            gnb_id: 1,
            gnb_id_bits: 32,
            tac: [0, 0, 1],
            sst: 1,
        };
        let mut loc = NrLocation {
            cgi_plmn: profile.plmn,
            nr_cell_id: 16,
            tai_plmn: profile.plmn,
            tac: profile.tac,
            timestamp: None,
        };
        assert!(location(&profile, &loc).is_ok());
        loc.nr_cell_id = 32;
        assert!(location(&profile, &loc).is_err());
        let ue = Ue {
            ran: 12,
            amf: 2,
            stream: 3,
            controller: Controller::default(),
            context_requested: false,
            context_established: false,
            pending: None,
            active: None,
        };
        assert!(correlate(&ue, 3, 2, 12).is_ok());
        assert!(correlate(&ue, 3, 1, 12).is_err());
        assert!(correlate(&ue, 3, 2, 11).is_err());
        assert!(correlate(&ue, 1, 2, 12).is_err());
    }
    #[test]
    fn each_tentative_session_starts_with_two_drop_rules() {
        let r = Resources {
            ue_ipv4: Ipv4Addr::new(10, 45, 0, 2),
            gateway: Ipv4Addr::new(10, 45, 0, 1),
            upf_teid: 7,
            default_five_qi: 9,
            default_qfi: 1,
        };
        let rules = drop_rules(r, Ipv4Addr::new(127, 0, 0, 2));
        assert!(rules.validate().is_ok());
        assert_eq!(rules.pdrs[0].pdi.ue, pfcp::UeAddress::Source(r.ue_ipv4));
        assert_eq!(
            rules.pdrs[1].pdi.ue,
            pfcp::UeAddress::Destination(r.ue_ipv4)
        );
        assert!(rules.fars.iter().all(|f| f.action == pfcp::Action::Drop));
    }
}

pub mod remote;
