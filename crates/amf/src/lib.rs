//! One explicit synthetic UE registration context bound to a real NGAP association.
#![forbid(unsafe_code)]
mod n4;
use icell_amf_nas::Controller;
use icell_amf_state::State;
use icell_auth::{AuthBackend, AuthService, Subscriber};
use icell_config::Config;
use icell_identity::{Guti, Supi};
use icell_nas_accept::{RegistrationAccept, Slice};
use icell_session::{Authorization, DnnPolicy, Manager, RanPeer, Slice as SessionSlice};
use icell_smf_session::{self as smf, AwaitingRan};
use ran_codec::{
    self as ran, context,
    nas::{self, DownlinkNasTransport, NrLocation},
    ng::{LabProfile, NgSetupResponseConfig},
};
use std::net::{Ipv4Addr, SocketAddrV4};
use zeroize::Zeroize;

#[derive(Debug)]
pub enum Error {
    Config,
    Codec(ran::Error),
    Authentication(icell_auth::Error),
    Nas(icell_amf_nas::Error),
    Session(icell_session::Error),
    Smf(smf::Error),
    N4(n4::Error),
    Correlation,
    State,
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AMF access: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<ran::Error> for Error {
    fn from(e: ran::Error) -> Self {
        Self::Codec(e)
    }
}
impl From<icell_amf_nas::Error> for Error {
    fn from(e: icell_amf_nas::Error) -> Self {
        Self::Nas(e)
    }
}
impl From<icell_session::Error> for Error {
    fn from(e: icell_session::Error) -> Self {
        Self::Session(e)
    }
}
impl From<smf::Error> for Error {
    fn from(e: smf::Error) -> Self {
        Self::Smf(e)
    }
}
impl From<n4::Error> for Error {
    fn from(e: n4::Error) -> Self {
        Self::N4(e)
    }
}
pub struct Output {
    pub stream: u16,
    pub payload: Vec<u8>,
    pub status: Status,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Setup,
    AuthenticationRequested,
    SecurityModeRequested,
    RegistrationAccept,
    InitialContextRequested,
    ContextEstablished,
    Registered,
    SessionSetupRequested,
    SessionActive,
}
struct Data {
    manager: Manager,
    authorization: Authorization,
    upf: SocketAddrV4,
    ran_peer: SocketAddrV4,
    n4_cp: SocketAddrV4,
    n4_up: SocketAddrV4,
    n4: Option<n4::Link>,
    external_upf: bool,
}
impl Data {
    fn delete_n4(&mut self) -> Result<(), Error> {
        if let Some(mut n4) = self.n4.take() {
            n4.delete()?;
        }
        Ok(())
    }
    fn rollback_n4(&mut self) {
        if self.delete_n4().is_err() {
            eprintln!("N4 cleanup could not confirm deletion; local isolated data gate closed");
        }
    }
}
pub struct Amf {
    profile: LabProfile,
    setup_response: Vec<u8>,
    serving_network: String,
    accept: RegistrationAccept,
    auth: Box<dyn AuthBackend>,
    guami: context::Guami,
    data: Option<Data>,
}
impl Amf {
    /// Trusted synthetic test provision; real subscriber persistence not yet wired.
    pub fn new(
        config: &Config,
        key: [u8; 16],
        opc: [u8; 16],
        next_sqn: u64,
    ) -> Result<Self, Error> {
        config
            .ensure_synthetic_subscriber()
            .map_err(|_| Error::Config)?;
        let serving_network = config
            .network
            .plmn()
            .map_err(|_| Error::Config)?
            .serving_network_name();
        let supi = Supi::from_imsi(&config.imsi()).map_err(|_| Error::Config)?;
        let mut auth = AuthService::new(1, 1, true);
        auth.provision(
            Subscriber::new(
                supi.clone(),
                key,
                opc,
                next_sqn,
                vec![serving_network.clone()],
            )
            .map_err(Error::Authentication)?,
        )
        .map_err(Error::Authentication)?;
        Self::new_with_auth(config, Box::new(auth))
    }

    /// Inject a trusted authenticated AUSF client; no long-term subscriber keys in AMF.
    pub fn new_with_auth(config: &Config, auth: Box<dyn AuthBackend>) -> Result<Self, Error> {
        config
            .ensure_synthetic_subscriber()
            .map_err(|_| Error::Config)?;
        let plmn = config.network.plmn().map_err(|_| Error::Config)?;
        let n = &config.network;
        let serving_network = plmn.serving_network_name();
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
        let supi = Supi::from_imsi(&config.imsi()).map_err(|_| Error::Config)?;
        // Single bounded context, synthetic temporary ID, not general allocation!
        let guti = Guti::new(
            plmn.clone(),
            n.amf_region_id,
            n.amf_set_id,
            n.amf_pointer,
            1,
        )
        .map_err(|_| Error::Config)?;
        let accept = RegistrationAccept::new(
            guti,
            plmn,
            n.tac_bytes(),
            Slice {
                sst: n.sst,
                sd: None,
            },
            1,
        )
        .map_err(|_| Error::Config)?;
        let guami = context::Guami {
            plmn: profile.plmn,
            region: n.amf_region_id,
            set_id: n.amf_set_id,
            pointer: n.amf_pointer,
        };
        // Data mode is enabled only by explicit distinct loopback endpoint
        // configuration. No socket or route outside the isolated fixture.
        let data = if let Some(upf) = config
            .planned
            .get("upf_gtpu")
            .copied()
            .filter(|upf| upf.ip().is_loopback() && config.ran.user_plane_peer.is_loopback())
        {
            if *upf.ip() == config.ran.user_plane_peer || upf.port() != 2152 {
                return Err(Error::Config);
            }
            let n4_cp = *config.planned.get("smf_pfcp").ok_or(Error::Config)?;
            let n4_up = *config.planned.get("upf_pfcp").ok_or(Error::Config)?;
            if n4_cp.port() != 8805
                || n4_up.port() != 8805
                || n4_cp == n4_up
                || !n4_cp.ip().is_loopback()
                || !n4_up.ip().is_loopback()
            {
                return Err(Error::Config);
            }
            let policy = DnnPolicy::new(
                &config.subscriber.dnn,
                SessionSlice {
                    sst: n.sst,
                    sd: None,
                },
                9,
            )?;
            Some(Data {
                manager: Manager::new(config.subscriber.ue_pool, config.subscriber.ue_prefix, 1)?,
                authorization: Authorization::from_trusted_policy(supi, policy),
                upf,
                ran_peer: SocketAddrV4::new(config.ran.user_plane_peer, 2152),
                n4_cp,
                n4_up,
                n4: None,
                external_upf: config.planned.contains_key("upf_dn_adapter"),
            })
        } else {
            None
        };
        Ok(Self {
            profile,
            setup_response,
            serving_network,
            accept,
            auth,
            guami,
            data,
        })
    }
    pub fn n3_addresses(&self) -> Option<(SocketAddrV4, SocketAddrV4)> {
        self.data.as_ref().map(|d| (d.upf, d.ran_peer))
    }
    pub fn external_upf(&self) -> bool {
        self.data.as_ref().is_some_and(|d| d.external_upf)
    }
    pub fn association(&mut self) -> Access<'_> {
        Access {
            amf: self,
            setup: false,
            ue: None,
        }
    }
}
struct Ue {
    ran_ue_id: u32,
    amf_ue_id: u64,
    stream: u16,
    controller: Controller,
    context_requested: bool,
    context_established: bool,
    pending: Option<AwaitingRan>,
    active: Option<icell_session::SessionKey>,
}
pub struct Access<'a> {
    amf: &'a mut Amf,
    setup: bool,
    ue: Option<Ue>,
}
impl Access<'_> {
    fn validate_location(&self, location: &NrLocation) -> Result<(), Error> {
        let profile = &self.amf.profile;
        if location.cgi_plmn != profile.plmn
            || location.tai_plmn != profile.plmn
            || location.tac != profile.tac
            || (location.nr_cell_id >> (36 - profile.gnb_id_bits)) != u64::from(profile.gnb_id)
        {
            return Err(Error::Correlation);
        }
        Ok(())
    }
    pub fn registered(&self) -> bool {
        self.ue
            .as_ref()
            .is_some_and(|ue| ue.controller.registered_supi().is_some())
    }
    pub fn active_manager(&self) -> Option<&Manager> {
        if !self.ue.as_ref().is_some_and(|ue| ue.active.is_some()) {
            return None;
        }
        self.amf
            .data
            .as_ref()
            .filter(|d| d.n4.as_ref().is_some_and(n4::Link::ready))
            .map(|d| &d.manager)
    }
    /// Stop the isolated user plane, delete PFCP session, and release local allocation.
    pub fn heartbeat_n4(&mut self) -> Result<(), Error> {
        let data = self.amf.data.as_mut().ok_or(Error::State)?;
        data.n4.as_mut().ok_or(Error::State)?.heartbeat()?;
        Ok(())
    }
    pub fn finish_data(&mut self) -> Result<(), Error> {
        let ue = self.ue.as_mut().ok_or(Error::State)?;
        let data = self.amf.data.as_mut().ok_or(Error::State)?;
        let key = ue.active.take().ok_or(Error::State)?;
        let result = data.delete_n4();
        data.manager.release(&key);
        result
    }
    pub fn handle(&mut self, stream: u16, packet: &[u8]) -> Result<Output, Error> {
        let pdu = ran::decode_pdu(packet)?;
        let pdu = match pdu {
            ran::Pdu::Initiating(message) => message,
            ran::Pdu::Successful(message) => {
                return self.handle_success(stream, packet, message.procedure);
            }
            _ => return Err(Error::State),
        };
        match pdu.procedure {
            ran::NG_SETUP => {
                if stream != 0 || self.setup {
                    return Err(Error::State);
                }
                ran::ng::validate_ng_setup_request(packet, &self.amf.profile)?;
                self.setup = true;
                Ok(Output {
                    stream,
                    payload: self.amf.setup_response.clone(),
                    status: Status::Setup,
                })
            }
            nas::INITIAL_UE_MESSAGE => {
                if !self.setup || self.ue.is_some() || stream == 0 {
                    return Err(Error::State);
                }
                let message = nas::decode_initial_ue_message(packet)?;
                self.validate_location(&message.location)?;
                let mut controller = Controller::default();
                let auth = controller.begin(
                    self.amf.auth.as_mut(),
                    &message.nas,
                    &self.amf.serving_network,
                )?;
                let ue = Ue {
                    ran_ue_id: message.ran_ue_id,
                    amf_ue_id: 1,
                    stream,
                    controller,
                    context_requested: false,
                    context_established: false,
                    pending: None,
                    active: None,
                };
                let response = downlink(&ue, auth, Status::AuthenticationRequested)?;
                self.ue = Some(ue);
                Ok(response)
            }
            nas::UPLINK_NAS_TRANSPORT => {
                let msg = nas::decode_uplink_nas_transport(packet)?;
                self.validate_location(&msg.location)?;
                let ue = self.ue.as_mut().ok_or(Error::State)?;
                correlate(ue, stream, msg.amf_ue_id, msg.ran_ue_id)?;
                match ue.controller.state() {
                    State::AwaitingAuthentication(_) => {
                        let nas = ue
                            .controller
                            .authentication_response(self.amf.auth.as_mut(), &msg.nas)?;
                        let status =
                            if matches!(ue.controller.state(), State::AwaitingAuthentication(_)) {
                                Status::AuthenticationRequested
                            } else {
                                Status::SecurityModeRequested
                            };
                        downlink(ue, nas, status)
                    }
                    State::AwaitingSecurityMode(_) => {
                        let nas = ue
                            .controller
                            .security_mode_complete(&msg.nas, &self.amf.accept)?;
                        if self.amf.data.is_none() {
                            return downlink(ue, nas, Status::RegistrationAccept);
                        }
                        // A real N2 initial context before PDU session setup. Use
                        // only key/capabilities derived from verified NAS security.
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
                        let bitmap = |value: u8| u16::from(value & 0x7f) << 9;
                        let mut req = context::InitialContextSetupRequest {
                            amf_ue_id: ue.amf_ue_id,
                            ran_ue_id: ue.ran_ue_id,
                            guami: self.amf.guami,
                            allowed_sst: self.amf.profile.sst,
                            allowed_sd: None,
                            security: context::SecurityCapabilities {
                                nr_encryption: bitmap(caps[0]),
                                nr_integrity: bitmap(caps[1]),
                                eutra_encryption: bitmap(*caps.get(2).unwrap_or(&0)),
                                eutra_integrity: bitmap(*caps.get(3).unwrap_or(&0)),
                            },
                            security_key: *key,
                            ambr: Some(context::Ambr {
                                downlink: 10_000_000,
                                uplink: 10_000_000,
                            }),
                            nas: Some(nas),
                        };
                        let payload = context::encode_initial_context_setup_request(&req);
                        req.security_key.zeroize();
                        let payload = payload?;
                        ue.context_requested = true;
                        Ok(Output {
                            stream,
                            payload,
                            status: Status::InitialContextRequested,
                        })
                    }
                    State::AwaitingRegistrationComplete(_) => {
                        ue.controller.registration_complete(&msg.nas)?;
                        Ok(Output {
                            stream,
                            payload: vec![],
                            status: Status::Registered,
                        })
                    }
                    State::Registered(_) => {
                        if !ue.context_established || ue.pending.is_some() || ue.active.is_some() {
                            return Err(Error::State);
                        }
                        let data = self.amf.data.as_mut().ok_or(Error::State)?;
                        let pending = smf::prepare(
                            &mut ue.controller,
                            &mut data.manager,
                            &msg.nas,
                            &data.authorization,
                        )?;
                        let pending = smf::build_accept(
                            &mut ue.controller,
                            &mut data.manager,
                            pending,
                            icell_nas_session::Ambr { unit: 6, value: 10 },
                        )?;
                        let resources = pending.resources();
                        let link = match n4::Link::establish(
                            data.n4_cp,
                            data.n4_up,
                            resources,
                            *data.upf.ip(),
                            *data.ran_peer.ip(),
                            data.external_upf,
                        ) {
                            Ok(link) => link,
                            Err(e) => {
                                smf::abort_awaiting(&mut data.manager, pending);
                                return Err(e.into());
                            }
                        };
                        data.n4 = Some(link);
                        let payload = context::encode_pdu_session_resource_setup_request(
                            &context::SessionSetupRequest {
                                amf_ue_id: ue.amf_ue_id,
                                ran_ue_id: ue.ran_ue_id,
                                psi: pending.session_id(),
                                sst: self.amf.profile.sst,
                                sd: None,
                                nas: Some(pending.nas().to_vec()),
                                uplink: context::Tunnel {
                                    ipv4: data.upf.ip().octets(),
                                    teid: resources.upf_teid,
                                },
                                qfi: resources.default_qfi,
                                five_qi: resources.default_five_qi,
                                arp_priority: 8,
                                ambr: Some(context::Ambr {
                                    downlink: 10_000_000,
                                    uplink: 10_000_000,
                                }),
                            },
                        );
                        match payload {
                            Ok(payload) => {
                                ue.pending = Some(pending);
                                Ok(Output {
                                    stream,
                                    payload,
                                    status: Status::SessionSetupRequested,
                                })
                            }
                            Err(e) => {
                                smf::abort_awaiting(&mut data.manager, pending);
                                data.rollback_n4();
                                Err(e.into())
                            }
                        }
                    }
                    _ => Err(Error::State),
                }
            }
            _ => Err(Error::State),
        }
    }
    fn handle_success(
        &mut self,
        stream: u16,
        packet: &[u8],
        procedure: u8,
    ) -> Result<Output, Error> {
        let ue = self.ue.as_mut().ok_or(Error::State)?;
        match procedure {
            context::INITIAL_CONTEXT_SETUP => {
                if !ue.context_requested || ue.context_established {
                    return Err(Error::State);
                }
                let r = context::decode_initial_context_setup_response(packet)?;
                correlate(ue, stream, r.amf_ue_id, r.ran_ue_id)?;
                ue.context_established = true;
                Ok(Output {
                    stream,
                    payload: vec![],
                    status: Status::ContextEstablished,
                })
            }
            context::PDU_SESSION_RESOURCE_SETUP => {
                let pending = ue.pending.take().ok_or(Error::State)?;
                let data = self.amf.data.as_mut().ok_or(Error::State)?;
                let result = (|| {
                    let r = context::decode_pdu_session_resource_setup_response(packet)?;
                    correlate(ue, stream, r.amf_ue_id, r.ran_ue_id)?;
                    if r.psi != pending.session_id()
                        || r.qfi != pending.resources().default_qfi
                        || Ipv4Addr::from(r.downlink.ipv4) != *data.ran_peer.ip()
                        || r.downlink.teid == 0
                    {
                        return Err(Error::Correlation);
                    }
                    Ok(RanPeer {
                        ip: Ipv4Addr::from(r.downlink.ipv4),
                        teid: r.downlink.teid,
                    })
                })();
                let ran = match result {
                    Ok(ran) => ran,
                    Err(e) => {
                        smf::abort_awaiting(&mut data.manager, pending);
                        data.rollback_n4();
                        return Err(e);
                    }
                };
                let Some(supi) = ue.controller.registered_supi() else {
                    smf::abort_awaiting(&mut data.manager, pending);
                    data.rollback_n4();
                    return Err(Error::State);
                };
                let key = match icell_session::SessionKey::new(supi.clone(), pending.session_id()) {
                    Ok(key) => key,
                    Err(e) => {
                        smf::abort_awaiting(&mut data.manager, pending);
                        data.rollback_n4();
                        return Err(e.into());
                    }
                };
                let n4_result = data
                    .n4
                    .as_mut()
                    .ok_or(Error::State)
                    .and_then(|n4| n4.activate(ran).map_err(Error::N4));
                if let Err(e) = n4_result {
                    smf::abort_awaiting(&mut data.manager, pending);
                    data.rollback_n4();
                    return Err(e);
                }
                if let Err(e) = smf::activate(&ue.controller, &mut data.manager, pending, ran) {
                    data.rollback_n4();
                    return Err(e.into());
                }
                ue.active = Some(key);
                Ok(Output {
                    stream,
                    payload: vec![],
                    status: Status::SessionActive,
                })
            }
            _ => Err(Error::State),
        }
    }
}
impl Drop for Access<'_> {
    fn drop(&mut self) {
        if let (Some(ue), Some(data)) = (self.ue.as_mut(), self.amf.data.as_mut()) {
            if let Some(pending) = ue.pending.take() {
                smf::abort_awaiting(&mut data.manager, pending);
            }
            if let Some(key) = ue.active.take() {
                data.manager.release(&key);
            }
            data.rollback_n4();
        }
    }
}
fn correlate(ue: &Ue, stream: u16, amf: u64, ran: u32) -> Result<(), Error> {
    if amf != ue.amf_ue_id || ran != ue.ran_ue_id || stream != ue.stream {
        Err(Error::Correlation)
    } else {
        Ok(())
    }
}
fn downlink(ue: &Ue, nas: Vec<u8>, status: Status) -> Result<Output, Error> {
    let payload = nas::encode_downlink_nas_transport(&DownlinkNasTransport {
        amf_ue_id: ue.amf_ue_id,
        ran_ue_id: ue.ran_ue_id,
        nas,
    })?;
    Ok(Output {
        stream: ue.stream,
        payload,
        status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use icell_identity::Suci;
    use icell_nas_header::registration::{
        KeySetId, RegistrationKind, RegistrationRequest, RegistrationType,
    };
    fn hex(s: &str) -> Vec<u8> {
        s.trim()
            .as_bytes()
            .chunks_exact(2)
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect()
    }
    fn initial(config: &Config) -> nas::InitialUeMessage {
        let plmn = config.network.plmn().unwrap();
        let identity = Suci::new_null(plmn.clone(), "0", &config.subscriber.msin)
            .unwrap()
            .encode();
        let request = RegistrationRequest::new(
            RegistrationType::new(RegistrationKind::Initial, false),
            KeySetId::NO_KEY,
            &identity,
            &[0x2e, 2, 0x20, 0x20],
        )
        .unwrap()
        .encode();
        nas::InitialUeMessage {
            ran_ue_id: 5,
            nas: request,
            location: NrLocation {
                cgi_plmn: plmn.encode(),
                nr_cell_id: u64::from(config.ran.gnb_id) << (36 - config.ran.gnb_id_bits),
                tai_plmn: plmn.encode(),
                tac: config.network.tac_bytes(),
                timestamp: None,
            },
            cause: nas::RrcCause::MoSignalling,
            ue_context_requested: true,
        }
    }
    #[test]
    fn rejects_unbound_initial_and_conflicting_ue_contexts() {
        let config = Config::example().unwrap();
        let mut amf = Amf::new(&config, [0x11; 16], [0x22; 16], 32).unwrap();
        let mut access = amf.association();
        let initial = initial(&config);
        let wire = nas::encode_initial_ue_message(&initial).unwrap();
        assert!(matches!(access.handle(1, &wire), Err(Error::State)));
        let setup = hex(include_str!("../../ran-codec/fixtures/lab-ng-request.hex"));
        assert!(matches!(access.handle(1, &setup), Err(Error::State)));
        assert_eq!(access.handle(0, &setup).unwrap().status, Status::Setup);
        assert!(matches!(access.handle(0, &wire), Err(Error::State)));
        let mut wrong = initial.clone();
        wrong.location.tac = [0, 0, 99];
        assert!(matches!(
            access.handle(1, &nas::encode_initial_ue_message(&wrong).unwrap()),
            Err(Error::Correlation)
        ));
        let auth = access.handle(1, &wire).unwrap();
        assert_eq!(auth.status, Status::AuthenticationRequested);
        assert_eq!(auth.stream, 1);
        let dl = nas::decode_downlink_nas_transport(&auth.payload).unwrap();
        assert_eq!(dl.ran_ue_id, 5);
        assert_eq!(dl.amf_ue_id, 1);
        assert!(matches!(access.handle(1, &wire), Err(Error::State)));
        let wrong = nas::UplinkNasTransport {
            amf_ue_id: 2,
            ran_ue_id: 5,
            nas: vec![0x7e, 0, 0x57],
            location: initial.location,
        };
        let wrong = nas::encode_uplink_nas_transport(&wrong).unwrap();
        assert!(matches!(access.handle(1, &wrong), Err(Error::Correlation)));
        assert!(!access.registered());
        assert!(access.active_manager().is_none());
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    #[test]
    fn access_drop_releases_active_tunnel() {
        let config = Config::parse(include_bytes!("../fixtures/integration-ue-data.json")).unwrap();
        let mut amf = Amf::new(&config, [0x11; 16], [0x22; 16], 32).unwrap();
        let key =
            icell_session::SessionKey::new(Supi::from_imsi(&config.imsi()).unwrap(), 1).unwrap();
        let data = amf.data.as_mut().unwrap();
        let resources = data
            .manager
            .prepare(
                key.clone(),
                &config.subscriber.dnn,
                SessionSlice {
                    sst: config.network.sst,
                    sd: None,
                },
                &data.authorization,
            )
            .unwrap();
        data.manager
            .activate(
                &key,
                RanPeer {
                    ip: *data.ran_peer.ip(),
                    teid: 1,
                },
            )
            .unwrap();
        assert!(data.manager.active_by_teid(resources.upf_teid).is_some());
        {
            let mut access = amf.association();
            access.ue = Some(Ue {
                ran_ue_id: 1,
                amf_ue_id: 1,
                stream: 1,
                controller: Controller::default(),
                context_requested: true,
                context_established: true,
                pending: None,
                active: Some(key),
            });
        }
        assert!(
            amf.data
                .as_ref()
                .unwrap()
                .manager
                .active_by_teid(resources.upf_teid)
                .is_none()
        );
    }
}

pub mod mobility;
