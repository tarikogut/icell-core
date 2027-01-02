//! Multiple independent synthetic UE contexts on one authenticated lab RAN
//! association. Shared subscriber backend, session manager and PFCP client.
use icell_amf_nas::Controller;
use icell_amf_state::State;
use icell_auth::{AuthService, Subscriber};
use icell_config::Config;
use icell_identity::{Guti, Plmn, Supi};
use icell_nas_accept::{RegistrationAccept, Slice};
use icell_nas_session::{Accept, Ambr, Body, SessionMessage, Snssai, pco};
use icell_nas_transport::{Direction, Transport};
use icell_session::{Authorization, DnnPolicy, RanPeer, Slice as SmSlice};
use icell_smf_service::{Client, Lease, Prepare};
use ran_codec::{
    self as ran, context,
    nas::{self, DownlinkNasTransport, NrLocation},
    ng::{LabProfile, NgSetupResponseConfig},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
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
    Remote(icell_smf_service::Error),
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
convert!(icell_smf_service::Error, Remote);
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
    pending: Option<Lease>,
    active: Option<(Lease, RanPeer)>,
}
pub struct RemoteAmf {
    profile: LabProfile,
    setup_response: Vec<u8>,
    setup: bool,
    plmn: Plmn,
    snn: String,
    guami: context::Guami,
    auth: AuthService,
    policies: HashMap<Supi, Authorization>,
    smf: Client,
    upf_n3: Ipv4Addr,
    ran_n3: Ipv4Addr,
    contexts: BTreeMap<u32, Ue>,
    next_amf: u64,
    max_ues: usize,
    pcscf: Option<Ipv4Addr>,
}
impl RemoteAmf {
    pub fn new(
        config: &Config,
        subscribers: Vec<Supi>,
        key: [u8; 16],
        opc: [u8; 16],
        sqn: u64,
        smf: Client,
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
            if config.subscriber.dnn == "ims" { 5 } else { 9 },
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
        let upf = *config.planned.get("upf_gtpu").ok_or(Error::Config)?;
        let ran_n3 = config.ran.user_plane_peer;
        if upf.port() != 2152
            || !upf.ip().is_loopback()
            || !ran_n3.is_loopback()
            || *upf.ip() == ran_n3
        {
            return Err(Error::Config);
        }
        Ok(Self {
            profile,
            setup_response,
            setup: false,
            plmn,
            snn,
            guami,
            auth,
            policies,
            smf,
            upf_n3: *upf.ip(),
            ran_n3,
            contexts: BTreeMap::new(),
            next_amf: 1,
            max_ues,
            pcscf: None,
        })
    }
    /// Explicit synthetic IMS-access address; not an IMS-VoPS advertisement.
    pub fn with_pcscf(mut self, ip: Ipv4Addr) -> Result<Self> {
        pco::Response::new(ip).map_err(|_| Error::Config)?;
        self.pcscf = Some(ip);
        Ok(self)
    }
    pub fn active_count(&self) -> usize {
        self.contexts
            .values()
            .filter(|ue| ue.active.is_some())
            .count()
    }
    /// Verify independently confirmed owner and tunnel identities, not simply
    /// the number of populated slots. The returned proof contains no IDs.
    pub fn distinct_confirmed_four(&self) -> bool {
        self.distinct_confirmed(4)
    }
    pub fn distinct_confirmed_eight(&self) -> bool {
        self.distinct_confirmed(8)
    }
    pub fn distinct_confirmed_sixteen(&self) -> bool {
        self.distinct_confirmed(16)
    }
    fn distinct_confirmed(&self, expected: u8) -> bool {
        let owners = self.contexts.values().filter_map(|ue| {
            let (lease, ran) = ue.active.as_ref()?;
            let supi = ue.controller.registered_supi()?;
            Some((ue.amf, ue.ran, supi.imsi(), lease, *ran))
        });
        distinct_scale(owners, expected)
    }
    pub fn registered_count(&self) -> usize {
        self.contexts
            .values()
            .filter(|ue| ue.controller.registered_supi().is_some())
            .count()
    }
    pub fn heartbeat(&mut self) -> Result<()> {
        Ok(self.smf.heartbeat()?)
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
                let supi = ue.controller.registered_supi().ok_or(Error::State)?.clone();
                if !self.policies.contains_key(&supi) {
                    return Err(Error::Correlation);
                }
                let plain = ue.controller.open_registered_nas(&msg.nas)?;
                let transport = Transport::decode(&plain).map_err(|_| Error::State)?;
                let (sm, options) =
                    SessionMessage::decode_with_epco(transport.sm).map_err(|_| Error::State)?;
                if transport.direction != Direction::Uplink
                    || !transport.initial_request
                    || !matches!(sm.body, Body::EstablishmentRequest { .. })
                {
                    return Err(Error::State);
                }
                let dnn = transport.dnn.ok_or(Error::State)?;
                let slice = transport.slice.ok_or(Error::State)?;
                let lease = self.smf.prepare(Prepare {
                    imsi: supi.imsi().into(),
                    psi: transport.psi,
                    dnn: dnn.clone(),
                    sst: slice.sst,
                    sd: slice.sd,
                })?;
                let result = (|| {
                    if lease.imsi != supi.imsi()
                        || lease.psi != transport.psi
                        || lease.upf_teid == 0
                        || !(1..=63).contains(&lease.qfi)
                        || !lease.ue_ipv4.is_private()
                    {
                        return Err(Error::Correlation);
                    }
                    let pco = match options {
                        Some(pco::Options::Request(r)) => {
                            let negotiated = pco::negotiate(r, &dnn, true, self.pcscf)
                                .map_err(|_| Error::State)?;
                            if dnn == "ims" {
                                println!(
                                    "IMS ePCO P-CSCF requested {} supplied {}",
                                    r.pcscf_ipv4,
                                    negotiated.is_some()
                                );
                            }
                            negotiated.map(pco::Options::Response)
                        }
                        None => None,
                        _ => return Err(Error::State),
                    };
                    let sm = SessionMessage {
                        session_id: lease.psi,
                        transaction_id: sm.transaction_id,
                        body: Body::EstablishmentAccept(Accept {
                            ipv4: lease.ue_ipv4.octets(),
                            rule_id: 1,
                            qfi: lease.qfi,
                            downlink: Ambr { unit: 6, value: 10 },
                            uplink: Ambr { unit: 6, value: 10 },
                            dnn: Some(dnn),
                            snssai: Some(Snssai {
                                sst: slice.sst,
                                sd: slice.sd,
                            }),
                        }),
                    }
                    .encode_with_epco(pco)
                    .map_err(|_| Error::State)?;
                    let plain = Transport {
                        direction: Direction::Downlink,
                        psi: lease.psi,
                        initial_request: false,
                        dnn: None,
                        slice: None,
                        sm: &sm,
                    }
                    .encode()
                    .map_err(|_| Error::State)?;
                    let nas = ue.controller.protect_registered_nas(&plain)?;
                    Ok(context::encode_pdu_session_resource_setup_request(
                        &context::SessionSetupRequest {
                            amf_ue_id: ue.amf,
                            ran_ue_id: ue.ran,
                            psi: lease.psi,
                            sst: self.profile.sst,
                            sd: None,
                            nas: Some(nas),
                            uplink: context::Tunnel {
                                ipv4: self.upf_n3.octets(),
                                teid: lease.upf_teid,
                            },
                            qfi: lease.qfi,
                            five_qi: lease.five_qi,
                            arp_priority: 8,
                            ambr: Some(context::Ambr {
                                uplink: 10_000_000,
                                downlink: 10_000_000,
                            }),
                        },
                    )?)
                })();
                match result {
                    Ok(payload) => {
                        ue.pending = Some(lease);
                        Ok(out(ue, payload, Status::SessionSetupRequested))
                    }
                    Err(e) => {
                        let _ = self.smf.release(lease);
                        Err(e)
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
                let lease = ue.pending.take().ok_or(Error::State)?;
                if r.psi != lease.psi
                    || r.qfi != lease.qfi
                    || Ipv4Addr::from(r.downlink.ipv4) != self.ran_n3
                    || r.downlink.teid == 0
                {
                    let _ = self.smf.release(lease);
                    return Err(Error::Correlation);
                }
                let ran = RanPeer {
                    ip: self.ran_n3,
                    teid: r.downlink.teid,
                };
                if let Err(e) = self.smf.confirm(lease.clone(), ran, r.qfi) {
                    let _ = self.smf.release(lease);
                    return Err(e.into());
                }
                ue.active = Some((lease, ran));
                Ok(out(ue, vec![], Status::SessionActive))
            }
            _ => Err(Error::State),
        }
    }
    pub fn finish_all(&mut self) -> Result<()> {
        let mut result = Ok(());
        for ue in self.contexts.values_mut() {
            if let Some(lease) = ue.pending.take() {
                if let Err(e) = self.smf.release(lease) {
                    result = Err(e.into());
                }
            }
            if let Some((lease, _)) = ue.active.take() {
                if let Err(e) = self.smf.release(lease) {
                    result = Err(e.into());
                }
            }
        }
        if let Err(e) = self.smf.release_association() {
            result = Err(e.into());
        }
        result
    }
}
impl Drop for RemoteAmf {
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

fn distinct_scale<'a>(
    owners: impl Iterator<Item = (u64, u32, &'a str, &'a Lease, RanPeer)>,
    expected: u8,
) -> bool {
    if !matches!(expected, 4 | 8 | 16) {
        return false;
    }
    let (mut amf, mut ran_ids, mut supis, mut leases, mut paas, mut up, mut down) = (
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
    );
    let mut count = 0;
    for (a, r, supi, lease, ran) in owners {
        count += 1;
        if a == 0
            || lease.id == 0
            || lease.imsi != supi
            || lease.psi != 1
            || lease.upf_teid == 0
            || ran.teid == 0
            || ran.ip != Ipv4Addr::new(127, 0, 0, 3)
            || !amf.insert(a)
            || !ran_ids.insert(r)
            || !supis.insert(supi)
            || !leases.insert(lease.id)
            || !paas.insert(lease.ue_ipv4)
            || !up.insert(lease.upf_teid)
            || !down.insert(ran.teid)
        {
            return false;
        }
    }
    count == expected
        && paas
            == (2..=expected + 1)
                .map(|last| Ipv4Addr::new(10, 45, 0, last))
                .collect()
}

#[cfg(test)]
mod scale_tests {
    use super::*;
    fn owners_n(n: u64) -> Vec<(Lease, RanPeer)> {
        (0..n)
            .map(|i| {
                (
                    Lease {
                        id: i + 1,
                        imsi: (999701234567890u64 + i).to_string(),
                        psi: 1,
                        ue_ipv4: Ipv4Addr::new(10, 45, 0, i as u8 + 2),
                        gateway: Ipv4Addr::new(10, 45, 0, 1),
                        upf_teid: i as u32 + 1,
                        qfi: 9,
                        five_qi: 9,
                    },
                    RanPeer {
                        ip: Ipv4Addr::new(127, 0, 0, 3),
                        teid: i as u32 + 10,
                    },
                )
            })
            .collect()
    }
    fn owners() -> Vec<(Lease, RanPeer)> {
        owners_n(4)
    }
    fn proof_n(v: &[(Lease, RanPeer)], n: u8) -> bool {
        distinct_scale(
            v.iter()
                .enumerate()
                .map(|(i, (l, r))| (i as u64 + 1, i as u32, l.imsi.as_str(), l, *r)),
            n,
        )
    }
    fn proof(v: &[(Lease, RanPeer)]) -> bool {
        proof_n(v, 4)
    }
    #[test]
    fn four_confirmed_tunnel_identities_are_distinct() {
        assert!(proof(&owners()));
    }
    #[test]
    fn missing_and_duplicate_owner_lease_ip_and_tunnel_are_denied() {
        assert!(!proof(&owners()[..3]));
        for field in 0..6 {
            let mut v = owners();
            match field {
                0 => v[3].0.imsi = v[0].0.imsi.clone(),
                1 => v[3].0.id = v[0].0.id,
                2 => v[3].0.ue_ipv4 = v[0].0.ue_ipv4,
                3 => v[3].0.upf_teid = v[0].0.upf_teid,
                4 => v[3].1.teid = v[0].1.teid,
                _ => v[3].0.ue_ipv4 = Ipv4Addr::new(10, 45, 0, 6),
            }
            assert!(!proof(&v));
        }
    }
    #[test]
    fn eight_confirmed_requires_exact_distinct_owners_tunnels_and_pool() {
        let v = owners_n(8);
        assert!(proof_n(&v, 8));
        assert!(!proof_n(&v[..7], 8));
        assert!(!proof_n(&v, 4));
        assert!(!proof_n(&owners_n(20), 20));
        for field in 0..7 {
            let mut v = owners_n(8);
            match field {
                0 => v[7].0.imsi = v[0].0.imsi.clone(),
                1 => v[7].0.id = v[0].0.id,
                2 => v[7].0.ue_ipv4 = v[0].0.ue_ipv4,
                3 => v[7].0.upf_teid = v[0].0.upf_teid,
                4 => v[7].1.teid = v[0].1.teid,
                5 => v[7].0.ue_ipv4 = Ipv4Addr::new(10, 45, 0, 10),
                _ => v[7].1.ip = Ipv4Addr::new(127, 0, 0, 4),
            }
            assert!(!proof_n(&v, 8));
        }
    }
    #[test]
    fn sixteen_confirmed_is_exact_upper_profile_without_twenty() {
        let v = owners_n(16);
        assert!(proof_n(&v, 16));
        assert!(!proof_n(&v[..15], 16));
        assert!(!proof_n(&owners_n(20), 20));
        for field in 0..6 {
            let mut v = owners_n(16);
            match field {
                0 => v[15].0.imsi = v[0].0.imsi.clone(),
                1 => v[15].0.id = v[0].0.id,
                2 => v[15].0.ue_ipv4 = v[0].0.ue_ipv4,
                3 => v[15].0.upf_teid = v[0].0.upf_teid,
                4 => v[15].1.teid = v[0].1.teid,
                _ => v[15].0.ue_ipv4 = Ipv4Addr::new(10, 45, 0, 18),
            }
            assert!(!proof_n(&v, 16));
        }
    }
}
