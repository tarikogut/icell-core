//! Independent synthetic UE-side protected NAS exchange; no radio or SIP claim.
use icell_aka::{autn, derive_5g, milenage};
use icell_amf_nas::Controller;
use icell_auth::{AuthService, Subscriber};
use icell_identity::{Guti, Plmn, Suci, Supi};
use icell_nas_accept::RegistrationAccept;
use icell_nas_auth::{
    self as nas, AuthenticationResponse, Message, RegistrationComplete, SecurityModeComplete,
};
use icell_nas_header::registration::{
    KeySetId, RegistrationKind, RegistrationRequest, RegistrationType,
};
use icell_nas_security::{derive_kamf, derive_nas_keys, Access, NasSecurity, Role};
use icell_nas_session::{pco, Ambr, Body, IntegrityRate, SessionMessage};
use icell_nas_transport::{Direction, Transport};
use icell_session::{Authorization, DnnPolicy, Manager, RanPeer, Slice};
use std::net::Ipv4Addr;
fn register() -> (Controller, NasSecurity, Supi) {
    let plmn = Plmn::new("001", "01").unwrap();
    let snn = plmn.serving_network_name();
    let suci = Suci::new_null(plmn.clone(), "0", "0000000001").unwrap();
    let supi = suci.resolve_null().unwrap();
    let (key, opc, sqn) = ([0x11; 16], [0x22; 16], [0, 0, 0, 0, 0, 1]);
    let mut auth = AuthService::new(1, 1, true);
    auth.provision(Subscriber::new(supi.clone(), key, opc, 1, vec![snn.clone()]).unwrap())
        .unwrap();
    let caps = [0x20, 0x20];
    let identity = suci.encode();
    let request = RegistrationRequest::new(
        RegistrationType::new(RegistrationKind::Initial, false),
        KeySetId::NO_KEY,
        &identity,
        &[0x2e, 2, caps[0], caps[1]],
    )
    .unwrap()
    .encode();
    let mut amf = Controller::default();
    let challenge = amf.begin(&mut auth, &request, &snn).unwrap();
    let Message::AuthenticationRequest(challenge) = nas::decode(&challenge).unwrap() else {
        panic!()
    };
    let m = milenage(&key, &opc, &challenge.rand, &sqn, &[0x80, 0]);
    assert_eq!(autn(&sqn, &[0x80, 0], &m), challenge.autn);
    let k = derive_5g(&m, &challenge.rand, &sqn, &snn).unwrap();
    let response = nas::encode(&Message::AuthenticationResponse(AuthenticationResponse {
        res_star: k.xres_star,
    }))
    .unwrap();
    let kamf = derive_kamf(&k.kseaf, supi.imsi(), challenge.abba).unwrap();
    let mut ue = NasSecurity::new_initial(
        derive_nas_keys(&kamf, 2, 2).unwrap(),
        Access::ThreeGpp,
        Role::Ue,
    );
    let smc = amf.authentication_response(&mut auth, &response).unwrap();
    ue.unprotect_security_mode_command(&smc, 0, &caps).unwrap();
    let complete = nas::encode(&Message::SecurityModeComplete(SecurityModeComplete {
        imeisv: None,
        nas_message_container: Some(&request),
    }))
    .unwrap();
    let complete = ue.protect_security_mode_complete(&complete).unwrap();
    let accept = RegistrationAccept::new(
        Guti::new(plmn.clone(), 1, 1, 1, 0x1020304).unwrap(),
        plmn,
        [0, 0, 1],
        icell_nas_accept::Slice { sst: 1, sd: None },
        1,
    )
    .unwrap();
    let wire = amf.security_mode_complete(&complete, &accept).unwrap();
    let decoded = ue.unprotect(&wire).unwrap();
    assert_eq!(RegistrationAccept::decode(&decoded).unwrap(), accept);
    // Feature support remains all zero: no false IMS-VoPS advertisement.
    assert!(decoded.windows(3).any(|x| x == [0x21, 1, 0]));
    let complete = nas::encode(&Message::RegistrationComplete(
        RegistrationComplete::default(),
    ))
    .unwrap();
    amf.registration_complete(&ue.protect(&complete).unwrap())
        .unwrap();
    (amf, ue, supi)
}
fn pdu(ue: &mut NasSecurity, psi: u8, dnn: &str, wants: bool) -> Vec<u8> {
    let sm = SessionMessage {
        session_id: psi,
        transaction_id: 1,
        body: Body::EstablishmentRequest {
            integrity_uplink: IntegrityRate::Full,
            integrity_downlink: IntegrityRate::Full,
        },
    }
    .encode_with_epco(wants.then_some(pco::Options::Request(pco::Request {
        pcscf_ipv4: true,
        ims_signaling: true,
        ..Default::default()
    })))
    .unwrap();
    let ul = Transport {
        direction: Direction::Uplink,
        psi,
        initial_request: true,
        dnn: Some(dnn.into()),
        slice: Some(icell_nas_transport::Slice { sst: 1, sd: None }),
        sm: &sm,
    }
    .encode()
    .unwrap();
    ue.protect(&ul).unwrap()
}
#[test]
fn authorized_ims_pdu_discovers_pcscf_in_protected_accept() {
    let (mut amf, mut ue, supi) = register();
    let mut manager = Manager::new(Ipv4Addr::new(10, 45, 0, 0), 24, 4).unwrap();
    let slice = Slice { sst: 1, sd: None };
    let auth =
        Authorization::from_trusted_policy(supi.clone(), DnnPolicy::new("ims", slice, 5).unwrap());
    let bad = pdu(&mut ue, 1, "internet", true);
    assert!(icell_smf_session::prepare(&mut amf, &mut manager, &bad, &auth).is_err());
    let pcscf = Ipv4Addr::new(10, 45, 1, 1);
    let pending =
        icell_smf_session::prepare(&mut amf, &mut manager, &pdu(&mut ue, 1, "ims", true), &auth)
            .unwrap();
    let r = pending.resources();
    assert_eq!(r.default_five_qi, 5);
    assert!(manager.active_by_teid(r.upf_teid).is_none());
    let awaiting = icell_smf_session::build_accept_with_pcscf(
        &mut amf,
        &mut manager,
        pending,
        Ambr { unit: 6, value: 10 },
        Some(pcscf),
    )
    .unwrap();
    let plaintext = ue.unprotect(awaiting.nas()).unwrap();
    let t = Transport::decode(&plaintext).unwrap();
    let (accept, options) = SessionMessage::decode_with_epco(t.sm).unwrap();
    assert!(
        matches!(accept.body,Body::EstablishmentAccept(a) if a.ipv4==r.ue_ipv4.octets()&&a.dnn.as_deref()==Some("ims"))
    );
    assert_eq!(
        options,
        Some(pco::Options::Response(pco::Response::new(pcscf).unwrap()))
    );
    let active = icell_smf_session::activate(
        &amf,
        &mut manager,
        awaiting,
        RanPeer {
            ip: Ipv4Addr::new(192, 0, 2, 10),
            teid: 17,
        },
    )
    .unwrap();
    assert!(manager.active_by_teid(active.upf_teid).is_some());
    // Same service with no P-CSCF request receives no unsolicited PCO.
    let pending = icell_smf_session::prepare(
        &mut amf,
        &mut manager,
        &pdu(&mut ue, 2, "ims", false),
        &auth,
    )
    .unwrap();
    let awaiting = icell_smf_session::build_accept_with_pcscf(
        &mut amf,
        &mut manager,
        pending,
        Ambr { unit: 6, value: 10 },
        Some(pcscf),
    )
    .unwrap();
    let plaintext = ue.unprotect(awaiting.nas()).unwrap();
    let t = Transport::decode(&plaintext).unwrap();
    assert!(SessionMessage::decode_with_epco(t.sm).unwrap().1.is_none());
    icell_smf_session::abort_awaiting(&mut manager, awaiting);
}
