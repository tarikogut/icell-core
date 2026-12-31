use icell_eps_security::{derive_kasme, derive_nas_keys, EpsSecurity, Role};
use icell_hss_diameter::EpsVector;
use icell_identity::{Plmn, Supi};
use icell_s1ap::*;
fn hex(s: &str) -> Vec<u8> {
    s.trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}
fn location() -> Location {
    let plmn = Plmn::new("001", "01").unwrap();
    Location {
        tai_plmn: plmn.clone(),
        tac: 0x1abc,
        cgi_plmn: plmn,
        cell_id: 0x5432167,
    }
}
#[test]
fn s1_setup_independent_dynamic_aper() {
    let req = SetupRequest {
        plmn: Plmn::new("001", "01").unwrap(),
        enb_id: 0x54321,
        tac: 0x1abc,
        paging: Paging::V128,
    };
    let wire = hex(include_str!("../fixtures/setup-request.hex"));
    assert_eq!(req.encode().unwrap(), wire);
    assert_eq!(SetupRequest::decode(&wire).unwrap(), req);
    let rsp = SetupResponse {
        plmn: req.plmn.clone(),
        group_id: 0x1234,
        mme_code: 0x56,
        capacity: 200,
    };
    let wire = hex(include_str!("../fixtures/setup-response.hex"));
    assert_eq!(rsp.encode().unwrap(), wire);
    assert_eq!(SetupResponse::decode(&wire).unwrap(), rsp);
}
#[test]
fn nas_transport_matches_independent_fixtures() {
    let msg = InitialUeMessage {
        enb_ue_id: 0x123456,
        nas: hex("07417108901010103254769802040400040201d011"),
        location: location(),
        cause: RrcCause::MoSignalling,
    };
    let wire = hex(include_str!("../fixtures/initial-ue.hex"));
    assert_eq!(msg.encode().unwrap(), wire);
    assert!(InitialUeMessage::decode(&wire).unwrap() == msg);
    let up = UplinkNasTransport {
        mme_ue_id: 0x89abcdef,
        enb_ue_id: 0x123456,
        nas: hex("0753080102030405060708"),
        location: location(),
    };
    let wire = hex(include_str!("../fixtures/uplink-nas.hex"));
    assert_eq!(up.encode().unwrap(), wire);
    assert!(UplinkNasTransport::decode(&wire).unwrap() == up);
    let down = DownlinkNasTransport {
        mme_ue_id: 0x89abcdef,
        enb_ue_id: 0x123456,
        nas: hex("0754"),
    };
    let wire = hex(include_str!("../fixtures/downlink-nas.hex"));
    assert_eq!(down.encode().unwrap(), wire);
    assert!(DownlinkNasTransport::decode(&wire).unwrap() == down);
}
#[test]
fn malformed_fails_closed() {
    let wire = hex(include_str!("../fixtures/initial-ue.hex"));
    for n in 0..wire.len() {
        assert!(InitialUeMessage::decode(&wire[..n]).is_err());
    }
    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(InitialUeMessage::decode(&trailing).is_err());
    assert!(UplinkNasTransport::decode(&wire).is_err());
    let mut bad = InitialUeMessage::decode(&wire).unwrap();
    bad.enb_ue_id = 1 << 24;
    assert!(bad.encode().is_err());
    let mut bad = InitialUeMessage::decode(&wire).unwrap();
    bad.location.cell_id = 1 << 28;
    assert!(bad.encode().is_err());
}
fn attach() -> InitialUeMessage {
    let imsi = b"001011234567890";
    let mut identity = vec![(imsi[0] - b'0') << 4 | 9];
    for p in imsi[1..].chunks_exact(2) {
        identity.push((p[0] - b'0') | ((p[1] - b'0') << 4));
    }
    let mut nas = vec![0x07, 0x41, 0x71, 8];
    nas.extend(identity);
    nas.extend([2, 0x20, 0x20, 0, 4, 0x02, 1, 0xd0, 0x11]);
    InitialUeMessage {
        enb_ue_id: 0x123456,
        nas,
        location: location(),
        cause: RrcCause::MoSignalling,
    }
}
fn vector() -> EpsVector {
    let k = [0x11; 16];
    let opc = [0x22; 16];
    let rand = [0x33; 16];
    let sqn = [0, 0, 0, 0, 0, 1];
    let amf = [0x80, 0];
    let m = icell_aka::milenage(&k, &opc, &rand, &sqn, &amf);
    let autn = icell_aka::autn(&sqn, &amf, &m);
    let kasme = derive_kasme(&m.ck, &m.ik, "001", "01", autn[..6].try_into().unwrap()).unwrap();
    EpsVector {
        rand,
        xres: m.res,
        autn,
        kasme,
    }
}
fn uplink(nas: Vec<u8>) -> UplinkNasTransport {
    let msg = UplinkNasTransport {
        mme_ue_id: 0x89abcdef,
        enb_ue_id: 0x123456,
        nas,
        location: location(),
    };
    UplinkNasTransport::decode(&msg.encode().unwrap()).unwrap()
}
#[test]
fn actual_eps_aka_and_smc_over_s1ap() {
    let initial = InitialUeMessage::decode(&attach().encode().unwrap()).unwrap();
    let supi = Supi::from_imsi("001011234567890").unwrap();
    let v = vector();
    let (mut mme, challenge) =
        auth::MmeAuthentication::begin(initial, 0x89abcdef, &supi, &location().tai_plmn, 1, &v)
            .unwrap();
    let challenge = DownlinkNasTransport::decode(&challenge.encode().unwrap()).unwrap();
    let challenge = icell_eps_auth_nas::decode_authentication_request(&challenge.nas).unwrap();
    // Independently perform synthetic UE Milenage and verify network AUTN.
    let k = [0x11; 16];
    let opc = [0x22; 16];
    let sqn = [0, 0, 0, 0, 0, 1];
    let amf = [0x80, 0];
    let ue_m = icell_aka::milenage(&k, &opc, challenge.rand, &sqn, &amf);
    assert_eq!(icell_aka::autn(&sqn, &amf, &ue_m), *challenge.autn);
    let kasme = derive_kasme(
        &ue_m.ck,
        &ue_m.ik,
        "001",
        "01",
        challenge.autn[..6].try_into().unwrap(),
    )
    .unwrap();
    let mut ue = EpsSecurity::new_initial(derive_nas_keys(&kasme, 2, 2).unwrap(), Role::Ue);
    let auth_resp = icell_eps_auth_nas::encode_authentication_response(&ue_m.res).unwrap();
    let smc = mme.receive_res(uplink(auth_resp)).unwrap();
    let smc = DownlinkNasTransport::decode(&smc.encode().unwrap()).unwrap();
    ue.unprotect_security_mode_command(&smc.nas, 1, &[0x20, 0x20])
        .unwrap();
    let complete = icell_eps_auth_nas::encode_security_mode_complete(None).unwrap();
    let protected = ue.protect_security_mode_complete(&complete).unwrap();
    mme.receive_smc_complete(uplink(protected.clone())).unwrap();
    assert!(mme.authenticated());
    assert_eq!(mme.phase(), icell_mme_state::Phase::Subscription);
    assert!(mme.receive_smc_complete(uplink(protected)).is_err());
}
#[test]
fn bad_res_and_context_rejected() {
    let supi = Supi::from_imsi("001011234567890").unwrap();
    let v = vector();
    let (mut mme, _) =
        auth::MmeAuthentication::begin(attach(), 0x89abcdef, &supi, &location().tai_plmn, 1, &v)
            .unwrap();
    let r = icell_eps_auth_nas::encode_authentication_response(&[0; 8]).unwrap();
    assert_eq!(
        mme.receive_res(uplink(r)).err(),
        Some(auth::Error::Authentication)
    );
    assert!(!mme.authenticated());
    let (mut mme, _) =
        auth::MmeAuthentication::begin(attach(), 0x89abcdef, &supi, &location().tai_plmn, 1, &v)
            .unwrap();
    let mut wrong = uplink(icell_eps_auth_nas::encode_authentication_response(&v.xres).unwrap());
    wrong.enb_ue_id = 1;
    assert_eq!(mme.receive_res(wrong).err(), Some(auth::Error::Correlation));
    assert!(!mme.authenticated());
}

#[test]
fn actual_independent_srsenb_initial_ue() {
    let p =
        InitialUeMessage::decode(&hex(include_str!("../fixtures/srsenb-initial-ue.hex"))).unwrap();
    assert_eq!(p.enb_ue_id, 1);
    assert_eq!(p.location.cell_id, 0x19b01);
    assert_eq!(p.location.tac, 7);
    assert_eq!(
        auth::imsi_from_attach(&p.nas).unwrap().imsi(),
        "001011234567890"
    );
}
