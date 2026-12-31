use icell_eps_security::{derive_kasme, derive_nas_keys, EpsSecurity, Role};
use icell_identity::{Plmn, Supi};
use icell_mme::{Mme, Profile, Status};
use icell_s1ap::{
    DownlinkNasTransport, InitialUeMessage, Location, Paging, RrcCause, SetupRequest,
    SetupResponse, UplinkNasTransport,
};
const IMSI: &str = "001011234567890";
const K: [u8; 16] = [0x11; 16];
const OPC: [u8; 16] = [0x22; 16];
fn profile() -> Profile {
    Profile {
        plmn: Plmn::new("001", "01").unwrap(),
        enb_id: 0x54321,
        tac: 0x1abc,
        mme_group: 1,
        mme_code: 1,
        relative_capacity: 200,
        imsi: Supi::from_imsi(IMSI).unwrap(),
    }
}
fn location() -> Location {
    let p = profile();
    Location {
        tai_plmn: p.plmn.clone(),
        tac: p.tac,
        cgi_plmn: p.plmn,
        cell_id: (p.enb_id << 8) | 1,
    }
}
fn setup() -> Vec<u8> {
    let p = profile();
    SetupRequest {
        plmn: p.plmn,
        enb_id: p.enb_id,
        tac: p.tac,
        paging: Paging::V128,
    }
    .encode()
    .unwrap()
}
fn initial() -> Vec<u8> {
    let digits = IMSI.as_bytes();
    let mut id = vec![(digits[0] - b'0') << 4 | 9];
    for pair in digits[1..].chunks_exact(2) {
        id.push((pair[0] - b'0') | ((pair[1] - b'0') << 4));
    }
    // LTE UE declares UEA/UIA and nonsecurity network bits; optional MS cap
    // provides GEA1/GEA2. ESM contains an opaque option, never grants PDN.
    let mut nas = vec![0x07, 0x41, 0x71, 8];
    nas.extend(id);
    nas.extend([
        5, 0xe0, 0x60, 0x80, 0x40, 0x01, 0, 5, 0x02, 1, 0xd0, 0x11, 0xd1, 0x31, 2, 0x80, 0x40, 0xf0,
    ]);
    InitialUeMessage {
        enb_ue_id: 7,
        nas,
        location: location(),
        cause: RrcCause::MoSignalling,
    }
    .encode()
    .unwrap()
}
fn ul(nas: Vec<u8>) -> Vec<u8> {
    UplinkNasTransport {
        mme_ue_id: 1,
        enb_ue_id: 7,
        nas,
        location: location(),
    }
    .encode()
    .unwrap()
}
fn peer(challenge: &[u8]) -> (Vec<u8>, EpsSecurity) {
    let d = DownlinkNasTransport::decode(challenge).unwrap();
    let a = icell_eps_auth_nas::decode_authentication_request(&d.nas).unwrap();
    let sqn = [0, 0, 0, 0, 0, 1];
    let m = icell_aka::milenage(&K, &OPC, a.rand, &sqn, &[0x80, 0]);
    assert_eq!(icell_aka::autn(&sqn, &[0x80, 0], &m), *a.autn);
    let kasme = derive_kasme(&m.ck, &m.ik, "001", "01", a.autn[..6].try_into().unwrap()).unwrap();
    let peer = EpsSecurity::new_initial(derive_nas_keys(&kasme, 2, 2).unwrap(), Role::Ue);
    (
        ul(icell_eps_auth_nas::encode_authentication_response(&m.res).unwrap()),
        peer,
    )
}
fn complete(peer: &mut EpsSecurity, smc: &[u8]) -> Vec<u8> {
    let d = DownlinkNasTransport::decode(smc).unwrap();
    peer.unprotect_security_mode_command(&d.nas, 1, &[0xe0, 0x60, 0x80, 0x40, 0x60])
        .unwrap();
    let complete = icell_eps_auth_nas::encode_security_mode_complete(None).unwrap();
    ul(peer.protect_security_mode_complete(&complete).unwrap())
}
#[test]
fn configured_mme_actual_aka_and_smc() {
    let mut mme = Mme::new(profile(), K, OPC, 0).unwrap();
    let r = mme.handle(0, &setup()).unwrap();
    assert_eq!(r.status, Status::SetupComplete);
    assert_eq!(SetupResponse::decode(&r.payload).unwrap().group_id, 1);
    let r = mme.handle(1, &initial()).unwrap();
    assert_eq!(r.status, Status::AuthenticationChallenge);
    let (response, mut peer) = peer(&r.payload);
    let r = mme.handle(1, &response).unwrap();
    assert_eq!(r.status, Status::SecurityModeCommand);
    let r = mme.handle(1, &complete(&mut peer, &r.payload)).unwrap();
    assert_eq!(r.status, Status::SecurityVerified);
    assert!(r.payload.is_empty());
    assert!(mme.verified());
}
#[test]
fn wrong_stream_and_unsupported_profile_fail_closed() {
    let mut mme = Mme::new(profile(), K, OPC, 0).unwrap();
    assert!(mme.handle(1, &setup()).is_err());
    assert!(mme.handle(0, &setup()).is_err());
    let mut mme = Mme::new(profile(), K, OPC, 0).unwrap();
    mme.handle(0, &setup()).unwrap();
    assert!(mme.handle(0, &initial()).is_err());
    assert!(!mme.verified());
}
#[cfg(target_os = "linux")]
#[test]
fn actual_linux_sctp_s1ap_authentication() {
    use ran_transport::{
        linux::{Association, Config, Listener},
        RanProtocol,
    };
    use std::{
        net::{Ipv4Addr, SocketAddrV4},
        time::Duration,
    };
    let cfg = Config {
        timeout: Duration::from_secs(5),
        ..Config::new(RanProtocol::S1ap)
    };
    let listener = Listener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), cfg).unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut assoc = listener.accept().unwrap();
        let mut mme = Mme::new(profile(), K, OPC, 0).unwrap();
        for _ in 0..4 {
            let record = assoc.recv().unwrap();
            let output = mme.handle(record.stream, &record.payload).unwrap();
            if !output.payload.is_empty() {
                assoc.send(output.stream, &output.payload).unwrap();
            }
        }
        assert!(mme.verified());
    });
    let mut ue = Association::connect(addr, cfg).unwrap();
    ue.send(0, &setup()).unwrap();
    let r = ue.recv().unwrap();
    assert_eq!(r.stream, 0);
    SetupResponse::decode(&r.payload).unwrap();
    ue.send(1, &initial()).unwrap();
    let r = ue.recv().unwrap();
    assert_eq!(r.stream, 1);
    let (reply, mut simulated) = peer(&r.payload);
    ue.send(1, &reply).unwrap();
    let r = ue.recv().unwrap();
    assert_eq!(r.stream, 1);
    ue.send(1, &complete(&mut simulated, &r.payload)).unwrap();
    server.join().unwrap();
}
