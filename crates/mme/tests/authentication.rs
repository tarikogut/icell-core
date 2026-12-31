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

#[test]
fn full_synthetic_lte_attach_real_s11_s8_erab_and_icmp() {
    use icell_eps_nas::attach_accept::{
        decode_attach_accept, encode_attach_complete, AttachComplete,
    };
    use icell_gtpu::{Kind, Packet};
    use icell_mme::{
        bearer::{qualified_apn, UdpBearer},
        gateway::{Gateway, GatewayProfile},
    };
    use ran_codec::s1context::{
        decode_initial_context_setup_request, encode_initial_context_setup_response,
        ContextResponse,
    };
    use std::{net::UdpSocket, time::Duration};
    let p = profile();
    let enb = UdpSocket::bind("127.0.0.1:0").unwrap();
    enb.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let enb_addr = match enb.local_addr().unwrap() {
        std::net::SocketAddr::V4(v) => v,
        _ => panic!("not IPv4"),
    };
    let gateway = Gateway::bind(GatewayProfile {
        imsi: IMSI.into(),
        apn: qualified_apn("internet", &p),
        mme_ip: "127.0.0.1".parse().unwrap(),
        enb: enb_addr,
        s11: "127.0.0.1:0".parse().unwrap(),
        pgw_s8c: "127.0.0.1:0".parse().unwrap(),
        s1u: "127.0.0.1:0".parse().unwrap(),
        sg_s8u: "127.0.0.1:0".parse().unwrap(),
        pg_s8u: "127.0.0.1:0".parse().unwrap(),
        ue: "10.45.0.2".parse().unwrap(),
        gateway: "10.45.0.1".parse().unwrap(),
    })
    .unwrap();
    let gw_cfg = gateway.profile().clone();
    let backend = UdpBearer::new(
        "127.0.0.1:0".parse().unwrap(),
        gw_cfg.s11,
        *gw_cfg.pgw_s8c.ip(),
    )
    .unwrap();
    let worker = std::thread::spawn(move || gateway.run(Duration::from_secs(15)).unwrap());
    let mut mme = Mme::new(p, K, OPC, 0).unwrap();
    mme.enable_full_attach("internet", Box::new(backend))
        .unwrap();
    assert_eq!(
        mme.handle(0, &setup()).unwrap().status,
        Status::SetupComplete
    );
    let challenge = mme.handle(1, &initial()).unwrap();
    assert_eq!(challenge.status, Status::AuthenticationChallenge);
    let req_wire = DownlinkNasTransport::decode(&challenge.payload).unwrap();
    let req = icell_eps_auth_nas::decode_authentication_request(&req_wire.nas).unwrap();
    let m = icell_aka::milenage(&K, &OPC, req.rand, &[0, 0, 0, 0, 0, 1], &[0x80, 0]);
    let kasme = derive_kasme(&m.ck, &m.ik, "001", "01", req.autn[..6].try_into().unwrap()).unwrap();
    let expected_kenb = icell_eps_security::derive_kenb(&kasme, 0).unwrap();
    let (res, mut ue) = peer(&challenge.payload);
    let command = mme.handle(1, &res).unwrap();
    assert_eq!(command.status, Status::SecurityModeCommand);
    let complete = complete(&mut ue, &command.payload);
    let information = mme.handle(1, &complete).unwrap();
    assert_eq!(information.status, Status::EsmInformationRequest);
    let down = DownlinkNasTransport::decode(&information.payload).unwrap();
    assert_eq!(ue.unprotect(&down.nas).unwrap(), [2, 1, 0xd9]);
    let information_response = [
        2, 1, 0xda, 0x28, 9, 8, b'i', b'n', b't', b'e', b'r', b'n', b'e', b't',
    ];
    let esm = ue.protect(&information_response).unwrap();
    let ctx = mme.handle(1, &ul(esm)).unwrap();
    assert_eq!(ctx.status, Status::InitialContextSetup);
    let ctx = decode_initial_context_setup_request(&ctx.payload).unwrap();
    assert_eq!(ctx.bearer.uplink_ipv4, gw_cfg.s1u.ip().octets());
    assert_eq!(ctx.security_key, expected_kenb);
    let plain = ue.unprotect(&ctx.bearer.nas.unwrap()).unwrap();
    let accept = decode_attach_accept(&plain).unwrap();
    assert_eq!(accept.bearer.ipv4, gw_cfg.ue.octets());
    assert_eq!(
        (accept.bearer.ebi, accept.bearer.pti, accept.bearer.qci),
        (5, 1, 9)
    );
    assert_eq!(accept.bearer.apn, "internet");
    let capabilities = icell_s1ap::UeCapabilityInfo {
        mme_ue_id: 1,
        enb_ue_id: 7,
        capability: vec![1, 2, 3],
    }
    .encode()
    .unwrap();
    assert_eq!(
        mme.handle(1, &capabilities).unwrap().status,
        Status::UeCapabilityReceived
    );
    let response = encode_initial_context_setup_response(ContextResponse {
        mme_ue_id: 1,
        enb_ue_id: 7,
        ebi: 5,
        downlink_ipv4: enb_addr.ip().octets(),
        downlink_teid: 0x11223344,
    })
    .unwrap();
    let pending = mme.handle(1, &response).unwrap();
    assert_eq!(pending.status, Status::AccessCompletionPending);
    assert!(!mme.attached());
    let attach_complete = encode_attach_complete(AttachComplete { ebi: 5, pti: 0 }).unwrap();
    let protected = ue.protect(&attach_complete).unwrap();
    let done = mme.handle(1, &ul(protected)).unwrap();
    assert_eq!(done.status, Status::Attached);
    assert!(mme.attached());
    fn sum(bytes: &[u8]) -> u16 {
        let mut s = bytes
            .chunks(2)
            .map(|v| u32::from(u16::from_be_bytes([v[0], *v.get(1).unwrap_or(&0)])))
            .sum::<u32>();
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    }
    let mut ip = vec![0u8; 31];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&31u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 1;
    ip[12..16].copy_from_slice(&gw_cfg.ue.octets());
    ip[16..20].copy_from_slice(&gw_cfg.gateway.octets());
    ip[20] = 8;
    ip[24..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7]);
    let c = sum(&ip[20..]);
    ip[22..24].copy_from_slice(&c.to_be_bytes());
    let c = sum(&ip[..20]);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    let wire = Packet {
        kind: Kind::GPdu,
        teid: ctx.bearer.uplink_teid,
        sequence: None,
        n_pdu: None,
        extensions: vec![],
        payload: &ip,
    }
    .encode()
    .unwrap();
    enb.send_to(&wire, gw_cfg.s1u).unwrap();
    let mut buf = [0; 2048];
    let (n, source) = enb.recv_from(&mut buf).unwrap();
    assert_eq!(source, std::net::SocketAddr::V4(gw_cfg.s1u));
    let reply = Packet::decode(&buf[..n]).unwrap();
    assert_eq!(reply.teid, 0x11223344);
    assert_eq!(reply.payload[20], 0);
    assert_eq!(&reply.payload[12..16], &gw_cfg.gateway.octets());
    assert_eq!(&reply.payload[16..20], &gw_cfg.ue.octets());
    assert_eq!(&reply.payload[24..], &ip[24..]);
    assert_eq!(sum(&reply.payload[..20]), 0);
    assert_eq!(sum(&reply.payload[20..]), 0);
    mme.release().unwrap();
    assert!(!mme.attached());
    let stats = worker.join().unwrap();
    assert!(stats.created && stats.modified && stats.deleted);
    assert_eq!(stats.echoes, 1);
}
