use icell_gtpv2c::s11::{EstablishedS11, Phase, SgwSession};
use icell_gtpv2c::*;
use icell_identity::Plmn;
use std::time::Duration;
fn f(interface_type: u8, teid: u32) -> Fteid {
    Fteid {
        interface_type,
        teid,
        ipv4: [127, 0, 0, 1],
    }
}
const IMSI: &str = "001011234567890";
const APN: &str = "internet.mnc001.mcc001.gprs";
fn create_req(s11: bool) -> Packet {
    let p = Plmn::new("001", "01").unwrap();
    let mut ies = vec![
        Ie::imsi(IMSI).unwrap(),
        Ie::rat_eutran().unwrap(),
        Ie::serving_network(&p).unwrap(),
        Ie::uli_tai_ecgi(&p, 1, 2).unwrap(),
        Ie::fteid(0, if s11 { f(10, 11) } else { f(6, 66) }).unwrap(),
        Ie::apn(APN).unwrap(),
        Ie::selection_mode(0).unwrap(),
        Ie::pdn_ipv4().unwrap(),
        Ie::paa_ipv4([0; 4]).unwrap(),
        Ie::apn_restriction(0).unwrap(),
        Ie::ambr(100, 200).unwrap(),
    ];
    let mut g = vec![Ie::ebi(5).unwrap(), Ie::bearer_qos_non_gbr(9, 9).unwrap()];
    if s11 {
        ies.push(Ie::fteid(1, f(7, 0)).unwrap());
    } else {
        g.push(Ie::fteid(2, f(4, 44)).unwrap());
    }
    ies.push(Ie::bearer(g).unwrap());
    Packet {
        message_type: MessageType::CreateSessionRequest,
        teid: 0,
        sequence: if s11 { 1 } else { 101 },
        ies,
    }
}
fn s8_resp() -> Packet {
    Packet {
        message_type: MessageType::CreateSessionResponse,
        teid: 66,
        sequence: 101,
        ies: vec![
            Ie::cause(16).unwrap(),
            Ie::fteid(1, f(7, 77)).unwrap(),
            Ie::paa_ipv4([192, 0, 2, 5]).unwrap(),
            Ie::apn_restriction(0).unwrap(),
            Ie::bearer(vec![
                Ie::ebi(5).unwrap(),
                Ie::cause(16).unwrap(),
                Ie::fteid(2, f(5, 55)).unwrap(),
                Ie::charging_id(1).unwrap(),
            ])
            .unwrap(),
        ],
    }
}
fn modify() -> Packet {
    Packet {
        message_type: MessageType::ModifyBearerRequest,
        teid: 22,
        sequence: 2,
        ies: vec![Ie::bearer(vec![Ie::ebi(5).unwrap(), Ie::fteid(0, f(0, 100)).unwrap()]).unwrap()],
    }
}
fn delete(s11: bool) -> Packet {
    let mut ies = vec![Ie::ebi(5).unwrap()];
    if s11 {
        ies.push(Ie::delete_forward_indication().unwrap());
    }
    Packet {
        message_type: MessageType::DeleteSessionRequest,
        teid: if s11 { 22 } else { 77 },
        sequence: if s11 { 3 } else { 102 },
        ies,
    }
}
fn s8_delete_resp() -> Packet {
    Packet {
        message_type: MessageType::DeleteSessionResponse,
        teid: 66,
        sequence: 102,
        ies: vec![Ie::cause(16).unwrap()],
    }
}
#[test]
fn s11_uses_distinct_interface_and_instance_wire() {
    let req = create_req(true);
    req.validate_s11().unwrap();
    assert!(req.validate_s8().is_err());
    assert_eq!(
        Ie::fteid(0, f(10, 11)).unwrap().value,
        [0x8a, 0, 0, 0, 11, 127, 0, 0, 1]
    );
    assert_eq!(
        Ie::fteid(1, f(7, 0)).unwrap().value,
        [0x87, 0, 0, 0, 0, 127, 0, 0, 1]
    );
    assert_eq!(
        Ie::fteid(0, f(0, 100)).unwrap().value,
        [0x80, 0, 0, 0, 100, 127, 0, 0, 1]
    );
    let d = delete(true);
    let expected = [
        0x48, 36, 0, 19, 0, 0, 0, 22, 0, 0, 3, 0, 73, 0, 1, 0, 5, 77, 0, 2, 0, 8, 0,
    ];
    assert_eq!(d.encode().unwrap(), expected);
    assert_eq!(Packet::decode(&expected).unwrap(), d);
    assert!(d.validate_s8().is_err());
    let req8 = create_req(false);
    req8.validate_s8().unwrap();
    assert!(req8.validate_s11().is_err());
}
#[tokio::test]
async fn actual_s11_s8_loopback_bearer_lifecycle() {
    use tokio::net::UdpSocket;
    let mme = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sg_s11 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sg_s8 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pg = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = mme.local_addr().unwrap();
    let b = sg_s11.local_addr().unwrap();
    let c = sg_s8.local_addr().unwrap();
    let d = pg.local_addr().unwrap();
    let deadline = Duration::from_secs(3);
    let mut session = None;
    let sess = &mut session;
    let sg8 = &sg_s8;
    let request = create_req(true);
    let (response, sg, pgdone) = tokio::join!(
        transport::exchange_s11(&mme, b, &request, 11, deadline),
        transport::serve_once_s11_async(&sg_s11, a, deadline, |s11req| async move {
            let request8 = create_req(false);
            let response8 = transport::exchange(sg8, d, &request8, 66, deadline)
                .await
                .map_err(|_| Error::Correlation)?;
            let context = EstablishedS8::from_exchange(&request8, &response8)?;
            let mut gateway = SgwSession::new(IMSI, APN, f(11, 22), f(1, 33), context)?;
            let answer = gateway.create(&s11req)?;
            *sess = Some(gateway);
            Ok((answer, 11))
        }),
        transport::serve_once(&pg, c, deadline, |req| {
            assert_eq!(req, &create_req(false));
            Ok((s8_resp(), 66))
        })
    );
    sg.unwrap();
    pgdone.unwrap();
    let response = response.unwrap();
    let s11 = EstablishedS11::from_exchange(&request, &response).unwrap();
    assert_eq!(
        (s11.ebi, s11.paa, s11.sgw_s1_user, s11.pgw_user),
        (5, [192, 0, 2, 5], f(1, 33), f(5, 55))
    );
    let mut gateway = session.unwrap();
    assert_eq!(gateway.phase(), Phase::AwaitModify);
    let modreq = modify();
    let (modresp, done) = tokio::join!(
        transport::exchange_s11(&mme, b, &modreq, 11, deadline),
        transport::serve_once_s11(&sg_s11, a, deadline, |req| Ok((gateway.modify(req)?, 11)))
    );
    done.unwrap();
    assert_eq!(
        modresp.unwrap().message_type,
        MessageType::ModifyBearerResponse
    );
    assert_eq!(gateway.phase(), Phase::Active);
    assert_eq!(gateway.enb_user(), Some(f(0, 100)));
    let bad = Packet {
        teid: 999,
        ..delete(true)
    };
    assert!(gateway.begin_delete(&bad).is_err());
    assert_eq!(gateway.phase(), Phase::Active);
    let delreq = delete(true);
    let gw = &mut gateway;
    let sg8 = &sg_s8;
    let (result, sg, pgdone) = tokio::join!(
        transport::exchange_s11(&mme, b, &delreq, 11, deadline),
        transport::serve_once_s11_async(&sg_s11, a, deadline, |req| async move {
            gw.begin_delete(&req)?;
            let d8 = delete(false);
            let r8 = transport::exchange(sg8, d, &d8, 66, deadline)
                .await
                .map_err(|_| Error::Correlation)?;
            let answer = gw.finish_delete(&d8, &r8)?;
            Ok((answer, 11))
        }),
        transport::serve_once(&pg, c, deadline, |req| {
            assert_eq!(req, &delete(false));
            Ok((s8_delete_resp(), 66))
        })
    );
    sg.unwrap();
    pgdone.unwrap();
    assert_eq!(
        result.unwrap().message_type,
        MessageType::DeleteSessionResponse
    );
    assert_eq!(gateway.phase(), Phase::Closed);
    assert_eq!(gateway.enb_user(), None);
    assert!(gateway.modify(&modify()).is_err());
}
