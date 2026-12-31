use icell_gtpv2c::*;
use icell_identity::Plmn;
fn f(interface_type: u8, teid: u32) -> Fteid {
    Fteid {
        interface_type,
        teid,
        ipv4: [127, 0, 0, 1],
    }
}
fn request() -> Packet {
    let p = Plmn::new("001", "01").unwrap();
    Packet {
        message_type: MessageType::CreateSessionRequest,
        teid: 0,
        sequence: 0x123456,
        ies: vec![
            Ie::imsi("001011234567890").unwrap(),
            Ie::rat_eutran().unwrap(),
            Ie::serving_network(&p).unwrap(),
            Ie::uli_tai_ecgi(&p, 1, 2).unwrap(),
            Ie::fteid(0, f(6, 0x1111)).unwrap(),
            Ie::apn("internet.mnc001.mcc001.gprs").unwrap(),
            Ie::selection_mode(0).unwrap(),
            Ie::pdn_ipv4().unwrap(),
            Ie::paa_ipv4([0; 4]).unwrap(),
            Ie::apn_restriction(0).unwrap(),
            Ie::ambr(1000, 2000).unwrap(),
            Ie::bearer(vec![
                Ie::ebi(5).unwrap(),
                Ie::fteid(2, f(4, 0x2222)).unwrap(),
                Ie::bearer_qos_non_gbr(9, 9).unwrap(),
            ])
            .unwrap(),
            Ie::recovery(0).unwrap(),
        ],
    }
}
fn response() -> Packet {
    Packet {
        message_type: MessageType::CreateSessionResponse,
        teid: 0x1111,
        sequence: 0x123456,
        ies: vec![
            Ie::cause(16).unwrap(),
            Ie::fteid(1, f(7, 0x3333)).unwrap(),
            Ie::paa_ipv4([192, 0, 2, 1]).unwrap(),
            Ie::apn_restriction(0).unwrap(),
            Ie::bearer(vec![
                Ie::ebi(5).unwrap(),
                Ie::cause(16).unwrap(),
                Ie::fteid(2, f(5, 0x4444)).unwrap(),
                Ie::charging_id(1).unwrap(),
            ])
            .unwrap(),
        ],
    }
}
fn modification() -> (Packet, Packet) {
    (
        Packet {
            message_type: MessageType::ModifyBearerRequest,
            teid: 0x3333,
            sequence: 0x123457,
            ies: vec![
                Ie::fteid(0, f(6, 0x1111)).unwrap(),
                Ie::bearer(vec![
                    Ie::ebi(5).unwrap(),
                    Ie::fteid(1, f(4, 0x5555)).unwrap(),
                ])
                .unwrap(),
            ],
        },
        Packet {
            message_type: MessageType::ModifyBearerResponse,
            teid: 0x1111,
            sequence: 0x123457,
            ies: vec![
                Ie::cause(16).unwrap(),
                Ie::bearer(vec![Ie::ebi(5).unwrap(), Ie::cause(16).unwrap()]).unwrap(),
            ],
        },
    )
}
fn deletion() -> (Packet, Packet) {
    (
        Packet {
            message_type: MessageType::DeleteSessionRequest,
            teid: 0x3333,
            sequence: 0x123458,
            ies: vec![Ie::ebi(5).unwrap()],
        },
        Packet {
            message_type: MessageType::DeleteSessionResponse,
            teid: 0x1111,
            sequence: 0x123458,
            ies: vec![Ie::cause(16).unwrap()],
        },
    )
}
#[test]
fn independent_header_and_ie_vectors() {
    let (req, resp) = deletion();
    let expected_req = [
        0x48, 36, 0, 13, 0, 0, 0x33, 0x33, 0x12, 0x34, 0x58, 0, 73, 0, 1, 0, 5,
    ];
    let expected_resp = [
        0x48, 37, 0, 14, 0, 0, 0x11, 0x11, 0x12, 0x34, 0x58, 0, 2, 0, 2, 0, 16, 0,
    ];
    assert_eq!(req.encode().unwrap(), expected_req);
    assert_eq!(resp.encode().unwrap(), expected_resp);
    assert_eq!(Packet::decode(&expected_req).unwrap(), req);
    assert_eq!(Packet::decode(&expected_resp).unwrap(), resp);
    assert_eq!(
        Ie::fteid(2, f(4, 0x2222)).unwrap().value,
        [0x84, 0, 0, 0x22, 0x22, 127, 0, 0, 1]
    );
    assert_eq!(
        Ie::imsi("001011234567890").unwrap().value,
        [0, 1, 0x11, 0x32, 0x54, 0x76, 0x98, 0xf0]
    );
    assert_eq!(
        Ie::paa_ipv4([192, 0, 2, 1]).unwrap().value,
        [1, 192, 0, 2, 1]
    );
    assert_eq!(
        Ie::bearer(vec![Ie::ebi(5).unwrap(), Ie::cause(16).unwrap()])
            .unwrap()
            .value,
        [73, 0, 1, 0, 5, 2, 0, 2, 0, 16, 0]
    );
}
#[test]
fn create_and_activation_correlation() {
    let req = request();
    let resp = response();
    for p in [&req, &resp] {
        p.validate_s8().unwrap();
        assert_eq!(Packet::decode(&p.encode().unwrap()).unwrap(), *p);
    }
    let s = EstablishedS8::from_exchange(&req, &resp).unwrap();
    assert_eq!(
        (s.ebi, s.paa, s.sgw_user, s.pgw_user),
        (5, [192, 0, 2, 1], f(4, 0x2222), f(5, 0x4444))
    );
    let mut bad = resp.clone();
    bad.sequence += 1;
    assert_eq!(
        EstablishedS8::from_exchange(&req, &bad),
        Err(Error::Correlation)
    );
    let mut bad = resp.clone();
    bad.teid += 1;
    assert_eq!(
        EstablishedS8::from_exchange(&req, &bad),
        Err(Error::Correlation)
    );
    let mut bad = resp.clone();
    bad.ies.retain(|i| i.kind != 79);
    assert!(EstablishedS8::from_exchange(&req, &bad).is_err());
}
#[test]
fn strict_lengths_groups_and_interfaces() {
    let wire = request().encode().unwrap();
    for n in 0..wire.len() {
        assert!(Packet::decode(&wire[..n]).is_err());
    }
    let mut b = wire.clone();
    b[0] |= 0x10;
    assert_eq!(Packet::decode(&b), Err(Error::Header));
    let mut b = wire.clone();
    b[15] = 0x80;
    assert_eq!(Packet::decode(&b), Err(Error::Instance));
    let mut b = wire.clone();
    b.push(0);
    assert_eq!(Packet::decode(&b), Err(Error::Length));
    let mut b = request();
    b.ies.push(Ie::imsi("001011234567891").unwrap());
    assert_eq!(b.encode(), Err(Error::DuplicateIe));
    assert!(Ie::bearer(vec![Ie::bearer(vec![Ie::ebi(5).unwrap()]).unwrap()]).is_err());
    assert!(Ie::fteid(0, f(8, 1)).is_err());
    assert!(Ie::fteid(2, f(4, 0)).is_err());
    assert!(Ie::ebi(4).is_err());
    assert!(Ie::cause(69).is_err());
    assert_eq!(
        Ie::offending_cause(69, 87, 0).unwrap().value,
        [69, 0, 87, 0, 0, 0]
    );
    let mut p = request();
    p.ies.iter_mut().find(|i| i.kind == 87).unwrap().value[0] = 0x87;
    assert!(p.validate_s8().is_err());
}
#[test]
fn modify_delete_and_rejection() {
    for (req, resp) in [modification(), deletion()] {
        req.validate_s8().unwrap();
        resp.validate_s8().unwrap();
        assert_eq!(Packet::decode(&req.encode().unwrap()).unwrap(), req);
        assert_eq!(Packet::decode(&resp.encode().unwrap()).unwrap(), resp);
    }
    let fail = Packet {
        message_type: MessageType::CreateSessionResponse,
        teid: 0x1111,
        sequence: 0x123456,
        ies: vec![Ie::cause(64).unwrap()],
    };
    fail.validate_s8().unwrap();
    assert!(EstablishedS8::from_exchange(&request(), &fail).is_err());
}
#[tokio::test]
async fn real_loopback_udp_create_modify_delete() {
    use std::time::Duration;
    use tokio::net::UdpSocket;
    let sg = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pg = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = sg.local_addr().unwrap();
    let b = pg.local_addr().unwrap();
    for (req, resp) in [(request(), response()), modification(), deletion()] {
        let expected = resp.clone();
        let (sent, served) = tokio::join!(
            transport::exchange(&sg, b, &req, 0x1111, Duration::from_secs(2)),
            transport::serve_once(&pg, a, Duration::from_secs(2), |received| {
                assert_eq!(received, &req);
                Ok((resp, 0x1111))
            })
        );
        served.unwrap();
        assert_eq!(sent.unwrap(), expected);
    }
    let outside = "192.0.2.99:2123".parse().unwrap();
    assert!(matches!(
        transport::exchange(&sg, outside, &request(), 0x1111, Duration::from_millis(20)).await,
        Err(transport::TransportError::NonLoopback)
    ));
}
