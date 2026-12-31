use icell_sigtran::*;
const UP: &[u8] = &[1, 0, 3, 1, 0, 0, 0, 8];
const UP_ACK: &[u8] = &[1, 0, 3, 4, 0, 0, 0, 8];
const ACTIVE: &[u8] = &[
    1, 0, 4, 1, 0, 0, 0, 24, 0, 11, 0, 8, 0, 0, 0, 1, 0, 6, 0, 8, 0, 0, 0, 7,
];
const ACTIVE_ACK: &[u8] = &[
    1, 0, 4, 3, 0, 0, 0, 24, 0, 11, 0, 8, 0, 0, 0, 1, 0, 6, 0, 8, 0, 0, 0, 7,
];
// Hand-built RFC4666 common header/TLV and Q.713 SCCP class 0 UDT.
const DATA: &[u8] = &[
    1, 0, 1, 1, 0, 0, 0, 64, 0, 6, 0, 8, 0, 0, 0, 7, 2, 16, 0, 46, 0, 0, 0, 1, 0, 0, 0, 2, 3, 2, 0,
    1, 9, 0, 3, 7, 11, 4, 0x43, 2, 0, 0xfd, 4, 0x43, 1, 0, 0xfd, 14, b'I', b'C', b'E', b'L', b'L',
    b'-', b'L', b'A', b'B', b'-', b'P', b'I', b'N', b'G', 0, 0,
];
fn route() -> Route {
    Route::new(7, 2, 1).unwrap()
}
fn request() -> Message {
    Message::Data {
        context: 7,
        sls: 1,
        udt: Udt {
            called: 2,
            calling: 1,
            body: Body::Ping,
        },
    }
}
#[test]
fn independent_vectors() {
    for (wire, message) in [
        (UP, Message::Up),
        (UP_ACK, Message::UpAck),
        (ACTIVE, Message::Active { context: 7 }),
        (ACTIVE_ACK, Message::ActiveAck { context: 7 }),
        (DATA, request()),
    ] {
        assert_eq!(Message::decode(wire).unwrap(), message);
        assert_eq!(message.encode().unwrap(), wire);
        for n in 0..wire.len() {
            assert!(Message::decode(&wire[..n]).is_err());
        }
    }
}
#[test]
fn scope_state_and_stream() {
    let mut g = Gateway::new(route()).unwrap();
    assert_eq!(g.receive(1, DATA), Err(Error::State));
    assert_eq!(g.receive(1, UP), Err(Error::Stream));
    assert_eq!(g.receive(0, UP).unwrap(), UP_ACK);
    assert_eq!(
        g.receive(0, &Message::Active { context: 8 }.encode().unwrap()),
        Err(Error::Scope)
    );
    assert_eq!(g.receive(0, ACTIVE).unwrap(), ACTIVE_ACK);
    assert_eq!(g.receive(0, DATA), Err(Error::Stream));
    let mut wrong = DATA.to_vec();
    wrong[27] = 3;
    assert!(g.receive(1, &wrong).is_err());
    let mut wrong = DATA.to_vec();
    wrong[15] = 8;
    assert_eq!(g.receive(1, &wrong), Err(Error::Scope));
    let mut wrong = DATA.to_vec();
    wrong[40] = 6; // no private subsystem
    assert!(g.receive(1, &wrong).is_err());
    let mut wrong = DATA.to_vec();
    wrong[62] = 1; // padding
    assert!(g.receive(1, &wrong).is_err());
    let reply = g.receive(1, DATA).unwrap();
    assert_eq!(
        Message::decode(&reply).unwrap(),
        Message::Data {
            context: 7,
            sls: 1,
            udt: Udt {
                called: 1,
                calling: 2,
                body: Body::Pong
            }
        }
    );
    assert_eq!(g.state(), State::Active);
}
#[cfg(target_os = "linux")]
#[test]
fn actual_sctp_m3ua() {
    use ran_transport::{
        RanProtocol,
        linux::{Association, Config, Listener},
    };
    use std::net::{Ipv4Addr, SocketAddrV4};
    let config = Config::new(RanProtocol::M3ua);
    let listener = Listener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), config).unwrap();
    let addr = listener.local_addr().unwrap();
    let t = std::thread::spawn(move || serve_once(&listener, route()));
    let mut client = Association::connect(addr, config).unwrap();
    for (stream, msg, expected) in [
        (0, UP, Message::UpAck),
        (0, ACTIVE, Message::ActiveAck { context: 7 }),
        (
            1,
            DATA,
            Message::Data {
                context: 7,
                sls: 1,
                udt: Udt {
                    called: 1,
                    calling: 2,
                    body: Body::Pong,
                },
            },
        ),
    ] {
        client.send(stream, msg).unwrap();
        let rec = client.recv().unwrap();
        assert_eq!(rec.stream, stream);
        assert_eq!(Message::decode(&rec.payload).unwrap(), expected);
    }
    t.join().unwrap().unwrap();
}
