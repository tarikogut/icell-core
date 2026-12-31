//! Standalone synthetic SIP UA using explicitly assigned UERANSIM TUN IPv4.
use icell_ims_service::aka;
use ims_sip::{Message, StartLine};
use std::{
    net::{SocketAddrV4, UdpSocket},
    time::Duration,
};
use zeroize::Zeroizing;
type Any = Box<dyn std::error::Error>;
const REALM: &str = "ims.invalid";
const A: &str = "sip:alice@ims.invalid";
const B: &str = "sip:bob@ims.invalid";
const CALL: &str = "ue-ims-call";
const SIP: &str = "10.45.1.1:5060";
const MEDIA: &str = "10.45.1.1:17000";
fn key(name: &str) -> Result<Zeroizing<[u8; 16]>, Any> {
    let s = Zeroizing::new(std::env::var(name)?);
    if s.len() != 32 || !s.is_ascii() {
        return Err("invalid test key".into());
    }
    let mut k = Zeroizing::new([0; 16]);
    for i in 0..16 {
        k[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    Ok(k)
}
fn req(
    method: &str,
    uri: &str,
    src: SocketAddrV4,
    from: &str,
    to: &str,
    id: &str,
    seq: u32,
    headers: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut w=format!("{method} {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {src};branch=z9hG4bKfixture-{id}-{seq}\r\nFrom: {from}\r\nTo: {to}\r\nCall-ID: {id}\r\nCSeq: {seq} {method}\r\nMax-Forwards: 70\r\n{headers}Content-Length: {}\r\n\r\n",body.len()).into_bytes();
    w.extend_from_slice(body);
    w
}
fn hdr<'a>(m: &Message<'a>, n: &str) -> Result<&'a str, Any> {
    m.one(n).map_err(|_| "SIP header error".into())
}
fn parse(w: &[u8]) -> Result<Message<'_>, Any> {
    Message::parse(w).map_err(|_| "SIP parse error".into())
}
fn answer(m: &Message<'_>, to: &str, body: &[u8]) -> Result<Vec<u8>, Any> {
    let mut w=format!("SIP/2.0 200 OK\r\nVia: {}\r\nFrom: {}\r\nTo: {to}\r\nCall-ID: {}\r\nCSeq: {}\r\n{}Content-Length: {}\r\n\r\n",hdr(m,"via")?,hdr(m,"from")?,hdr(m,"call-id")?,hdr(m,"cseq")?,if body.is_empty(){""}else{"Content-Type: application/sdp\r\n"},body.len()).into_bytes();
    w.extend_from_slice(body);
    Ok(w)
}
fn sdp(a: SocketAddrV4) -> Vec<u8> {
    format!("v=0\r\no=lab 1 1 IN IP4 {}\r\ns=lab\r\nc=IN IP4 {}\r\nt=0 0\r\nm=audio {} RTP/AVP 96\r\na=rtpmap:96 L16/8000/1\r\n",a.ip(),a.ip(),a.port()).into_bytes()
}
fn read(s: &UdpSocket, expected: &str) -> Result<Vec<u8>, Any> {
    let mut b = vec![0; 8192];
    let (n, peer) = s.recv_from(&mut b)?;
    if peer.to_string() != expected {
        return Err("wrong peer".into());
    }
    b.truncate(n);
    Ok(b)
}
fn status(w: &[u8], code: u16) -> Result<(), Any> {
    if matches!(parse(w)?.start(),StartLine::Response{code:c,..} if *c==code) {
        Ok(())
    } else {
        Err("unexpected SIP response".into())
    }
}
fn method(w: &[u8], name: &str) -> Result<(), Any> {
    if matches!(parse(w)?.start(),StartLine::Request{method,..} if *method==name) {
        Ok(())
    } else {
        Err("unexpected SIP request".into())
    }
}
fn send(s: &UdpSocket, w: &[u8], dest: &str) -> Result<(), Any> {
    s.send_to(w, dest)?;
    Ok(())
}
fn register(s: &UdpSocket, src: SocketAddrV4, user: &str, public: &str) -> Result<(), Any> {
    let to = format!("<{public}>");
    let from = format!("{to};tag=ua");
    let private = format!("{user}@{REALM}");
    let id = format!("reg-{user}");
    let extra = format!("Contact: <sip:ua@{src}>\r\nExpires: 300\r\n");
    let uri = format!("sip:{REALM}");
    send(
        s,
        &req("REGISTER", &uri, src, &from, &to, &id, 1, &extra, &[]),
        SIP,
    )?;
    let q = read(s, SIP)?;
    status(&q, 401)?;
    let m = parse(&q)?;
    let challenge = aka::parse(hdr(&m, "www-authenticate")?).map_err(|_| "challenge invalid")?;
    let nonce = challenge.get("nonce").ok_or("nonce absent")?;
    let res = aka::verify_autn(
        &*key("ICELL_TEST_K")?,
        &*key("ICELL_TEST_OPC")?,
        nonce,
        &mut 0,
    )
    .map_err(|_| "AUTN invalid")?;
    let cnonce = "abcdef012345";
    let digest = aka::digest(&private, REALM, &res, nonce, cnonce, &uri);
    let auth=format!("{extra}Authorization: Digest username=\"{private}\", realm=\"{REALM}\", nonce=\"{nonce}\", uri=\"{uri}\", algorithm=AKAv1-MD5, qop=auth, nc=00000001, cnonce=\"{cnonce}\", response=\"{}\"\r\n",digest.as_str());
    send(
        s,
        &req("REGISTER", &uri, src, &from, &to, &id, 2, &auth, &[]),
        SIP,
    )?;
    status(&read(s, SIP)?, 200)?;
    println!("UE {user}: TUN IPv4 {src}, verified AUTN and SIP AKA REGISTER 200");
    Ok(())
}
fn rtp(s: &UdpSocket, id: u32, data: &[u8]) -> Result<(), Any> {
    let w = icell_rtp::Packet {
        marker: true,
        payload_type: 96,
        sequence: 1,
        timestamp: 160,
        ssrc: id,
        payload: data,
    }
    .encode()
    .map_err(|_| "RTP encode")?;
    send(s, &w, MEDIA)
}
fn media_read(s: &UdpSocket, data: &[u8]) -> Result<(), Any> {
    let w = read(s, MEDIA)?;
    let p = icell_rtp::Packet::decode(&w).map_err(|_| "RTP decode")?;
    if p.payload != data {
        return Err("wrong RTP bytes".into());
    }
    Ok(())
}
fn main() -> Result<(), Any> {
    if std::env::var("ICELL_INTEGRATION_TEST").as_deref() != Ok("1") {
        return Err("synthetic integration test only".into());
    }
    let role = std::env::args().nth(1).ok_or("role required")?;
    let (ip, public, port) = match role.as_str() {
        "alice" => ("10.45.0.2", A, 16000),
        "bob" => ("10.45.0.3", B, 16002),
        _ => return Err("invalid role".into()),
    };
    let addr: SocketAddrV4 = format!("{ip}:5060").parse()?;
    let media: SocketAddrV4 = format!("{ip}:{port}").parse()?;
    let s = UdpSocket::bind(addr)?;
    let r = UdpSocket::bind(media)?;
    for x in [&s, &r] {
        x.set_read_timeout(Some(Duration::from_secs(4)))?;
    }
    register(&s, addr, &role, public)?;
    let from = format!("<{A}>;tag=alice");
    let to = format!("<{B}>");
    let tagged = format!("{to};tag=bob");
    if role == "alice" {
        send(
            &s,
            &req(
                "INVITE",
                B,
                addr,
                &from,
                &to,
                CALL,
                1,
                "Content-Type: application/sdp\r\n",
                &sdp(media),
            ),
            SIP,
        )?;
        status(&read(&s, SIP)?, 200)?;
        send(
            &s,
            &req("ACK", B, addr, &from, &tagged, CALL, 1, "", &[]),
            SIP,
        )?;
        std::thread::sleep(Duration::from_millis(100));
        rtp(&r, 1, &[1, 2, 3, 4])?;
        media_read(&r, &[9, 8, 7, 6])?;
        println!("UE alice: bidirectional RTP synthetic payload verified");
        send(
            &s,
            &req("BYE", B, addr, &from, &tagged, CALL, 2, "", &[]),
            SIP,
        )?;
        status(&read(&s, SIP)?, 200)?;
        println!("UE alice: SIP BYE 200");
    } else {
        let w = read(&s, SIP)?;
        method(&w, "INVITE")?;
        send(&s, &answer(&parse(&w)?, &tagged, &sdp(media))?, SIP)?;
        method(&read(&s, SIP)?, "ACK")?;
        media_read(&r, &[1, 2, 3, 4])?;
        rtp(&r, 2, &[9, 8, 7, 6])?;
        println!("UE bob: bidirectional RTP synthetic payload verified");
        let w = read(&s, SIP)?;
        method(&w, "BYE")?;
        send(&s, &answer(&parse(&w)?, &tagged, &[])?, SIP)?;
        println!("UE bob: SIP BYE answered");
    }
    Ok(())
}
