//! Single-peer bounded Tokio TCP simulation over IPv4 loopback exclusively.
//! The caller supplies trusted in-process policy. CER is not peer authentication.
use crate::{
    adapter::{self, TrustedContext},
    APPLICATION,
};
use diameter::{
    Avp, Header, Message, APP_BASE, AVP_AUTH_APPLICATION_ID, AVP_HOST_IP_ADDRESS, AVP_ORIGIN_HOST,
    AVP_ORIGIN_REALM, AVP_PRODUCT_NAME, AVP_RESULT_CODE, AVP_VENDOR_ID, CER_CEA, MAX_FRAME,
};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(3);
const MAX_REQUESTS: usize = 32;
#[derive(Debug)]
pub enum TransportError {
    Io(io::Error),
    Timeout,
    Framing,
    Protocol(diameter::Error),
    Adapter(adapter::AdapterError),
    Peer,
}
impl From<io::Error> for TransportError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<diameter::Error> for TransportError {
    fn from(e: diameter::Error) -> Self {
        Self::Protocol(e)
    }
}
impl From<adapter::AdapterError> for TransportError {
    fn from(e: adapter::AdapterError) -> Self {
        Self::Adapter(e)
    }
}
pub async fn bind_loopback() -> Result<TcpListener, TransportError> {
    Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?)
}
fn is_loopback(addr: SocketAddr) -> bool {
    addr.ip().is_loopback()
}
/// Length-aware framing, independent of TCP packet boundaries. EOF before a
/// frame returns None, while EOF within a frame returns an error and closes.
async fn read_frame(s: &mut TcpStream) -> Result<Option<Vec<u8>>, TransportError> {
    timeout(DEADLINE, async {
        let mut prefix = [0u8; 4];
        if s.read(&mut prefix[..1]).await? == 0 {
            return Ok(None);
        }
        s.read_exact(&mut prefix[1..]).await?;
        let n = u32::from_be_bytes([0, prefix[1], prefix[2], prefix[3]]) as usize;
        if prefix[0] != 1 || !(20..=MAX_FRAME).contains(&n) || n % 4 != 0 {
            return Err(TransportError::Framing);
        }
        let mut frame = vec![0; n];
        frame[..4].copy_from_slice(&prefix);
        s.read_exact(&mut frame[4..]).await?;
        Ok(Some(frame))
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}
async fn write_frame(s: &mut TcpStream, wire: &[u8]) -> Result<(), TransportError> {
    timeout(DEADLINE, s.write_all(wire))
        .await
        .map_err(|_| TransportError::Timeout)??;
    Ok(())
}
fn avp(code: u32, data: &[u8], mandatory: bool) -> Avp<'_> {
    Avp {
        code,
        mandatory,
        vendor: None,
        data,
    }
}
fn capabilities(
    request: bool,
    ids: (u32, u32),
    host: &str,
    realm: &str,
) -> Result<Vec<u8>, TransportError> {
    let vendor = [0u8; 4];
    let app = APPLICATION.to_be_bytes();
    let result = 2001u32.to_be_bytes();
    let mut avps = vec![
        avp(AVP_ORIGIN_HOST, host.as_bytes(), true),
        avp(AVP_ORIGIN_REALM, realm.as_bytes(), true),
        avp(AVP_HOST_IP_ADDRESS, &[0, 1, 127, 0, 0, 1], true),
        avp(AVP_VENDOR_ID, &vendor, true),
        avp(AVP_PRODUCT_NAME, b"iCell Lab", false),
        avp(AVP_AUTH_APPLICATION_ID, &app, true),
    ];
    if !request {
        avps.push(avp(AVP_RESULT_CODE, &result, true));
    }
    let m = Message {
        header: Header {
            flags: if request { 0x80 } else { 0 },
            command: CER_CEA,
            application: APP_BASE,
            hop_by_hop: ids.0,
            end_to_end: ids.1,
        },
        avps,
    };
    m.validate_capabilities()?;
    Ok(m.encode()?)
}
fn check_capabilities(
    wire: &[u8],
    request: bool,
    host: &str,
    realm: &str,
) -> Result<(u32, u32), TransportError> {
    let m = Message::parse(wire)?;
    m.validate_capabilities()?;
    if m.header.flags != if request { 0x80 } else { 0 } {
        return Err(TransportError::Peer);
    }
    let allowed = [
        AVP_ORIGIN_HOST,
        AVP_ORIGIN_REALM,
        AVP_PRODUCT_NAME,
        AVP_HOST_IP_ADDRESS,
        AVP_AUTH_APPLICATION_ID,
        AVP_VENDOR_ID,
        AVP_RESULT_CODE,
    ];
    // Reject even optional extensions in this intentionally narrow handshake.
    if m.avps
        .iter()
        .any(|a| a.vendor.is_some() || !allowed.contains(&a.code))
    {
        return Err(TransportError::Peer);
    }
    let mut app = false;
    for a in &m.avps {
        if a.mandatory == (a.code == AVP_PRODUCT_NAME) {
            return Err(TransportError::Peer);
        }
        match a.code {
            AVP_ORIGIN_HOST if a.data != host.as_bytes() => return Err(TransportError::Peer),
            AVP_ORIGIN_REALM if a.data != realm.as_bytes() => return Err(TransportError::Peer),
            AVP_HOST_IP_ADDRESS if a.data != [0, 1, 127, 0, 0, 1] => {
                return Err(TransportError::Peer)
            }
            AVP_AUTH_APPLICATION_ID if a.unsigned32()? == APPLICATION => app = true,
            AVP_RESULT_CODE if a.unsigned32()? != 2001 => return Err(TransportError::Peer),
            _ => {}
        }
    }
    if !app {
        return Err(TransportError::Peer);
    }
    Ok((m.header.hop_by_hop, m.header.end_to_end))
}
/// One explicitly authorized simulated lab peer. The server will refuse even a
/// mistakenly supplied listener that binds on a non-loopback address. The
/// lifecycle is limited to one connection and 32 charging frames.
pub async fn serve_one<B: icell_charging::CreditBackend>(
    listener: TcpListener,
    engine: &mut B,
    ctx: &TrustedContext<'_>,
    server_host: &str,
    server_realm: &str,
) -> Result<usize, TransportError> {
    if !is_loopback(listener.local_addr()?) {
        return Err(TransportError::Peer);
    }
    let (socket, peer) = timeout(DEADLINE, listener.accept())
        .await
        .map_err(|_| TransportError::Timeout)??;
    serve_connection(socket, peer, engine, ctx, server_host, server_realm).await
}
/// Long-lived isolated service; each connection is bounded, and rejected
/// peers cannot shut down the listener. Shared engine state persists.
pub async fn serve_continuous<B: icell_charging::CreditBackend>(
    listener: TcpListener,
    engine: &mut B,
    ctx: &TrustedContext<'_>,
    server_host: &str,
    server_realm: &str,
) -> Result<(), TransportError> {
    if !is_loopback(listener.local_addr()?) {
        return Err(TransportError::Peer);
    }
    loop {
        let (socket, peer) = listener.accept().await?;
        if serve_connection(socket, peer, engine, ctx, server_host, server_realm)
            .await
            .is_err()
        {
            eprintln!("OCS peer connection rejected or interrupted");
        }
    }
}
/// Serve an already accepted loopback connection using a fixed per-connection
/// trusted context. The actual socket's local and peer addresses are checked.
pub async fn serve_accepted<B: icell_charging::CreditBackend>(
    socket: TcpStream,
    engine: &mut B,
    ctx: &TrustedContext<'_>,
    server_host: &str,
    server_realm: &str,
) -> Result<usize, TransportError> {
    if !is_loopback(socket.local_addr()?) {
        return Err(TransportError::Peer);
    }
    let peer = socket.peer_addr()?;
    serve_connection(socket, peer, engine, ctx, server_host, server_realm).await
}
async fn serve_connection<B: icell_charging::CreditBackend>(
    mut socket: TcpStream,
    peer: SocketAddr,
    engine: &mut B,
    ctx: &TrustedContext<'_>,
    server_host: &str,
    server_realm: &str,
) -> Result<usize, TransportError> {
    if !is_loopback(peer) {
        return Err(TransportError::Peer);
    }
    let cer = read_frame(&mut socket)
        .await?
        .ok_or(TransportError::Framing)?;
    let ids = check_capabilities(&cer, true, ctx.origin_host, ctx.origin_realm)?;
    write_frame(
        &mut socket,
        &capabilities(false, ids, server_host, server_realm)?,
    )
    .await?;
    let mut count = 0;
    while count < MAX_REQUESTS {
        let Some(ccr) = read_frame(&mut socket).await? else {
            return Ok(count);
        };
        let cca = adapter::handle_async(engine, &ccr, ctx, server_host, server_realm).await?;
        write_frame(&mut socket, &cca).await?;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Answer, Request, RequestType, Subscription, Unit};

    fn request() -> Request {
        Request {
            hop_by_hop: 3,
            end_to_end: 4,
            retransmitted: false,
            session_id: "local.invalid;1;1".into(),
            origin_host: "local.invalid".into(),
            origin_realm: "lab.invalid".into(),
            destination_realm: "ocs.invalid".into(),
            service_context: "lab@icell.invalid".into(),
            request_type: RequestType::Initial,
            number: 0,
            subscription: Subscription {
                kind: 1,
                data: "001010000000001".into(),
            },
            rating_group: 42,
            requested: Some(Unit::Octets(100)),
            used: None,
        }
    }
    fn context() -> TrustedContext<'static> {
        TrustedContext {
            origin_host: "local.invalid",
            origin_realm: "lab.invalid",
            destination_realm: "ocs.invalid",
            service_context: "lab@icell.invalid",
            subscription_kind: 1,
            subscription_data: "001010000000001",
            account: "lab-test",
            rating_group: 42,
        }
    }
    #[tokio::test(flavor = "current_thread")]
    async fn real_tcp_handshake_and_charge_fragmented_and_coalesced() {
        let listener = bind_loopback().await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut engine = icell_charging::Engine::new(1, 4);
        engine.provision("lab-test", 100).unwrap();
        engine.tariff(42, icell_charging::Unit::Octets, 1).unwrap();
        let ctx = context();
        let server = serve_one(listener, &mut engine, &ctx, "ocs.invalid", "ocs.invalid");
        let client = async {
            let mut socket = TcpStream::connect(addr).await.unwrap();
            let cer = capabilities(true, (1, 2), "local.invalid", "lab.invalid").unwrap();
            // Framing must not assume a read coincides with a message.
            socket.write_all(&cer[..2]).await.unwrap();
            tokio::task::yield_now().await;
            socket.write_all(&cer[2..]).await.unwrap();
            let cea = read_frame(&mut socket).await.unwrap().unwrap();
            assert_eq!(
                check_capabilities(&cea, false, "ocs.invalid", "ocs.invalid").unwrap(),
                (1, 2)
            );
            let mut r = request();
            let first = r.encode().unwrap();
            r.retransmitted = true;
            r.hop_by_hop = 5;
            let second = r.encode().unwrap();
            let mut coalesced = first;
            coalesced.extend_from_slice(&second);
            socket.write_all(&coalesced).await.unwrap();
            let a = Answer::decode(&read_frame(&mut socket).await.unwrap().unwrap()).unwrap();
            let dup = Answer::decode(&read_frame(&mut socket).await.unwrap().unwrap()).unwrap();
            assert_eq!(a.granted, Some(Unit::Octets(100)));
            assert_eq!(dup.granted, a.granted);
            assert_eq!(dup.hop_by_hop, 5);
            r.request_type = RequestType::Termination;
            r.retransmitted = false;
            r.number = 1;
            r.requested = None;
            r.used = Some(Unit::Octets(25));
            write_frame(&mut socket, &r.encode().unwrap())
                .await
                .unwrap();
            let end = Answer::decode(&read_frame(&mut socket).await.unwrap().unwrap()).unwrap();
            assert_eq!(end.result_code, 2001);
            assert!(end.granted.is_none());
            socket.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(server, client);
        assert_eq!(result.unwrap(), 3);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn rejects_ccr_before_handshake() {
        let listener = bind_loopback().await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut engine = icell_charging::Engine::new(1, 1);
        let ctx = context();
        let server = serve_one(listener, &mut engine, &ctx, "ocs.invalid", "ocs.invalid");
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(&request().encode().unwrap()).await.unwrap();
            s.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(server, client);
        assert!(result.is_err());
    }
    #[tokio::test(flavor = "current_thread")]
    async fn rejects_oversize_prefix_without_allocating_frame() {
        let listener = bind_loopback().await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            assert!(matches!(
                read_frame(&mut socket).await,
                Err(TransportError::Framing)
            ));
        };
        let client = async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(&[1, 0xff, 0xff, 0xfc]).await.unwrap();
        };
        tokio::join!(server, client);
    }
    struct Unavailable;
    impl icell_charging::CreditBackend for Unavailable {
        async fn submit(
            &mut self,
            _request: icell_charging::Request,
        ) -> Result<icell_charging::Decision, icell_charging::BackendError> {
            Err(icell_charging::BackendError::Unavailable)
        }
    }
    #[tokio::test(flavor = "current_thread")]
    async fn unavailable_backend_returns_5012_not_credit_failure() {
        let listener = bind_loopback().await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = context();
        let mut engine = Unavailable;
        let server = serve_one(listener, &mut engine, &ctx, "ocs.invalid", "ocs.invalid");
        let client = async {
            let mut socket = TcpStream::connect(addr).await.unwrap();
            let cer = capabilities(true, (1, 2), "local.invalid", "lab.invalid").unwrap();
            write_frame(&mut socket, &cer).await.unwrap();
            let cea = read_frame(&mut socket).await.unwrap().unwrap();
            assert_eq!(
                check_capabilities(&cea, false, "ocs.invalid", "ocs.invalid").unwrap(),
                (1, 2)
            );
            write_frame(&mut socket, &request().encode().unwrap())
                .await
                .unwrap();
            let answer = Answer::decode(&read_frame(&mut socket).await.unwrap().unwrap()).unwrap();
            assert_eq!(answer.result_code, 5012);
            assert_eq!(answer.granted, None);
            socket.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(server, client);
        assert_eq!(result.unwrap(), 1);
    }
}
