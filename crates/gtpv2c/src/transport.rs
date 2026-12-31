//! One bounded UDP request/response exchange on explicit loopback sockets.
//! Caller controls TEID state. No retries, peer discovery or production transport.
use crate::{Error, Packet};
use std::{net::SocketAddr, time::Duration};
use tokio::{net::UdpSocket, time::timeout};
#[derive(Debug)]
pub enum TransportError {
    NonLoopback,
    Io(std::io::Error),
    Timeout,
    Codec(Error),
    Correlation,
}
impl From<std::io::Error> for TransportError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<Error> for TransportError {
    fn from(e: Error) -> Self {
        Self::Codec(e)
    }
}
type Result<T> = std::result::Result<T, TransportError>;
fn check(socket: &UdpSocket, peer: SocketAddr) -> Result<()> {
    if !socket.local_addr()?.ip().is_loopback() || !peer.ip().is_loopback() {
        return Err(TransportError::NonLoopback);
    }
    Ok(())
}
fn response_matches(req: &Packet, resp: &Packet, expected_teid: u32) -> Result<()> {
    if req.message_type.response() != Some(resp.message_type)
        || req.sequence != resp.sequence
        || resp.teid != expected_teid
    {
        return Err(TransportError::Correlation);
    }
    Ok(())
}
pub async fn exchange(
    socket: &UdpSocket,
    peer: SocketAddr,
    request: &Packet,
    expected_response_teid: u32,
    deadline: Duration,
) -> Result<Packet> {
    exchange_profile(
        socket,
        peer,
        request,
        expected_response_teid,
        deadline,
        Packet::validate_s8,
    )
    .await
}
pub async fn exchange_s11(
    socket: &UdpSocket,
    peer: SocketAddr,
    request: &Packet,
    expected_response_teid: u32,
    deadline: Duration,
) -> Result<Packet> {
    exchange_profile(
        socket,
        peer,
        request,
        expected_response_teid,
        deadline,
        Packet::validate_s11,
    )
    .await
}
async fn exchange_profile(
    socket: &UdpSocket,
    peer: SocketAddr,
    request: &Packet,
    expected_response_teid: u32,
    deadline: Duration,
    validate: fn(&Packet) -> crate::Result<()>,
) -> Result<Packet> {
    check(socket, peer)?;
    validate(request)?;
    if request.message_type.response().is_none() || expected_response_teid == 0 {
        return Err(TransportError::Correlation);
    }
    let wire = request.encode()?;
    timeout(deadline, async {
        if socket.send_to(&wire, peer).await? != wire.len() {
            return Err(TransportError::Correlation);
        }
        let mut buf = [0; crate::MAX_PACKET + 1];
        let (n, source) = socket.recv_from(&mut buf).await?;
        if source != peer {
            return Err(TransportError::Correlation);
        }
        let response = Packet::decode(&buf[..n])?;
        validate(&response)?;
        response_matches(request, &response, expected_response_teid)?;
        Ok(response)
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}
/// Serve a single pre-authorized loopback peer. Handler supplies response TEID
/// from trusted lab state, not directly from an arbitrary packet.
pub async fn serve_once<F>(
    socket: &UdpSocket,
    peer: SocketAddr,
    deadline: Duration,
    handler: F,
) -> Result<()>
where
    F: FnOnce(&Packet) -> crate::Result<(Packet, u32)>,
{
    serve_once_profile(socket, peer, deadline, handler, Packet::validate_s8).await
}
pub async fn serve_once_s11<F>(
    socket: &UdpSocket,
    peer: SocketAddr,
    deadline: Duration,
    handler: F,
) -> Result<()>
where
    F: FnOnce(&Packet) -> crate::Result<(Packet, u32)>,
{
    serve_once_profile(socket, peer, deadline, handler, Packet::validate_s11).await
}
async fn serve_once_profile<F>(
    socket: &UdpSocket,
    peer: SocketAddr,
    deadline: Duration,
    handler: F,
    validate: fn(&Packet) -> crate::Result<()>,
) -> Result<()>
where
    F: FnOnce(&Packet) -> crate::Result<(Packet, u32)>,
{
    check(socket, peer)?;
    timeout(deadline, async {
        let mut buf = [0; crate::MAX_PACKET + 1];
        let (n, source) = socket.recv_from(&mut buf).await?;
        if source != peer {
            return Err(TransportError::Correlation);
        }
        let req = Packet::decode(&buf[..n])?;
        validate(&req)?;
        if req.message_type.response().is_none() {
            return Err(TransportError::Correlation);
        }
        let (response, expected_teid) = handler(&req)?;
        validate(&response)?;
        response_matches(&req, &response, expected_teid)?;
        let bytes = response.encode()?;
        if socket.send_to(&bytes, source).await? != bytes.len() {
            return Err(TransportError::Correlation);
        }
        Ok(())
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

/// S11 peer handler may await a separate, correlated S8 request before
/// answering the MME. Exactly one bounded datagram exchange.
pub async fn serve_once_s11_async<F, Fut>(
    socket: &UdpSocket,
    peer: SocketAddr,
    deadline: Duration,
    handler: F,
) -> Result<()>
where
    F: FnOnce(Packet) -> Fut,
    Fut: std::future::Future<Output = crate::Result<(Packet, u32)>>,
{
    check(socket, peer)?;
    timeout(deadline, async {
        let mut buf = [0; crate::MAX_PACKET + 1];
        let (n, source) = socket.recv_from(&mut buf).await?;
        if source != peer {
            return Err(TransportError::Correlation);
        }
        let req = Packet::decode(&buf[..n])?;
        req.validate_s11()?;
        if req.message_type.response().is_none() {
            return Err(TransportError::Correlation);
        }
        let (response, expected) = handler(req.clone()).await?;
        response.validate_s11()?;
        response_matches(&req, &response, expected)?;
        let bytes = response.encode()?;
        if socket.send_to(&bytes, source).await? != bytes.len() {
            return Err(TransportError::Correlation);
        }
        Ok(())
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}
