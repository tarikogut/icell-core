#![forbid(unsafe_code)]
//! RFC 3550 RTP V2 fixed-header profile and real UDP media endpoint.
//! No codec encoding/decoding, SRTP, RTCP, CSRC, RTP extensions or public media.
use std::{io, net::SocketAddrV4, time::Duration};
use tokio::{net::UdpSocket, time::timeout};
const MAX_PAYLOAD: usize = 1200;
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    InvalidHeader,
    InvalidPayload,
    WrongPeer,
    WrongStream,
    Replay,
    OutOfOrder,
    Timeout,
    Closed,
}
impl From<io::Error> for Error {
    fn from(v: io::Error) -> Self {
        Self::Io(v)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet<'a> {
    pub marker: bool,
    pub payload_type: u8,
    pub sequence: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub payload: &'a [u8],
}
impl<'a> Packet<'a> {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.payload_type > 127 || self.ssrc == 0 {
            return Err(Error::InvalidHeader);
        }
        if self.payload.is_empty() || self.payload.len() > MAX_PAYLOAD {
            return Err(Error::InvalidPayload);
        }
        let mut out = Vec::with_capacity(12 + self.payload.len());
        out.extend_from_slice(&[0x80, self.payload_type | if self.marker { 0x80 } else { 0 }]);
        out.extend(self.sequence.to_be_bytes());
        out.extend(self.timestamp.to_be_bytes());
        out.extend(self.ssrc.to_be_bytes());
        out.extend_from_slice(self.payload);
        Ok(out)
    }
    pub fn decode(wire: &'a [u8]) -> Result<Self, Error> {
        if wire.len() < 13 || wire.len() > 12 + MAX_PAYLOAD || wire[0] != 0x80 {
            return Err(Error::InvalidHeader);
        }
        let p = Self {
            marker: wire[1] & 0x80 != 0,
            payload_type: wire[1] & 0x7f,
            sequence: u16::from_be_bytes([wire[2], wire[3]]),
            timestamp: u32::from_be_bytes(wire[4..8].try_into().map_err(|_| Error::InvalidHeader)?),
            ssrc: u32::from_be_bytes(wire[8..12].try_into().map_err(|_| Error::InvalidHeader)?),
            payload: &wire[12..],
        };
        if p.ssrc == 0 {
            return Err(Error::InvalidHeader);
        }
        Ok(p)
    }
}
#[derive(Debug, Clone, Copy)]
pub struct Binding {
    pub peer: SocketAddrV4,
    pub local_ssrc: u32,
    pub remote_ssrc: u32,
    pub payload_type: u8,
    pub initial_sequence: u16,
}
pub struct Endpoint {
    socket: Option<UdpSocket>,
    binding: Binding,
    next: u16,
    last: Option<(u16, u32)>,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Media {
    pub sequence: u16,
    pub timestamp: u32,
    pub payload: Vec<u8>,
    pub marker: bool,
}
impl Endpoint {
    /// Caller supplies trusted SDP/control-plane correlation; loopback itself is
    /// not production authentication. SRTP/IPsec and jitter handling are pending.
    pub async fn bind(local: SocketAddrV4, binding: Binding) -> Result<Self, Error> {
        if !local.ip().is_loopback()
            || !binding.peer.ip().is_loopback()
            || binding.peer.port() == 0
            || binding.local_ssrc == 0
            || binding.remote_ssrc == 0
            || binding.local_ssrc == binding.remote_ssrc
            || binding.payload_type > 127
        {
            return Err(Error::WrongStream);
        }
        let socket = UdpSocket::bind(local).await?;
        if socket.local_addr()? == std::net::SocketAddr::V4(binding.peer) {
            return Err(Error::WrongPeer);
        }
        Ok(Self {
            socket: Some(socket),
            binding,
            next: binding.initial_sequence,
            last: None,
        })
    }
    pub async fn send(
        &mut self,
        timestamp: u32,
        marker: bool,
        payload: &[u8],
    ) -> Result<(), Error> {
        let s = self.socket.as_ref().ok_or(Error::Closed)?;
        let p = Packet {
            marker,
            payload_type: self.binding.payload_type,
            sequence: self.next,
            timestamp,
            ssrc: self.binding.local_ssrc,
            payload,
        }
        .encode()?;
        if s.send_to(&p, self.binding.peer).await? != p.len() {
            return Err(Error::InvalidPayload);
        }
        self.next = self.next.wrapping_add(1);
        Ok(())
    }
    pub async fn receive(&mut self) -> Result<Media, Error> {
        let s = self.socket.as_ref().ok_or(Error::Closed)?;
        let mut buf = [0u8; 12 + MAX_PAYLOAD + 1];
        let (n, peer) = timeout(Duration::from_secs(2), s.recv_from(&mut buf))
            .await
            .map_err(|_| Error::Timeout)??;
        if peer != std::net::SocketAddr::V4(self.binding.peer) {
            return Err(Error::WrongPeer);
        }
        let p = Packet::decode(&buf[..n])?;
        if p.ssrc != self.binding.remote_ssrc || p.payload_type != self.binding.payload_type {
            return Err(Error::WrongStream);
        }
        if let Some((seq, ts)) = self.last {
            let delta = p.sequence.wrapping_sub(seq);
            if delta == 0 {
                return Err(Error::Replay);
            }
            if delta > 64 || p.timestamp.wrapping_sub(ts) > 0x7fff_ffff {
                return Err(Error::OutOfOrder);
            }
        }
        self.last = Some((p.sequence, p.timestamp));
        Ok(Media {
            sequence: p.sequence,
            timestamp: p.timestamp,
            payload: p.payload.to_vec(),
            marker: p.marker,
        })
    }
    pub fn close(&mut self) {
        self.socket = None;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc_wire_vector() {
        let p = Packet {
            marker: true,
            payload_type: 96,
            sequence: 0x1234,
            timestamp: 0x01020304,
            ssrc: 0x11223344,
            payload: &[0x55, 0x66],
        };
        let expected = [
            0x80, 0xe0, 0x12, 0x34, 1, 2, 3, 4, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        ];
        assert_eq!(p.encode().unwrap(), expected);
        assert_eq!(Packet::decode(&expected).unwrap(), p);
        for i in 0..13 {
            assert!(Packet::decode(&expected[..i]).is_err());
        }
        let mut bad = expected;
        bad[0] = 0x90;
        assert!(Packet::decode(&bad).is_err());
    }
    #[tokio::test]
    async fn genuine_bidirectional_udp_and_close() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(aa) = a.local_addr().unwrap() else {
            panic!()
        };
        let std::net::SocketAddr::V4(bb) = b.local_addr().unwrap() else {
            panic!()
        };
        drop(a);
        drop(b);
        let mut left = Endpoint::bind(
            aa,
            Binding {
                peer: bb,
                local_ssrc: 1,
                remote_ssrc: 2,
                payload_type: 96,
                initial_sequence: 65535,
            },
        )
        .await
        .unwrap();
        let mut right = Endpoint::bind(
            bb,
            Binding {
                peer: aa,
                local_ssrc: 2,
                remote_ssrc: 1,
                payload_type: 96,
                initial_sequence: 8,
            },
        )
        .await
        .unwrap();
        left.send(100, true, &[1, 2, 3]).await.unwrap();
        assert_eq!(
            right.receive().await.unwrap(),
            Media {
                sequence: 65535,
                timestamp: 100,
                payload: vec![1, 2, 3],
                marker: true
            }
        );
        left.send(260, false, &[4, 5]).await.unwrap();
        assert_eq!(right.receive().await.unwrap().sequence, 0);
        right.send(200, false, &[9, 8]).await.unwrap();
        assert_eq!(left.receive().await.unwrap().payload, vec![9, 8]);
        left.close();
        right.close();
        assert!(matches!(
            left.send(360, false, &[1]).await,
            Err(Error::Closed)
        ));
    }
    #[tokio::test]
    async fn rejects_wrong_stream_peer_and_replay() {
        let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reserve = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(src) = source.local_addr().unwrap() else {
            panic!()
        };
        let std::net::SocketAddr::V4(dst) = reserve.local_addr().unwrap() else {
            panic!()
        };
        drop(reserve);
        let mut ep = Endpoint::bind(
            dst,
            Binding {
                peer: src,
                local_ssrc: 7,
                remote_ssrc: 8,
                payload_type: 96,
                initial_sequence: 1,
            },
        )
        .await
        .unwrap();
        let mut p = Packet {
            marker: false,
            payload_type: 96,
            sequence: 1,
            timestamp: 100,
            ssrc: 8,
            payload: &[1],
        };
        other.send_to(&p.encode().unwrap(), dst).await.unwrap();
        assert!(matches!(ep.receive().await, Err(Error::WrongPeer)));
        p.ssrc = 9;
        source.send_to(&p.encode().unwrap(), dst).await.unwrap();
        assert!(matches!(ep.receive().await, Err(Error::WrongStream)));
        p.ssrc = 8;
        source.send_to(&p.encode().unwrap(), dst).await.unwrap();
        assert!(ep.receive().await.is_ok());
        source.send_to(&p.encode().unwrap(), dst).await.unwrap();
        assert!(matches!(ep.receive().await, Err(Error::Replay)));
    }
}
