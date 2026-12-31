//! Persistent bounded SMF PFCP client for one exact loopback UPF.
use crate::{
    association::{Association, Body},
    Error,
};
use icell_pfcp::{Heartbeat, HeartbeatKind};
use icell_pfcp_session as pfcp;
use std::{
    collections::BTreeMap,
    net::{SocketAddr, SocketAddrV4, UdpSocket},
    time::Duration,
};

pub struct Client {
    socket: UdpSocket,
    peer: SocketAddrV4,
    local: SocketAddrV4,
    recovery: u32,
    up_recovery: Option<u32>,
    sequence: u32,
    associated: bool,
    sessions: BTreeMap<u64, u64>,
}
impl Client {
    pub fn connect(local: SocketAddrV4, peer: SocketAddrV4, recovery: u32) -> Result<Self, Error> {
        if !local.ip().is_loopback() || !peer.ip().is_loopback() || peer.port() == 0 {
            return Err(Error::Unauthorized);
        }
        let socket = UdpSocket::bind(local)?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        let SocketAddr::V4(local) = socket.local_addr()? else {
            return Err(Error::Unauthorized);
        };
        let mut client = Self {
            socket,
            peer,
            local,
            recovery,
            up_recovery: None,
            sequence: 1,
            associated: false,
            sessions: BTreeMap::new(),
        };
        let sequence = client.next()?;
        let request = Association {
            sequence,
            body: Body::SetupRequest {
                node: *local.ip(),
                recovery,
            },
        }
        .encode()?;
        let response = Association::decode(&client.exchange(&request)?)?;
        if response.sequence != sequence {
            return Err(Error::Correlation);
        }
        match response.body {
            Body::SetupResponse { node, cause: 1, .. } if node == *peer.ip() => {
                client.associated = true;
                client.heartbeat()?;
                Ok(client)
            }
            Body::SetupResponse { cause: 64, .. } => Err(Error::Rejected),
            _ => Err(Error::Correlation),
        }
    }
    pub fn local_addr(&self) -> SocketAddrV4 {
        self.local
    }
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }
    pub fn associated(&self) -> bool {
        self.associated
    }
    fn next(&mut self) -> Result<u32, Error> {
        let seq = self.sequence;
        self.sequence = seq
            .checked_add(1)
            .filter(|s| *s <= 0xff_ffff)
            .ok_or(Error::State)?;
        Ok(seq)
    }
    fn exchange(&mut self, wire: &[u8]) -> Result<Vec<u8>, Error> {
        if self.socket.send_to(wire, self.peer)? != wire.len() {
            return Err(Error::Wire);
        }
        let mut buf = [0u8; pfcp::MAX_SESSION_PACKET + 1];
        let (n, source) = match self.socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) => {
                self.associated = false;
                self.sessions.clear();
                return Err(e.into());
            }
        };
        if source != SocketAddr::V4(self.peer) || n > pfcp::MAX_SESSION_PACKET {
            return Err(Error::Correlation);
        }
        Ok(buf[..n].to_vec())
    }
    pub fn heartbeat(&mut self) -> Result<(), Error> {
        if !self.associated {
            return Err(Error::State);
        }
        let sequence = self.next()?;
        let wire = Heartbeat {
            kind: HeartbeatKind::Request,
            sequence,
            recovery_timestamp: self.recovery,
        }
        .encode()
        .map_err(|_| Error::Wire)?;
        let response = Heartbeat::decode(&self.exchange(&wire)?).map_err(|_| Error::Wire)?;
        if response.kind != HeartbeatKind::Response || response.sequence != sequence {
            return Err(Error::Correlation);
        }
        if self
            .up_recovery
            .is_some_and(|old| old != response.recovery_timestamp)
        {
            self.associated = false;
            self.sessions.clear();
            return Err(Error::RecoveryChanged);
        }
        self.up_recovery = Some(response.recovery_timestamp);
        Ok(())
    }
    fn request(&mut self, body: pfcp::RequestBody) -> Result<pfcp::ResponseBody, Error> {
        if !self.associated {
            return Err(Error::State);
        }
        let sequence = self.next()?;
        let wire = pfcp::SessionRequest { sequence, body }.encode()?;
        let response = pfcp::SessionResponse::decode(&self.exchange(&wire)?)?;
        if response.sequence != sequence {
            return Err(Error::Correlation);
        }
        Ok(response.body)
    }
    pub fn establish(&mut self, cp_seid: u64, rules: pfcp::Rules) -> Result<u64, Error> {
        if cp_seid == 0
            || self.sessions.len() >= 1024
            || self.sessions.values().any(|v| *v == cp_seid)
        {
            return Err(Error::State);
        }
        let node = *self.local.ip();
        match self.request(pfcp::RequestBody::Establish {
            node,
            cp: pfcp::FSeid {
                seid: cp_seid,
                ipv4: node,
            },
            rules,
        })? {
            pfcp::ResponseBody::Established {
                cp_seid: actual,
                node,
                cause: pfcp::Cause::Accepted,
                up: Some(up),
            } if actual == cp_seid
                && node == *self.peer.ip()
                && up.ipv4 == node
                && up.seid != 0
                && !self.sessions.contains_key(&up.seid) =>
            {
                self.sessions.insert(up.seid, cp_seid);
                Ok(up.seid)
            }
            pfcp::ResponseBody::Established {
                cause: pfcp::Cause::Rejected,
                ..
            } => Err(Error::Rejected),
            _ => Err(Error::Correlation),
        }
    }
    pub fn modify(&mut self, up_seid: u64, changes: Vec<pfcp::Change>) -> Result<(), Error> {
        let cp = *self.sessions.get(&up_seid).ok_or(Error::State)?;
        match self.request(pfcp::RequestBody::Modify { up_seid, changes })? {
            pfcp::ResponseBody::Modified {
                cp_seid,
                cause: pfcp::Cause::Accepted,
            } if cp_seid == cp => Ok(()),
            pfcp::ResponseBody::Modified {
                cause: pfcp::Cause::Rejected,
                ..
            } => Err(Error::Rejected),
            _ => Err(Error::Correlation),
        }
    }
    pub fn delete(&mut self, up_seid: u64) -> Result<(), Error> {
        let cp = *self.sessions.get(&up_seid).ok_or(Error::State)?;
        match self.request(pfcp::RequestBody::Delete { up_seid })? {
            pfcp::ResponseBody::Deleted {
                cp_seid,
                cause: pfcp::Cause::Accepted,
            } if cp_seid == cp => {
                self.sessions.remove(&up_seid);
                Ok(())
            }
            _ => Err(Error::Correlation),
        }
    }
    pub fn release(&mut self) -> Result<(), Error> {
        let sequence = self.next()?;
        let wire = Association {
            sequence,
            body: Body::ReleaseRequest {
                node: *self.local.ip(),
            },
        }
        .encode()?;
        let response = Association::decode(&self.exchange(&wire)?)?;
        if response.sequence != sequence
            || response.body
                != (Body::ReleaseResponse {
                    node: *self.peer.ip(),
                    cause: 1,
                })
        {
            return Err(Error::Correlation);
        }
        self.associated = false;
        self.sessions.clear();
        Ok(())
    }
}
