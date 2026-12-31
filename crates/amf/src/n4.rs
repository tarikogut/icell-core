//! Actual PFCP datagrams between one preauthorized local SMF and UPF socket.
//! The UPF SessionTable is independent of the SMF Manager. No external
//! association negotiation, heartbeat/recovery, or carrier routing.
#![forbid(unsafe_code)]
use icell_pfcp_session as pfcp;
use icell_session::{RanPeer, Resources};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    time::Duration,
};

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Codec(pfcp::Error),
    Remote(icell_upf::Error),
    InvalidEndpoint,
    Correlation,
    Rejected,
    State,
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "N4: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<pfcp::Error> for Error {
    fn from(e: pfcp::Error) -> Self {
        Self::Codec(e)
    }
}

pub struct LocalLink {
    cp: UdpSocket,
    up: UdpSocket,
    cp_addr: SocketAddrV4,
    up_addr: SocketAddrV4,
    table: pfcp::SessionTable,
    resources: Resources,
    upf_n3: Ipv4Addr,
    ran_n3: Ipv4Addr,
    cp_seid: u64,
    up_seid: Option<u64>,
    next_sequence: u32,
    active_ran: Option<RanPeer>,
}
impl LocalLink {
    pub fn establish(
        cp: SocketAddrV4,
        up: SocketAddrV4,
        resources: Resources,
        upf_n3: Ipv4Addr,
        ran_n3: Ipv4Addr,
    ) -> Result<Self, Error> {
        if !cp.ip().is_loopback()
            || !up.ip().is_loopback()
            || !upf_n3.is_loopback()
            || !ran_n3.is_loopback()
            || upf_n3 == ran_n3
            || resources.upf_teid == 0
            || !(1..=63).contains(&resources.default_qfi)
            || !resources.ue_ipv4.is_private()
        {
            return Err(Error::InvalidEndpoint);
        }
        // Port zero permitted for independent tests; configured integration uses 8805.
        let cp = UdpSocket::bind(cp)?;
        let up = UdpSocket::bind(up)?;
        for socket in [&cp, &up] {
            socket.set_read_timeout(Some(Duration::from_secs(2)))?;
            socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        }
        let (SocketAddr::V4(cp_addr), SocketAddr::V4(up_addr)) =
            (cp.local_addr()?, up.local_addr()?)
        else {
            return Err(Error::InvalidEndpoint);
        };
        if cp_addr == up_addr {
            return Err(Error::InvalidEndpoint);
        }
        let table = pfcp::SessionTable::new(
            *up_addr.ip(),
            pfcp::PeerPolicy {
                cp_peer: cp_addr,
                allowed_ue: vec![resources.ue_ipv4],
                local_tunnels: vec![upf_n3],
                remote_tunnels: vec![ran_n3],
            },
            1,
            8,
        )?;
        // A unique local CP SEID derived from the allocated non-recycled UPF
        // TEID inside this single-session isolated profile.
        let mut link = Self {
            cp,
            up,
            cp_addr,
            up_addr,
            table,
            resources,
            upf_n3,
            ran_n3,
            cp_seid: u64::from(resources.upf_teid),
            up_seid: None,
            next_sequence: 1,
            active_ran: None,
        };
        let rules = link.drop_rules();
        let response = link.exchange(pfcp::RequestBody::Establish {
            node: *cp_addr.ip(),
            cp: pfcp::FSeid {
                seid: link.cp_seid,
                ipv4: *cp_addr.ip(),
            },
            rules: rules.clone(),
        })?;
        match response {
            pfcp::ResponseBody::Established {
                cp_seid,
                node,
                cause: pfcp::Cause::Accepted,
                up: Some(up),
            } if cp_seid == link.cp_seid
                && node == *up_addr.ip()
                && up.ipv4 == node
                && up.seid != 0 =>
            {
                let installed = link.table.session(up.seid).ok_or(Error::Correlation)?;
                if installed.rules != rules || installed.up != up || installed.cp.seid != cp_seid {
                    return Err(Error::Correlation);
                }
                link.up_seid = Some(up.seid);
                Ok(link)
            }
            pfcp::ResponseBody::Established {
                cause: pfcp::Cause::Rejected,
                ..
            } => Err(Error::Rejected),
            _ => Err(Error::Correlation),
        }
    }
    fn drop_rules(&self) -> pfcp::Rules {
        let qfi = Some(self.resources.default_qfi);
        pfcp::Rules {
            pdrs: vec![
                pfcp::Pdr {
                    id: 1,
                    precedence: 100,
                    pdi: pfcp::Pdi {
                        source: pfcp::Interface::Access,
                        fteid: Some(pfcp::FTeid {
                            teid: self.resources.upf_teid,
                            ipv4: self.upf_n3,
                        }),
                        ue: pfcp::UeAddress::Source(self.resources.ue_ipv4),
                        qfi,
                    },
                    outer_removal: true,
                    far_id: 1,
                },
                pfcp::Pdr {
                    id: 2,
                    precedence: 100,
                    pdi: pfcp::Pdi {
                        source: pfcp::Interface::Core,
                        fteid: None,
                        ue: pfcp::UeAddress::Destination(self.resources.ue_ipv4),
                        qfi,
                    },
                    outer_removal: false,
                    far_id: 2,
                },
            ],
            // Deliberate drop before the RAN endpoint is correlated.
            fars: vec![
                pfcp::Far {
                    id: 1,
                    action: pfcp::Action::Drop,
                },
                pfcp::Far {
                    id: 2,
                    action: pfcp::Action::Drop,
                },
            ],
        }
    }
    fn forwarding_rules(&self, ran: RanPeer) -> pfcp::Rules {
        let mut rules = self.drop_rules();
        rules.fars = vec![
            pfcp::Far {
                id: 1,
                action: pfcp::Action::Forward {
                    destination: pfcp::Interface::Core,
                    outer: None,
                },
            },
            pfcp::Far {
                id: 2,
                action: pfcp::Action::Forward {
                    destination: pfcp::Interface::Access,
                    outer: Some(pfcp::FTeid {
                        teid: ran.teid,
                        ipv4: ran.ip,
                    }),
                },
            },
        ];
        rules
    }
    fn exchange(&mut self, body: pfcp::RequestBody) -> Result<pfcp::ResponseBody, Error> {
        let sequence = self.next_sequence;
        self.next_sequence = sequence
            .checked_add(1)
            .filter(|v| *v <= 0xff_ffff)
            .ok_or(Error::State)?;
        let bytes = pfcp::SessionRequest { sequence, body }.encode()?;
        if self.cp.send_to(&bytes, self.up_addr)? != bytes.len() {
            return Err(Error::Correlation);
        }
        let mut buf = [0u8; pfcp::MAX_SESSION_PACKET + 1];
        let (n, source) = self.up.recv_from(&mut buf)?;
        if n > pfcp::MAX_SESSION_PACKET || source != SocketAddr::V4(self.cp_addr) {
            return Err(Error::Correlation);
        }
        let response = self.table.handle(self.cp_addr, &buf[..n])?;
        if self.up.send_to(&response, self.cp_addr)? != response.len() {
            return Err(Error::Correlation);
        }
        let (n, source) = self.cp.recv_from(&mut buf)?;
        if n > pfcp::MAX_SESSION_PACKET || source != SocketAddr::V4(self.up_addr) {
            return Err(Error::Correlation);
        }
        let response = pfcp::SessionResponse::decode(&buf[..n])?;
        if response.sequence != sequence {
            return Err(Error::Correlation);
        }
        Ok(response.body)
    }
    /// Install forward FARs only after caller has validated the exact N2 RAN
    /// resource response (UE IDs, QFI, PSI, configured RAN peer).
    pub fn activate(&mut self, ran: RanPeer) -> Result<(), Error> {
        if self.active_ran.is_some() || ran.ip != self.ran_n3 || ran.teid == 0 {
            return Err(Error::InvalidEndpoint);
        }
        let up_seid = self.up_seid.ok_or(Error::State)?;
        let rules = self.forwarding_rules(ran);
        let response = self.exchange(pfcp::RequestBody::Modify {
            up_seid,
            changes: rules
                .fars
                .iter()
                .cloned()
                .map(pfcp::Change::UpdateFar)
                .collect(),
        })?;
        match response {
            pfcp::ResponseBody::Modified {
                cp_seid,
                cause: pfcp::Cause::Accepted,
            } if cp_seid == self.cp_seid => {
                if self.table.session(up_seid).ok_or(Error::Correlation)?.rules != rules {
                    return Err(Error::Correlation);
                }
                self.active_ran = Some(ran);
                Ok(())
            }
            pfcp::ResponseBody::Modified {
                cause: pfcp::Cause::Rejected,
                ..
            } => Err(Error::Rejected),
            _ => Err(Error::Correlation),
        }
    }
    pub fn ready(&self) -> bool {
        match (self.up_seid, self.active_ran) {
            (Some(up), Some(ran)) => self
                .table
                .session(up)
                .is_some_and(|s| s.rules == self.forwarding_rules(ran)),
            _ => false,
        }
    }
    pub fn delete(&mut self) -> Result<(), Error> {
        // Gate closes locally before remote deletion; no forwarding during teardown.
        self.active_ran = None;
        let Some(up_seid) = self.up_seid else {
            return Ok(());
        };
        let response = self.exchange(pfcp::RequestBody::Delete { up_seid })?;
        match response {
            pfcp::ResponseBody::Deleted {
                cp_seid,
                cause: pfcp::Cause::Accepted,
            } if cp_seid == self.cp_seid && self.table.is_empty() => {
                self.up_seid = None;
                Ok(())
            }
            _ => Err(Error::Correlation),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn resources() -> Resources {
        Resources {
            ue_ipv4: Ipv4Addr::new(10, 45, 0, 2),
            gateway: Ipv4Addr::new(10, 45, 0, 1),
            upf_teid: 5,
            default_five_qi: 9,
            default_qfi: 1,
        }
    }
    fn addr() -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
    }
    #[test]
    fn actual_pfcp_udp_lifecycle_gates_forwarding() {
        let upf = Ipv4Addr::new(127, 0, 0, 2);
        let ran = Ipv4Addr::new(127, 0, 0, 3);
        let mut n4 = LocalLink::establish(addr(), addr(), resources(), upf, ran).unwrap();
        assert!(!n4.ready());
        assert!(
            n4.activate(RanPeer {
                ip: Ipv4Addr::LOCALHOST,
                teid: 6
            })
            .is_err()
        );
        assert!(!n4.ready());
        assert!(n4.activate(RanPeer { ip: ran, teid: 0 }).is_err());
        assert!(!n4.ready());
        n4.activate(RanPeer { ip: ran, teid: 6 }).unwrap();
        assert!(n4.ready());
        n4.delete().unwrap();
        assert!(!n4.ready());
        assert!(n4.table.is_empty());
        n4.delete().unwrap();
    }
    #[test]
    fn external_endpoint_refused_before_bind() {
        assert!(matches!(
            LocalLink::establish(
                SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8805),
                addr(),
                resources(),
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::new(127, 0, 0, 3)
            ),
            Err(Error::InvalidEndpoint)
        ));
    }
}

pub enum Link {
    Local(LocalLink),
    Remote(RemoteLink),
}
impl Link {
    pub fn establish(
        cp: SocketAddrV4,
        up: SocketAddrV4,
        resources: Resources,
        upf_n3: Ipv4Addr,
        ran_n3: Ipv4Addr,
        external: bool,
    ) -> Result<Self, Error> {
        if external {
            RemoteLink::establish(cp, up, resources, upf_n3, ran_n3).map(Self::Remote)
        } else {
            LocalLink::establish(cp, up, resources, upf_n3, ran_n3).map(Self::Local)
        }
    }
    pub fn activate(&mut self, ran: RanPeer) -> Result<(), Error> {
        match self {
            Self::Local(link) => link.activate(ran),
            Self::Remote(link) => link.activate(ran),
        }
    }
    pub fn ready(&self) -> bool {
        match self {
            Self::Local(link) => link.ready(),
            Self::Remote(link) => link.ready,
        }
    }
    pub fn heartbeat(&mut self) -> Result<(), Error> {
        match self {
            Self::Local(_) => Ok(()),
            Self::Remote(link) => {
                if let Err(e) = link.client.heartbeat() {
                    link.ready = false;
                    return Err(Error::Remote(e));
                }
                Ok(())
            }
        }
    }
    pub fn delete(&mut self) -> Result<(), Error> {
        match self {
            Self::Local(link) => link.delete(),
            Self::Remote(link) => link.delete(),
        }
    }
}

pub struct RemoteLink {
    client: icell_upf::client::Client,
    up_seid: u64,
    ran_n3: Ipv4Addr,
    ready: bool,
}
impl RemoteLink {
    fn establish(
        cp: SocketAddrV4,
        up: SocketAddrV4,
        resources: Resources,
        upf_n3: Ipv4Addr,
        ran_n3: Ipv4Addr,
    ) -> Result<Self, Error> {
        if !cp.ip().is_loopback()
            || !up.ip().is_loopback()
            || !upf_n3.is_loopback()
            || !ran_n3.is_loopback()
            || upf_n3 == ran_n3
            || resources.upf_teid == 0
            || !(1..=63).contains(&resources.default_qfi)
            || !resources.ue_ipv4.is_private()
        {
            return Err(Error::InvalidEndpoint);
        }
        // TS 29.244 Recovery Time Stamp uses NTP seconds. This scoped process
        // startup moment is not a persisted full production recovery epoch.
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::State)?
            .as_secs();
        let recovery = unix.wrapping_add(2_208_988_800) as u32;
        let mut client =
            icell_upf::client::Client::connect(cp, up, recovery).map_err(Error::Remote)?;
        let qfi = Some(resources.default_qfi);
        let rules = pfcp::Rules {
            pdrs: vec![
                pfcp::Pdr {
                    id: 1,
                    precedence: 100,
                    pdi: pfcp::Pdi {
                        source: pfcp::Interface::Access,
                        fteid: Some(pfcp::FTeid {
                            teid: resources.upf_teid,
                            ipv4: upf_n3,
                        }),
                        ue: pfcp::UeAddress::Source(resources.ue_ipv4),
                        qfi,
                    },
                    outer_removal: true,
                    far_id: 1,
                },
                pfcp::Pdr {
                    id: 2,
                    precedence: 100,
                    pdi: pfcp::Pdi {
                        source: pfcp::Interface::Core,
                        fteid: None,
                        ue: pfcp::UeAddress::Destination(resources.ue_ipv4),
                        qfi,
                    },
                    outer_removal: false,
                    far_id: 2,
                },
            ],
            fars: vec![
                pfcp::Far {
                    id: 1,
                    action: pfcp::Action::Drop,
                },
                pfcp::Far {
                    id: 2,
                    action: pfcp::Action::Drop,
                },
            ],
        };
        let up_seid = match client.establish(u64::from(resources.upf_teid), rules) {
            Ok(seid) => seid,
            Err(e) => {
                let _ = client.release();
                return Err(Error::Remote(e));
            }
        };
        Ok(Self {
            client,
            up_seid,
            ran_n3,
            ready: false,
        })
    }
    fn activate(&mut self, ran: RanPeer) -> Result<(), Error> {
        if self.ready || ran.ip != self.ran_n3 || ran.teid == 0 {
            return Err(Error::InvalidEndpoint);
        }
        self.client
            .modify(
                self.up_seid,
                vec![
                    pfcp::Change::UpdateFar(pfcp::Far {
                        id: 1,
                        action: pfcp::Action::Forward {
                            destination: pfcp::Interface::Core,
                            outer: None,
                        },
                    }),
                    pfcp::Change::UpdateFar(pfcp::Far {
                        id: 2,
                        action: pfcp::Action::Forward {
                            destination: pfcp::Interface::Access,
                            outer: Some(pfcp::FTeid {
                                teid: ran.teid,
                                ipv4: ran.ip,
                            }),
                        },
                    }),
                ],
            )
            .map_err(Error::Remote)?;
        self.ready = true;
        Ok(())
    }
    fn delete(&mut self) -> Result<(), Error> {
        self.ready = false;
        let result = self.client.delete(self.up_seid).map_err(Error::Remote);
        // Always attempt association release, even if transaction correlation failed.
        let release = self.client.release().map_err(Error::Remote);
        result.and(release)
    }
}
