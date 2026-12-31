//! Isolated 5GS visited anchor local-breakout policy and prepaid DN boundary.
//! Provisioned synthetic profile is trusted, not an authenticated radio identity.
#![forbid(unsafe_code)]
use icell_charging::{Engine, Phase, Request as Credit, Unit};
use icell_roaming_policy::{Breakout, Direction, Plmn, Registry, Request, Service};
use std::net::Ipv4Addr;

#[derive(Clone, Debug)]
pub struct Profile {
    pub home: Plmn,
    pub visited: Plmn,
    pub home_tenant: String,
    pub visited_tenant: String,
    pub home_realm: String,
    pub visited_realm: String,
    pub imsi: String,
    pub ue: Ipv4Addr,
    pub local_dn: Ipv4Addr,
    pub rating_group: u32,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    Invalid,
    Exhausted,
    Closed,
    Credit(icell_charging::Error),
}
pub struct Admission(Profile);
impl Admission {
    /// Both independently configured parties allow the LBO path. Does not substitute
    /// for N32 subscription authorization; admission input must be provisioned.
    pub fn authorize(home: &Registry, visited: &Registry, p: Profile) -> Result<Self, Error> {
        let prefix = format!("{}{}", p.home.mcc(), p.home.mnc());
        if !["001", "999"].contains(&p.home.mcc())
            || !["001", "999"].contains(&p.visited.mcc())
            || p.imsi.len() != 15
            || !p.imsi.bytes().all(|b| b.is_ascii_digit())
            || !p.imsi.starts_with(&prefix)
            || p.home == p.visited
            || !p.ue.is_private()
            || !p.local_dn.is_documentation()
            || p.rating_group == 0
        {
            return Err(Error::Invalid);
        }
        for (reg, tenant, direction, realm) in [
            (home, &p.home_tenant, Direction::Outbound, &p.visited_realm),
            (
                visited,
                &p.visited_tenant,
                Direction::Inbound,
                &p.home_realm,
            ),
        ] {
            let d = reg
                .authorize(&Request {
                    tenant,
                    direction,
                    home: p.home.clone(),
                    visited: p.visited.clone(),
                    partner_realm: realm,
                    service: Service::N32,
                })
                .map_err(|_| Error::Denied)?;
            if d.breakout != Breakout::LocalBreakout || d.anchor_plmn != p.visited {
                return Err(Error::Denied);
            }
        }
        Ok(Self(p))
    }
    pub fn account(&self) -> String {
        format!(
            "lbo:{}:{}:imsi-{}",
            self.0.visited_tenant, self.0.visited, self.0.imsi
        )
    }
    pub fn reserve(self, engine: &mut Engine, id: u64, requested: u64) -> Result<Gate, Error> {
        if id == 0 || requested == 0 {
            return Err(Error::Invalid);
        }
        let mut g = Gate {
            account: self.account(),
            session: format!("{}:{id}", self.account()),
            p: self.0,
            used: 0,
            granted: 0,
            closed: false,
        };
        g.granted = engine
            .apply(g.request(Phase::Initial, 0, 0, requested))
            .map_err(Error::Credit)?
            .granted;
        Ok(g)
    }
}
pub struct Gate {
    account: String,
    session: String,
    p: Profile,
    used: u64,
    granted: u64,
    closed: bool,
}
impl Gate {
    fn request(&self, phase: Phase, number: u32, used: u64, requested: u64) -> Credit {
        Credit {
            session_id: self.session.clone(),
            subscriber: self.account.clone(),
            rating_group: self.p.rating_group,
            unit: Unit::Octets,
            phase,
            number,
            used,
            requested,
        }
    }
    /// Enforce packet endpoints and reserved octets at the local DN boundary.
    /// UL after verified UPF decapsulation, DL before forwarding to UPF.
    pub fn admit(&mut self, packet: &[u8], uplink: bool) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if packet.len() < 20
            || packet.len() > 1500
            || packet[0] != 0x45
            || u16::from_be_bytes([packet[2], packet[3]]) as usize != packet.len()
            || packet[6] & 0xbf != 0
            || packet[7] != 0
        {
            return Err(Error::Invalid);
        }
        let mut sum: u32 = packet[..20]
            .chunks_exact(2)
            .map(|x| u16::from_be_bytes([x[0], x[1]]) as u32)
            .sum();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16)
        }
        if sum != 0xffff {
            return Err(Error::Invalid);
        }
        let (s, d) = if uplink {
            (self.p.ue, self.p.local_dn)
        } else {
            (self.p.local_dn, self.p.ue)
        };
        if packet[12..16] != s.octets() || packet[16..20] != d.octets() {
            return Err(Error::Denied);
        }
        let next = self
            .used
            .checked_add(packet.len() as u64)
            .ok_or(Error::Exhausted)?;
        if next > self.granted {
            return Err(Error::Exhausted);
        }
        self.used = next;
        Ok(())
    }
    pub fn close(&mut self, engine: &mut Engine) -> Result<(), Error> {
        if self.closed {
            return Ok(());
        }
        engine
            .apply(self.request(Phase::Terminate, 1, self.used, 0))
            .map_err(Error::Credit)?;
        self.closed = true;
        Ok(())
    }
}
