#![forbid(unsafe_code)]
//! Optional in-process SMF/UPF prepaid gate. Charges validated IPv4 octets
//! (including headers) in both directions; no real N4 enforcement, UDP or TUN.
use icell_amf_nas::Controller;
use icell_charging::{Decision, Engine, Phase, Request, Unit};
use icell_session::{Manager, Resources, State};
use icell_upf_packet::Downlink;
use std::net::Ipv4Addr;

#[derive(Debug)]
pub enum Error {
    NotRegistered,
    WrongSession,
    Exhausted,
    Closed,
    Overflow,
    Credit(icell_charging::Error),
    Packet(icell_upf_packet::Error),
    Gtp(icell_gtpu::Error),
}
pub struct Quota {
    session: String,
    subscriber: String,
    resources: Resources,
    rating_group: u32,
    number: u32,
    granted: u64,
    used: u64,
    closed: bool,
}
impl Quota {
    /// Derive subscriber identity from authenticated AMF state. In production,
    /// the charging-session ID must also survive restart; this lab uses the
    /// lifetime-unique UPF TEID allocated by one bounded session manager.
    pub fn reserve(
        engine: &mut Engine,
        amf: &Controller,
        resources: Resources,
        rating_group: u32,
        requested: u64,
    ) -> Result<Self, Error> {
        let supi = amf.registered_supi().ok_or(Error::NotRegistered)?;
        Self::reserve_trusted(
            engine,
            format!("imsi-{}", supi.imsi()),
            resources,
            rating_group,
            requested,
        )
    }
    fn reserve_trusted(
        engine: &mut Engine,
        subscriber: String,
        resources: Resources,
        rating_group: u32,
        requested: u64,
    ) -> Result<Self, Error> {
        let mut q = Self {
            session: format!("n40-lab:{}:{}", subscriber, resources.upf_teid),
            subscriber,
            resources,
            rating_group,
            number: 0,
            granted: 0,
            used: 0,
            closed: false,
        };
        let d = engine
            .apply(q.request(Phase::Initial, 0, 0, requested))
            .map_err(Error::Credit)?;
        q.granted = d.granted;
        Ok(q)
    }
    fn request(&self, phase: Phase, number: u32, used: u64, requested: u64) -> Request {
        Request {
            session_id: self.session.clone(),
            subscriber: self.subscriber.clone(),
            rating_group: self.rating_group,
            unit: Unit::Octets,
            phase,
            number,
            used,
            requested,
        }
    }
    pub fn remaining(&self) -> u64 {
        if self.closed {
            0
        } else {
            self.granted - self.used
        }
    }
    fn count(&mut self, length: usize) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        let n = u64::try_from(length).map_err(|_| Error::Overflow)?;
        let next = self.used.checked_add(n).ok_or(Error::Overflow)?;
        if next > self.granted {
            return Err(Error::Exhausted);
        }
        self.used = next;
        Ok(())
    }
    fn active(&self, manager: &Manager) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if matches!(manager.active_by_teid(self.resources.upf_teid),Some(State::Active{resources,..}) if resources==self.resources)
        {
            Ok(())
        } else {
            Err(Error::WrongSession)
        }
    }
    pub fn uplink<'a>(
        &mut self,
        manager: &Manager,
        peer: Ipv4Addr,
        wire: &'a [u8],
    ) -> Result<&'a [u8], Error> {
        self.active(manager)?;
        if icell_gtpu::Packet::decode(wire).map_err(Error::Gtp)?.teid != self.resources.upf_teid {
            return Err(Error::WrongSession);
        }
        let packet = icell_upf_packet::uplink(manager, peer, wire).map_err(Error::Packet)?;
        self.count(packet.len())?;
        Ok(packet)
    }
    pub fn downlink(&mut self, manager: &Manager, packet: &[u8]) -> Result<Downlink, Error> {
        self.active(manager)?;
        let destination = packet.get(16..20).ok_or(Error::WrongSession)?;
        if destination != self.resources.ue_ipv4.octets() {
            return Err(Error::WrongSession);
        }
        let wrapped = icell_upf_packet::downlink(manager, packet).map_err(Error::Packet)?;
        self.count(packet.len())?;
        Ok(wrapped)
    }
    /// Report accumulated octets, release prior unspent reservation and obtain a
    /// new grant atomically. Failed requests preserve local usage accounting.
    pub fn renew(&mut self, engine: &mut Engine, requested: u64) -> Result<Decision, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        let number = self.number.checked_add(1).ok_or(Error::Overflow)?;
        let d = engine
            .apply(self.request(Phase::Update, number, self.used, requested))
            .map_err(Error::Credit)?;
        self.number = number;
        self.granted = d.granted;
        self.used = 0;
        Ok(d)
    }
    /// Settle used units and return all unused credit, including on failed RAN
    /// provisioning. Caller releases the separate SMF resources afterwards.
    pub fn terminate(&mut self, engine: &mut Engine) -> Result<Decision, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        let number = self.number.checked_add(1).ok_or(Error::Overflow)?;
        let d = engine
            .apply(self.request(Phase::Terminate, number, self.used, 0))
            .map_err(Error::Credit)?;
        self.number = number;
        self.closed = true;
        self.granted = 0;
        self.used = 0;
        Ok(d)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use icell_charging::Balance;
    fn fixture() -> (Engine, Resources) {
        let mut e = Engine::new(1, 2);
        e.provision("imsi-999701234567890", 100).unwrap();
        e.tariff(10, Unit::Octets, 1).unwrap();
        let r = Resources {
            ue_ipv4: Ipv4Addr::new(10, 45, 0, 2),
            gateway: Ipv4Addr::new(10, 45, 0, 1),
            upf_teid: 1,
            default_five_qi: 9,
            default_qfi: 1,
        };
        (e, r)
    }
    #[test]
    fn quota_fails_closed_and_renews() {
        let (mut engine, r) = fixture();
        let mut q =
            Quota::reserve_trusted(&mut engine, "imsi-999701234567890".into(), r, 10, 40).unwrap();
        q.count(30).unwrap();
        assert!(matches!(q.count(11), Err(Error::Exhausted)));
        assert_eq!(q.remaining(), 10);
        assert_eq!(q.renew(&mut engine, 100).unwrap().granted, 70);
        q.count(35).unwrap();
        q.terminate(&mut engine).unwrap();
        assert_eq!(
            engine.balance("imsi-999701234567890"),
            Some(Balance {
                available: 35,
                reserved: 0,
                debited: 65
            })
        );
        assert!(matches!(q.count(1), Err(Error::Closed)));
    }
    #[test]
    fn failed_setup_refunds_entire_reservation() {
        let (mut engine, r) = fixture();
        let mut q =
            Quota::reserve_trusted(&mut engine, "imsi-999701234567890".into(), r, 10, 40).unwrap();
        q.terminate(&mut engine).unwrap();
        assert_eq!(
            engine.balance("imsi-999701234567890"),
            Some(Balance {
                available: 100,
                reserved: 0,
                debited: 0
            })
        );
    }
    #[test]
    fn unauthenticated_context_cannot_reserve() {
        let (mut engine, r) = fixture();
        assert!(matches!(
            Quota::reserve(&mut engine, &Controller::default(), r, 10, 40),
            Err(Error::NotRegistered)
        ));
        assert_eq!(
            engine.balance("imsi-999701234567890"),
            Some(Balance {
                available: 100,
                reserved: 0,
                debited: 0
            })
        );
    }
}
