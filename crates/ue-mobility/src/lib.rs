#![forbid(unsafe_code)]
//! A bounded control-plane lifecycle for synthetic registered 5GS contexts.
//! No wire NGAP transport; trusted adapter owns association epochs, verifies
//! NG setup, consumes actions, and confirms user-plane operation.
use icell_identity::{Guti, Plmn, Supi};
use icell_nas_header::registration::{ContextKind, RegistrationKind, RegistrationRequest};
use icell_nas_security::NasSecurity;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
const MAX_AMF_ID: u64 = (1 << 40) - 1;
const MAX_CONTEXTS: usize = 64;
const MAX_PEERS: usize = 16;
const MAX_PAGE_ATTEMPTS: u8 = 2;
const TIMEOUT: Duration = Duration::from_secs(5);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Denied,
    Duplicate,
    Capacity,
    Unknown,
    Stale,
    State,
    Expired,
    Security,
    Exhausted,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Association(u64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Tai([u8; 6]);
impl Tai {
    pub fn new(plmn: &Plmn, tac: [u8; 3]) -> Result<Self, Error> {
        if !matches!(plmn.mcc(), "001" | "999")
            || matches!(tac, [0, 0, 0] | [0xff, 0xff, 0xfe] | [0xff, 0xff, 0xff])
        {
            return Err(Error::Invalid);
        }
        let mut bytes = [0; 6];
        bytes[..3].copy_from_slice(&plmn.encode());
        bytes[3..].copy_from_slice(&tac);
        Ok(Self(bytes))
    }
    pub fn encode(self) -> [u8; 6] {
        self.0
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Binding {
    pub association: Association,
    pub ran_ue_id: u32,
    pub amf_ue_id: u64,
    pub stream: u16,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Transaction(u64);
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Procedure {
    Service,
    MobilityUpdate,
    PeriodicUpdate,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Connected,
    Suspending,
    Releasing,
    Idle,
    Paging,
    Restoring,
    Updating,
    Quarantined,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stmsi([u8; 6]);
impl Stmsi {
    pub fn from_guti(g: &Guti) -> Self {
        Self(g.encode()[5..].try_into().unwrap())
    }
    pub fn encode(self) -> [u8; 6] {
        self.0
    }
}
impl std::fmt::Debug for Stmsi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Stmsi([REDACTED])")
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    SuspendUserPlane {
        binding: Binding,
        transaction: Transaction,
        sessions: Vec<u8>,
    },
    SendReleaseCommand {
        binding: Binding,
        transaction: Transaction,
    },
    Page {
        tai: Tai,
        stmsi: Stmsi,
        targets: Vec<Association>,
        attempt: u8,
        transaction: Transaction,
    },
    RestoreUserPlane {
        binding: Binding,
        transaction: Transaction,
        sessions: Vec<u8>,
        procedure: Procedure,
    },
    SendServiceAccept {
        binding: Binding,
        transaction: Transaction,
        nas: Vec<u8>,
    },
    SendRegistrationAccept {
        binding: Binding,
        transaction: Transaction,
    },
    FreshAuthenticationRequired {
        amf_ue_id: u64,
    },
    Cleanup {
        amf_ue_id: u64,
        binding: Option<Binding>,
        sessions: Vec<u8>,
    },
}
struct Peer {
    areas: BTreeSet<Tai>,
}
enum Phase {
    Connected(Binding),
    Suspending(Binding, Transaction, Instant),
    Releasing(Binding, Transaction, Instant),
    Idle,
    Paging(Transaction, u8, Instant),
    Restoring(Binding, Transaction, Instant, Procedure),
    Updating(Binding, Transaction, Instant, Tai, bool),
    Quarantined,
}
struct Context {
    supi: Supi,
    guti: Guti,
    ksi: u8,
    tai: Tai,
    allowed: BTreeSet<Tai>,
    security: NasSecurity,
    sessions: Vec<u8>,
    phase: Phase,
}
pub struct Registry {
    peers: BTreeMap<Association, Peer>,
    ctx: BTreeMap<u64, Context>,
    next_assoc: u64,
    next_amf: u64,
    next_tx: u64,
    max: usize,
}
impl Registry {
    pub fn new(max: usize) -> Result<Self, Error> {
        if max == 0 || max > MAX_CONTEXTS {
            return Err(Error::Invalid);
        }
        Ok(Self {
            peers: BTreeMap::new(),
            ctx: BTreeMap::new(),
            next_assoc: 1,
            next_amf: 1,
            next_tx: 1,
            max,
        })
    }
    fn allocate(v: &mut u64, max: u64) -> Result<u64, Error> {
        if *v > max {
            return Err(Error::Exhausted);
        }
        let n = *v;
        *v = v.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(n)
    }
    fn transaction(&mut self) -> Result<Transaction, Error> {
        Self::allocate(&mut self.next_tx, u64::MAX - 1).map(Transaction)
    }
    /// Caller validates NG setup and transport peer before registering. Epoch is
    /// allocated internally and never reused during this registry lifetime.
    pub fn trusted_association(&mut self, areas: Vec<Tai>) -> Result<Association, Error> {
        if self.peers.len() >= MAX_PEERS {
            return Err(Error::Capacity);
        }
        if areas.is_empty() || areas.len() > 16 {
            return Err(Error::Invalid);
        }
        let id = Association(Self::allocate(&mut self.next_assoc, u64::MAX - 1)?);
        self.peers.insert(
            id,
            Peer {
                areas: areas.into_iter().collect(),
            },
        );
        Ok(id)
    }
    fn peer_area(&self, a: Association, t: Tai) -> Result<(), Error> {
        if self.peers.get(&a).is_some_and(|p| p.areas.contains(&t)) {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }
    fn used_binding(&self, assoc: Association, ran: u32) -> bool {
        self.ctx.values().any(|c| match c.phase {
            Phase::Connected(b)
            | Phase::Suspending(b, ..)
            | Phase::Releasing(b, ..)
            | Phase::Restoring(b, ..)
            | Phase::Updating(b, ..) => b.association == assoc && b.ran_ue_id == ran,
            _ => false,
        })
    }
    /// Trusted caller supplies security context only after protected Registration
    /// Complete. No reconstruction or reset of NAS counters.
    pub fn add_authenticated(
        &mut self,
        association: Association,
        ran: u32,
        stream: u16,
        supi: Supi,
        guti: Guti,
        ksi: u8,
        tai: Tai,
        allowed: Vec<Tai>,
        security: NasSecurity,
        sessions: Vec<u8>,
    ) -> Result<Binding, Error> {
        self.peer_area(association, tai)?;
        if self.ctx.len() >= self.max {
            return Err(Error::Capacity);
        }
        if !supi.imsi().starts_with("001") && !supi.imsi().starts_with("999") {
            return Err(Error::Denied);
        }
        if ksi > 6
            || !security.is_active()
            || guti.tmsi() == 0
            || !matches!(guti.plmn.mcc(), "001" | "999")
            || stream == 0
            || allowed.is_empty()
            || allowed.len() > 16
            || !allowed.contains(&tai)
            || allowed.iter().any(|t| t.0[..3] != guti.plmn.encode())
            || sessions.len() > 15
            || sessions.iter().any(|s| !(1..=15).contains(s))
            || sessions.iter().copied().collect::<BTreeSet<_>>().len() != sessions.len()
        {
            return Err(Error::Invalid);
        }
        if self.used_binding(association, ran)
            || self
                .ctx
                .values()
                .any(|c| c.supi == supi || Stmsi::from_guti(&c.guti) == Stmsi::from_guti(&guti))
        {
            return Err(Error::Duplicate);
        }
        let amf_ue_id = Self::allocate(&mut self.next_amf, MAX_AMF_ID)?;
        let b = Binding {
            association,
            ran_ue_id: ran,
            amf_ue_id,
            stream,
        };
        self.ctx.insert(
            amf_ue_id,
            Context {
                supi,
                guti,
                ksi,
                tai,
                allowed: allowed.into_iter().collect(),
                security,
                sessions,
                phase: Phase::Connected(b),
            },
        );
        Ok(b)
    }
    pub fn state(&self, id: u64) -> Option<State> {
        self.ctx.get(&id).map(|c| match c.phase {
            Phase::Connected(_) => State::Connected,
            Phase::Suspending(..) => State::Suspending,
            Phase::Releasing(..) => State::Releasing,
            Phase::Idle => State::Idle,
            Phase::Paging(..) => State::Paging,
            Phase::Restoring(..) => State::Restoring,
            Phase::Updating(..) => State::Updating,
            Phase::Quarantined => State::Quarantined,
        })
    }
    pub fn forwarding_permitted(&self, b: Binding) -> bool {
        self.peers.contains_key(&b.association)
            && self
                .ctx
                .get(&b.amf_ue_id)
                .is_some_and(|c| matches!(c.phase,Phase::Connected(x) if x==b))
    }
    pub fn begin_release(&mut self, b: Binding, now: Instant) -> Result<Action, Error> {
        if !self.forwarding_permitted(b) {
            return Err(Error::Stale);
        }
        let tx = self.transaction()?;
        let c = self.ctx.get_mut(&b.amf_ue_id).unwrap();
        c.phase = Phase::Suspending(b, tx, now + TIMEOUT);
        Ok(Action::SuspendUserPlane {
            binding: b,
            transaction: tx,
            sessions: c.sessions.clone(),
        })
    }
    pub fn suspended(
        &mut self,
        b: Binding,
        tx: Transaction,
        now: Instant,
    ) -> Result<Action, Error> {
        let c = self.ctx.get_mut(&b.amf_ue_id).ok_or(Error::Unknown)?;
        match c.phase {
            Phase::Suspending(x, t, deadline) if x == b && t == tx && now < deadline => {}
            _ => return Err(Error::Stale),
        }
        c.phase = Phase::Releasing(b, tx, now + TIMEOUT);
        Ok(Action::SendReleaseCommand {
            binding: b,
            transaction: tx,
        })
    }
    pub fn release_complete(
        &mut self,
        b: Binding,
        tx: Transaction,
        now: Instant,
    ) -> Result<(), Error> {
        let c = self.ctx.get_mut(&b.amf_ue_id).ok_or(Error::Unknown)?;
        match c.phase {
            Phase::Releasing(x, t, deadline) if x == b && t == tx && now < deadline => {}
            _ => return Err(Error::Stale),
        }
        c.phase = Phase::Idle;
        Ok(())
    }
    /// Trusted SMF downlink notification must include an existing owned PSI.
    /// Paging sends only 5G-S-TMSI and current TAI to covered peer associations.
    pub fn page(&mut self, id: u64, psi: u8, now: Instant) -> Result<Action, Error> {
        let c = self.ctx.get(&id).ok_or(Error::Unknown)?;
        if !c.sessions.contains(&psi) {
            return Err(Error::Denied);
        }
        self.page_internal(id, now)
    }
    /// Trusted network-originated signalling-only paging, no PDU sessions.
    /// Never claims or activates data-plane resources.
    pub fn page_signalling(&mut self, id: u64, now: Instant) -> Result<Action, Error> {
        let c = self.ctx.get(&id).ok_or(Error::Unknown)?;
        if !c.sessions.is_empty() {
            return Err(Error::Denied);
        }
        self.page_internal(id, now)
    }
    fn page_internal(&mut self, id: u64, now: Instant) -> Result<Action, Error> {
        let c = self.ctx.get(&id).ok_or(Error::Unknown)?;
        let (attempt, old_tx) = match c.phase {
            Phase::Idle => (1, None),
            Phase::Paging(tx, a, end) if now >= end && a < MAX_PAGE_ATTEMPTS => (a + 1, Some(tx)),
            _ => return Err(Error::State),
        };
        let tai = c.tai;
        let stmsi = Stmsi::from_guti(&c.guti);
        let targets = self
            .peers
            .iter()
            .filter(|(_, p)| p.areas.contains(&tai))
            .map(|(a, _)| *a)
            .collect::<Vec<_>>();
        if targets.is_empty() {
            return Err(Error::Denied);
        }
        let transaction = match old_tx {
            Some(t) => t,
            None => self.transaction()?,
        };
        self.ctx.get_mut(&id).unwrap().phase = Phase::Paging(transaction, attempt, now + TIMEOUT);
        Ok(Action::Page {
            tai,
            stmsi,
            targets,
            attempt,
            transaction,
        })
    }
    /// Clear temporary identity is only an index. The actual type-1 NAS MAC,
    /// exact COUNT, ngKSI and identity are checked before retaining the new RAN
    /// binding. Unknown/forged/stale packets cannot revive forwarding.
    pub fn resume(
        &mut self,
        association: Association,
        ran: u32,
        stream: u16,
        tai: Tai,
        packet: &[u8],
        now: Instant,
    ) -> Result<Action, Error> {
        self.peer_area(association, tai)?;
        if stream == 0 || self.used_binding(association, ran) {
            return Err(Error::Duplicate);
        }
        let clear = packet.get(7..).ok_or(Error::Invalid)?;
        if packet.get(..2) != Some(&[0x7e, 1]) {
            return Err(Error::Security);
        }
        let id = match clear.get(2) {
            Some(0x4c) if matches!(clear.len(), 13 | 33) && clear[4..7] == [0, 7, 0xf4] => {
                let st = Stmsi(clear[7..13].try_into().map_err(|_| Error::Invalid)?);
                self.ctx
                    .iter()
                    .find(|(_, c)| Stmsi::from_guti(&c.guti) == st)
                    .map(|(id, _)| *id)
            }
            Some(0x41) if clear.len() == 17 && clear[4..6] == [0, 11] => {
                let g = Guti::decode(&clear[6..]).map_err(|_| Error::Invalid)?;
                self.ctx
                    .iter()
                    .find(|(_, c)| c.guti == g)
                    .map(|(id, _)| *id)
            }
            _ => return Err(Error::Invalid),
        }
        .ok_or(Error::Unknown)?;
        let tx = self.transaction()?;
        let c = self.ctx.get_mut(&id).unwrap();
        if !c.allowed.contains(&tai) {
            return Err(Error::Denied);
        }
        let paging = match c.phase {
            Phase::Idle => false,
            Phase::Paging(_, _, d) if now < d => true,
            _ => return Err(Error::State),
        };
        let plain = Zeroizing::new(
            c.security
                .unprotect_initial_mobility(packet)
                .map_err(|_| Error::Security)?,
        );
        let procedure = if plain[2] == 0x4c {
            if plain[3] & 15 != c.ksi || plain[3] >> 4 > 2 {
                return Err(Error::Denied);
            }
            let service = plain[3] >> 4;
            if service == 2 && !paging
                || service == 1 && c.sessions.is_empty()
                || tai != c.tai
                || packet.len() == 40 && !c.sessions.is_empty()
            {
                return Err(Error::Denied);
            }
            Procedure::Service
        } else {
            let reg = RegistrationRequest::decode(&plain).map_err(|_| Error::Invalid)?;
            if reg.key_set.identifier() != Some(c.ksi)
                || reg.key_set.context() != Some(ContextKind::Native)
            {
                return Err(Error::Denied);
            }
            match reg.registration_type.kind() {
                RegistrationKind::MobilityUpdate => Procedure::MobilityUpdate,
                RegistrationKind::PeriodicUpdate if tai == c.tai => Procedure::PeriodicUpdate,
                _ => return Err(Error::Denied),
            }
        };
        // A fresh AMF NGAP ID is allocated even if the gNB reuses its RAN ID.
        // Remove the old lookup key; late events can never address this context.
        let new_id = Self::allocate(&mut self.next_amf, MAX_AMF_ID)?;
        let b = Binding {
            association,
            ran_ue_id: ran,
            amf_ue_id: new_id,
            stream,
        };
        let mut c = self.ctx.remove(&id).expect("authenticated context exists");
        let action = if procedure != Procedure::Service {
            c.phase = Phase::Updating(b, tx, now + TIMEOUT, tai, false);
            Action::SendRegistrationAccept {
                binding: b,
                transaction: tx,
            }
        } else {
            c.phase = Phase::Restoring(b, tx, now + TIMEOUT, procedure);
            Action::RestoreUserPlane {
                binding: b,
                transaction: tx,
                sessions: c.sessions.clone(),
                procedure,
            }
        };
        self.ctx.insert(new_id, c);
        Ok(action)
    }
    /// Trusted SMF/NGAP adapter must finish new tunnel/context confirmation
    /// before returning the actual ciphered Service Accept or forwarding.
    pub fn restored(&mut self, b: Binding, tx: Transaction, now: Instant) -> Result<Action, Error> {
        let c = self.ctx.get_mut(&b.amf_ue_id).ok_or(Error::Unknown)?;
        match c.phase {
            Phase::Restoring(x, t, end, Procedure::Service) if x == b && t == tx && now < end => {}
            _ => return Err(Error::Stale),
        }
        let nas = c
            .security
            .protect(&[0x7e, 0, 0x4e])
            .map_err(|_| Error::Security)?;
        c.phase = Phase::Connected(b);
        Ok(Action::SendServiceAccept {
            binding: b,
            transaction: tx,
            nas,
        })
    }
    /// Registration Accept must have been sent by trusted NAS adapter. Confirm
    /// actual protected Registration Complete; keep N3 gated and return Idle.
    /// The RAN adapter must perform logical connection release before reusing IDs.
    pub fn mobility_complete(
        &mut self,
        b: Binding,
        tx: Transaction,
        packet: &[u8],
        now: Instant,
    ) -> Result<Action, Error> {
        let c = self.ctx.get_mut(&b.amf_ue_id).ok_or(Error::Unknown)?;
        let (tai, sent) = match c.phase {
            Phase::Updating(x, t, end, tai, sent) if x == b && t == tx && now < end => (tai, sent),
            _ => return Err(Error::Stale),
        };
        let plain = Zeroizing::new(c.security.unprotect(packet).map_err(|_| Error::Security)?);
        // An authenticated premature Complete consumes COUNT but cannot later
        // replay as a valid response to Registration Accept.
        if !sent {
            return Err(Error::Stale);
        }
        if plain.as_slice() != [0x7e, 0, 0x43] {
            return Err(Error::Invalid);
        }
        c.tai = tai;
        c.phase = Phase::Releasing(b, tx, now + TIMEOUT);
        Ok(Action::SendReleaseCommand {
            binding: b,
            transaction: tx,
        })
    }
    /// Restricted protected registration-accept builder: adapter supplies the
    /// standards-encoded inner NAS (including assigned TAI list and GUTI).
    pub fn protect_mobility_accept(
        &mut self,
        b: Binding,
        tx: Transaction,
        plain: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, Error> {
        let c = self.ctx.get_mut(&b.amf_ue_id).ok_or(Error::Unknown)?;
        let (deadline, tai) = match c.phase {
            Phase::Updating(x, t, end, tai, false) if x == b && t == tx && now < end => (end, tai),
            _ => return Err(Error::Stale),
        };
        let accept =
            icell_nas_accept::RegistrationAccept::decode(plain).map_err(|_| Error::Invalid)?;
        if accept.guti != c.guti || Tai::new(&accept.tai_plmn, accept.tac)? != tai {
            return Err(Error::Denied);
        }
        let packet = c.security.protect(plain).map_err(|_| Error::Security)?;
        c.phase = Phase::Updating(b, tx, deadline, tai, true);
        Ok(packet)
    }
    /// Explicit timeout. Paging expiry returns Idle and does not activate data;
    /// release/restore/update expiry quarantines the UE and requires adapter
    /// cleanup plus fresh authentication before allocating any new context.
    pub fn expire(&mut self, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        for (id, c) in &mut self.ctx {
            match c.phase {
                Phase::Paging(_, a, d) if now >= d && a >= MAX_PAGE_ATTEMPTS => {
                    c.phase = Phase::Idle
                }
                Phase::Suspending(b, _, d)
                | Phase::Releasing(b, _, d)
                | Phase::Restoring(b, _, d, _)
                | Phase::Updating(b, _, d, _, _)
                    if now >= d =>
                {
                    c.phase = Phase::Quarantined;
                    out.push(Action::Cleanup {
                        amf_ue_id: *id,
                        binding: Some(b),
                        sessions: c.sessions.clone(),
                    });
                }
                _ => {}
            }
        }
        out
    }
    /// A disconnected association epoch cannot be reused. Connected/transitional
    /// contexts are quarantined until user plane removal is confirmed.
    pub fn association_lost(&mut self, a: Association) -> Vec<Action> {
        self.peers.remove(&a);
        let mut out = Vec::new();
        for (id, c) in &mut self.ctx {
            match c.phase {
                Phase::Connected(b)
                | Phase::Suspending(b, ..)
                | Phase::Releasing(b, ..)
                | Phase::Restoring(b, ..)
                | Phase::Updating(b, ..)
                    if b.association == a =>
                {
                    c.phase = Phase::Quarantined;
                    out.push(Action::Cleanup {
                        amf_ue_id: *id,
                        binding: Some(b),
                        sessions: c.sessions.clone(),
                    });
                }
                _ => {}
            }
        }
        out
    }
    pub fn cleaned(&mut self, id: u64) -> Result<Action, Error> {
        if !self
            .ctx
            .get(&id)
            .is_some_and(|c| matches!(c.phase, Phase::Quarantined))
        {
            return Err(Error::State);
        }
        self.ctx.remove(&id);
        Ok(Action::FreshAuthenticationRequired { amf_ue_id: id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use icell_nas_security::{derive_nas_keys, Access, Role};
    fn setup() -> (Registry, Binding, NasSecurity, Tai, Tai, Association, Guti) {
        let mut r = Registry::new(2).unwrap();
        let p = Plmn::new("999", "70").unwrap();
        let t = Tai::new(&p, [0, 0, 1]).unwrap();
        let t2 = Tai::new(&p, [0, 0, 2]).unwrap();
        let a = r.trusted_association(vec![t]).unwrap();
        let a2 = r.trusted_association(vec![t, t2]).unwrap();
        let guti = Guti::new(p, 1, 2, 3, 7).unwrap();
        let amf = NasSecurity::new(
            derive_nas_keys(&[0x11; 32], 2, 2).unwrap(),
            Access::ThreeGpp,
            Role::Amf,
        );
        let ue = NasSecurity::new(
            derive_nas_keys(&[0x11; 32], 2, 2).unwrap(),
            Access::ThreeGpp,
            Role::Ue,
        );
        let b = r
            .add_authenticated(
                a,
                1,
                1,
                Supi::from_imsi("999701234567890").unwrap(),
                guti.clone(),
                0,
                t,
                vec![t, t2],
                amf,
                vec![1],
            )
            .unwrap();
        (r, b, ue, t, t2, a2, guti)
    }
    fn release(r: &mut Registry, b: Binding, now: Instant) {
        let Action::SuspendUserPlane {
            transaction: tx, ..
        } = r.begin_release(b, now).unwrap()
        else {
            panic!()
        };
        assert!(!r.forwarding_permitted(b));
        assert!(r.release_complete(b, tx, now).is_err());
        assert!(r.suspended(Binding { stream: 2, ..b }, tx, now).is_err());
        assert!(matches!(
            r.suspended(b, tx, now).unwrap(),
            Action::SendReleaseCommand { .. }
        ));
        r.release_complete(b, tx, now).unwrap();
        assert!(r.release_complete(b, tx, now).is_err());
        assert_eq!(r.state(b.amf_ue_id), Some(State::Idle));
    }
    fn service(ue: &mut NasSecurity, guti: &Guti, service: u8) -> Vec<u8> {
        let mut p = vec![0x7e, 0, 0x4c, service << 4, 0, 7, 0xf4];
        p.extend(Stmsi::from_guti(guti).encode());
        ue.protect_initial_mobility(&p).unwrap()
    }
    #[test]
    fn authenticated_paging_and_fresh_binding() {
        let (mut r, b, mut ue, t, _, a2, guti) = setup();
        let now = Instant::now();
        release(&mut r, b, now);
        assert!(r.page(b.amf_ue_id, 2, now).is_err());
        let Action::Page { targets, stmsi, .. } = r.page(b.amf_ue_id, 1, now).unwrap() else {
            panic!()
        };
        assert_eq!(targets, vec![b.association, a2]);
        assert_eq!(stmsi, Stmsi::from_guti(&guti));
        assert!(r.page(b.amf_ue_id, 1, now).is_err());
        let pkt = service(&mut ue, &guti, 2);
        let mut forged = pkt.clone();
        forged[2] ^= 1;
        assert_eq!(r.resume(a2, 2, 1, t, &forged, now), Err(Error::Security));
        let Action::RestoreUserPlane {
            binding: new,
            transaction: tx,
            sessions,
            ..
        } = r.resume(a2, 2, 1, t, &pkt, now).unwrap()
        else {
            panic!()
        };
        assert_eq!(sessions, vec![1]);
        assert_ne!(new.amf_ue_id, b.amf_ue_id);
        assert_eq!(r.state(b.amf_ue_id), None);
        assert!(!r.forwarding_permitted(new));
        assert!(!r.forwarding_permitted(b));
        assert!(r.restored(Binding { stream: 2, ..new }, tx, now).is_err());
        let Action::SendServiceAccept { nas, .. } = r.restored(new, tx, now).unwrap() else {
            panic!()
        };
        assert_eq!(ue.unprotect(&nas).unwrap(), [0x7e, 0, 0x4e]);
        assert!(r.forwarding_permitted(new));
        assert!(!r.forwarding_permitted(b));
        release(&mut r, new, now);
        assert!(r.resume(a2, 2, 1, t, &pkt, now).is_err());
    }
    #[test]
    fn mobility_update_is_protected_and_cannot_restore_old_data() {
        let (mut r, b, mut ue, _, t2, a2, guti) = setup();
        let now = Instant::now();
        release(&mut r, b, now);
        let mut reg = vec![0x7e, 0, 0x41, 2, 0, 11];
        reg.extend(guti.encode());
        let pkt = ue.protect_initial_mobility(&reg).unwrap();
        assert!(r.resume(b.association, 9, 1, t2, &pkt, now).is_err());
        let Action::SendRegistrationAccept {
            binding: new,
            transaction: tx,
        } = r.resume(a2, 9, 1, t2, &pkt, now).unwrap()
        else {
            panic!()
        };
        assert!(!r.forwarding_permitted(new));
        assert!(r.restored(new, tx, now).is_err());
        // Trusted caller encodes NAS accept body in production adapter.
        let early = ue.protect(&[0x7e, 0, 0x43]).unwrap();
        assert!(r.mobility_complete(new, tx, &early, now).is_err());
        let plain = icell_nas_accept::RegistrationAccept::new(
            guti.clone(),
            guti.plmn.clone(),
            [0, 0, 2],
            icell_nas_accept::Slice { sst: 1, sd: None },
            1,
        )
        .unwrap()
        .encode();
        let wrong = icell_nas_accept::RegistrationAccept::new(
            guti.clone(),
            guti.plmn.clone(),
            [0, 0, 1],
            icell_nas_accept::Slice { sst: 1, sd: None },
            1,
        )
        .unwrap()
        .encode();
        assert!(r.protect_mobility_accept(new, tx, &wrong, now).is_err());
        let accept = r.protect_mobility_accept(new, tx, &plain, now).unwrap();
        assert!(r.protect_mobility_accept(new, tx, &plain, now).is_err());
        assert_eq!(ue.unprotect(&accept).unwrap(), plain);
        assert!(r.mobility_complete(new, tx, &early, now).is_err());
        let complete = ue.protect(&[0x7e, 0, 0x43]).unwrap();
        assert!(matches!(
            r.mobility_complete(new, tx, &complete, now).unwrap(),
            Action::SendReleaseCommand { .. }
        ));
        r.release_complete(new, tx, now).unwrap();
        let Action::Page { tai, targets, .. } = r.page(new.amf_ue_id, 1, now).unwrap() else {
            panic!()
        };
        assert_eq!(tai, t2);
        assert_eq!(targets, vec![a2]);
    }
    #[test]
    fn bounded_paging_timeout_and_disconnected_epoch() {
        let (mut r, b, mut ue, t, _, a2, guti) = setup();
        let now = Instant::now();
        release(&mut r, b, now);
        r.page(b.amf_ue_id, 1, now).unwrap();
        assert!(matches!(
            r.page(b.amf_ue_id, 1, now + TIMEOUT).unwrap(),
            Action::Page { attempt: 2, .. }
        ));
        assert!(r.page(b.amf_ue_id, 1, now + 2 * TIMEOUT).is_err());
        assert!(r.expire(now + 2 * TIMEOUT).is_empty());
        assert_eq!(r.state(b.amf_ue_id), Some(State::Idle));
        let pkt = service(&mut ue, &guti, 0);
        let Action::RestoreUserPlane {
            binding: new,
            transaction: tx,
            ..
        } = r.resume(a2, 2, 1, t, &pkt, now + 2 * TIMEOUT).unwrap()
        else {
            panic!()
        };
        assert_eq!(r.association_lost(a2).len(), 1);
        assert!(r.restored(new, tx, now + 2 * TIMEOUT).is_err());
        assert_eq!(r.state(new.amf_ue_id), Some(State::Quarantined));
        assert!(matches!(
            r.cleaned(new.amf_ue_id).unwrap(),
            Action::FreshAuthenticationRequired { .. }
        ));
        let a3 = r.trusted_association(vec![t]).unwrap();
        assert_ne!(a2, a3);
        assert!(r.resume(a2, 2, 1, t, &pkt, now).is_err());
    }
    #[test]
    fn unauthenticated_or_wrong_service_never_binds() {
        let (mut r, b, mut ue, t, t2, a2, guti) = setup();
        let now = Instant::now();
        release(&mut r, b, now);
        let mut p = vec![0x7e, 0, 0x4c, 0x20, 0, 7, 0xf4];
        p.extend(Stmsi::from_guti(&guti).encode());
        assert!(r.resume(a2, 2, 1, t, &p, now).is_err());
        let pkt = ue.protect_initial_mobility(&p).unwrap();
        assert!(r.resume(a2, 2, 1, t, &pkt, now).is_err());
        assert!(r.resume(a2, 2, 1, t, &pkt, now).is_err());
        assert_eq!(r.state(b.amf_ue_id), Some(State::Idle));
        let pkt = service(&mut ue, &guti, 0);
        assert!(r.resume(a2, 2, 1, t2, &pkt, now).is_err());
        assert!(r.resume(a2, 2, 1, t, &pkt, now).is_err());
        let pkt = service(&mut ue, &guti, 0);
        assert!(r.resume(a2, 2, 1, t, &pkt, now).is_ok());
    }
    #[test]
    fn stale_release_timeout_never_recovers_forwarding() {
        let (mut r, b, _, _, _, _, _) = setup();
        let now = Instant::now();
        let Action::SuspendUserPlane {
            transaction: tx, ..
        } = r.begin_release(b, now).unwrap()
        else {
            panic!()
        };
        assert!(r.suspended(b, tx, now + TIMEOUT).is_err());
        assert_eq!(r.expire(now + TIMEOUT).len(), 1);
        assert!(!r.forwarding_permitted(b));
        assert!(r.release_complete(b, tx, now).is_err());
        r.cleaned(b.amf_ue_id).unwrap();
        assert!(r.begin_release(b, now).is_err());
    }
}
