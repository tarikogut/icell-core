use super::codec::*;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};

/// Explicit allowlist supplied by trusted application config, not the PFCP wire.
/// Only loopback control and tunnel IPs; UE addresses private or test-net.
pub struct PeerPolicy {
    pub cp_peer: SocketAddrV4,
    pub allowed_ue: Vec<Ipv4Addr>,
    pub local_tunnels: Vec<Ipv4Addr>,
    pub remote_tunnels: Vec<Ipv4Addr>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub cp: FSeid,
    pub up: FSeid,
    pub rules: Rules,
}
pub struct SessionTable {
    up_node: Ipv4Addr,
    policy: PeerPolicy,
    next_up: u64,
    max_sessions: usize,
    max_transactions: usize,
    sessions: HashMap<u64, Session>,
    transactions: HashMap<u32, (Vec<u8>, Vec<u8>)>,
}
impl SessionTable {
    pub fn new(
        up_node: Ipv4Addr,
        policy: PeerPolicy,
        max_sessions: usize,
        max_transactions: usize,
    ) -> Result<Self, Error> {
        if !up_node.is_loopback()
            || !policy.cp_peer.ip().is_loopback()
            || policy.cp_peer.port() == 0
            || policy.allowed_ue.is_empty()
            || policy.allowed_ue.len() > 1024
            || !policy
                .allowed_ue
                .iter()
                .all(|ip| ip.is_private() || ip.is_documentation())
            || policy.local_tunnels.is_empty()
            || policy.local_tunnels.len() > 32
            || !policy.local_tunnels.iter().all(Ipv4Addr::is_loopback)
            || policy.remote_tunnels.is_empty()
            || policy.remote_tunnels.len() > 32
            || !policy.remote_tunnels.iter().all(Ipv4Addr::is_loopback)
            || !(1..=1024).contains(&max_sessions)
            || !(1..=4096).contains(&max_transactions)
        {
            return Err(Error::Unauthorized);
        }
        Ok(Self {
            up_node,
            policy,
            next_up: 1,
            max_sessions,
            max_transactions,
            sessions: HashMap::new(),
            transactions: HashMap::new(),
        })
    }
    pub fn session(&self, up_seid: u64) -> Option<&Session> {
        self.sessions.get(&up_seid)
    }
    pub fn len(&self) -> usize {
        self.sessions.len()
    }
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
    fn authorize_rules(&self, r: &Rules, excluding: Option<u64>) -> Result<(), Error> {
        r.validate()?;
        let ue = r.pdrs[0].pdi.ue.ipv4();
        if !self.policy.allowed_ue.contains(&ue) {
            return Err(Error::Unauthorized);
        }
        for p in &r.pdrs {
            if let Some(t) = p.pdi.fteid {
                if !self.policy.local_tunnels.contains(&t.ipv4) {
                    return Err(Error::Unauthorized);
                }
            }
        }
        let mut outgoing = HashSet::new();
        for f in &r.fars {
            if let Action::Forward { outer: Some(t), .. } = f.action {
                if !outgoing.insert(t) {
                    return Err(Error::Collision);
                }
                if !self.policy.remote_tunnels.contains(&t.ipv4) {
                    return Err(Error::Unauthorized);
                }
            }
        }
        // Do not route overlapping UE addresses or local tunnel keys across sessions.
        for (sid, old) in &self.sessions {
            if Some(*sid) == excluding {
                continue;
            }
            for far in &old.rules.fars {
                if let Action::Forward { outer: Some(t), .. } = far.action {
                    if outgoing.contains(&t) {
                        return Err(Error::Collision);
                    }
                }
            }
            for p in &old.rules.pdrs {
                if p.pdi.ue.ipv4() == ue
                    || p.pdi.fteid.is_some() && r.pdrs.iter().any(|x| x.pdi.fteid == p.pdi.fteid)
                {
                    return Err(Error::Collision);
                }
            }
        }
        Ok(())
    }
    /// Handle only a preauthorized exact loopback source. This is not cryptographic
    /// peer authentication: caller must authenticate/control network ingress.
    /// Identical retransmissions return cached bytes. No sequence cache eviction
    /// (bounded, fail closed) or restart/recovery; construct fresh authorized lab
    /// association after terminating prior state.
    pub fn handle(&mut self, peer: SocketAddrV4, packet: &[u8]) -> Result<Vec<u8>, Error> {
        if peer != self.policy.cp_peer {
            return Err(Error::Unauthorized);
        }
        let r = SessionRequest::decode(packet)?;
        if let Some((old, response)) = self.transactions.get(&r.sequence) {
            if old == packet {
                return Ok(response.clone());
            }
            return Err(Error::ReplayConflict);
        }
        if self.transactions.len() >= self.max_transactions {
            return Err(Error::Capacity);
        }
        let seq = r.sequence;
        let response = match r.body {
            RequestBody::Establish { node, cp, rules } => {
                if node != *peer.ip() || cp.ipv4 != node {
                    return Err(Error::Unauthorized);
                }
                if self.sessions.len() >= self.max_sessions
                    || self.sessions.values().any(|s| s.cp == cp)
                    || self.authorize_rules(&rules, None).is_err()
                {
                    SessionResponse {
                        sequence: seq,
                        body: ResponseBody::Established {
                            cp_seid: cp.seid,
                            node: self.up_node,
                            cause: Cause::Rejected,
                            up: None,
                        },
                    }
                    .encode()?
                } else {
                    let seid = self.next_up;
                    let next = seid.checked_add(1).ok_or(Error::Capacity)?;
                    let up = FSeid {
                        seid,
                        ipv4: self.up_node,
                    };
                    let res = SessionResponse {
                        sequence: seq,
                        body: ResponseBody::Established {
                            cp_seid: cp.seid,
                            node: self.up_node,
                            cause: Cause::Accepted,
                            up: Some(up),
                        },
                    }
                    .encode()?;
                    self.sessions.insert(seid, Session { cp, up, rules });
                    self.next_up = next;
                    res
                }
            }
            RequestBody::Modify { up_seid, changes } => {
                let old = self.sessions.get(&up_seid).ok_or(Error::UnknownSession)?;
                let mut candidate = old.rules.clone();
                let ok = apply_changes(&mut candidate, changes)
                    .and_then(|()| {
                        self.authorize_rules(&candidate, Some(up_seid))?;
                        if candidate.pdrs[0].pdi.ue.ipv4() != old.rules.pdrs[0].pdi.ue.ipv4() {
                            return Err(Error::Unauthorized);
                        }
                        Ok(())
                    })
                    .is_ok();
                let res = SessionResponse {
                    sequence: seq,
                    body: ResponseBody::Modified {
                        cp_seid: old.cp.seid,
                        cause: if ok { Cause::Accepted } else { Cause::Rejected },
                    },
                }
                .encode()?;
                if ok {
                    self.sessions.get_mut(&up_seid).expect("present").rules = candidate;
                }
                res
            }
            RequestBody::Delete { up_seid } => {
                let old = self.sessions.get(&up_seid).ok_or(Error::UnknownSession)?;
                let res = SessionResponse {
                    sequence: seq,
                    body: ResponseBody::Deleted {
                        cp_seid: old.cp.seid,
                        cause: Cause::Accepted,
                    },
                }
                .encode()?;
                self.sessions.remove(&up_seid);
                res
            }
        };
        self.transactions
            .insert(seq, (packet.to_vec(), response.clone()));
        Ok(response)
    }
}
fn apply_changes(r: &mut Rules, changes: Vec<Change>) -> Result<(), Error> {
    let (mut seen_p, mut seen_f) = (HashSet::new(), HashSet::new());
    for c in changes {
        match c {
            Change::CreatePdr(p) => {
                if !seen_p.insert(p.id) || r.pdrs.iter().any(|v| v.id == p.id) {
                    return Err(Error::InvalidRule);
                }
                r.pdrs.push(p);
            }
            Change::UpdatePdr(p) => {
                if !seen_p.insert(p.id) {
                    return Err(Error::InvalidRule);
                }
                let old = r
                    .pdrs
                    .iter_mut()
                    .find(|v| v.id == p.id)
                    .ok_or(Error::InvalidRule)?;
                if let Some(x) = p.precedence {
                    old.precedence = x;
                }
                if let Some(x) = p.pdi {
                    old.pdi = x;
                }
                if p.add_outer_removal {
                    old.outer_removal = true;
                }
                if let Some(x) = p.far_id {
                    old.far_id = x;
                }
            }
            Change::RemovePdr(id) => {
                if !seen_p.insert(id) {
                    return Err(Error::InvalidRule);
                }
                let old = r
                    .pdrs
                    .iter()
                    .position(|v| v.id == id)
                    .ok_or(Error::InvalidRule)?;
                r.pdrs.remove(old);
            }
            Change::CreateFar(f) => {
                if !seen_f.insert(f.id) || r.fars.iter().any(|v| v.id == f.id) {
                    return Err(Error::InvalidRule);
                }
                r.fars.push(f);
            }
            Change::UpdateFar(f) => {
                if !seen_f.insert(f.id) {
                    return Err(Error::InvalidRule);
                }
                let old = r
                    .fars
                    .iter_mut()
                    .find(|v| v.id == f.id)
                    .ok_or(Error::InvalidRule)?;
                let mut replacement = f;
                if let (
                    Action::Forward {
                        outer: old_outer, ..
                    },
                    Action::Forward {
                        outer: new_outer, ..
                    },
                ) = (&old.action, &mut replacement.action)
                {
                    if new_outer.is_none() {
                        *new_outer = *old_outer;
                    }
                }
                *old = replacement;
            }
            Change::RemoveFar(id) => {
                if !seen_f.insert(id) {
                    return Err(Error::InvalidRule);
                }
                let old = r
                    .fars
                    .iter()
                    .position(|v| v.id == id)
                    .ok_or(Error::InvalidRule)?;
                r.fars.remove(old);
            }
        }
    }
    Ok(())
}
