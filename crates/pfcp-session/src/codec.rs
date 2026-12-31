use icell_pfcp::Header;
use std::collections::HashSet;
use std::net::Ipv4Addr;

pub const MAX_SESSION_PACKET: usize = 4096;
pub const MAX_RULES: usize = 8;
const CREATE_PDR: u16 = 1;
const PDI: u16 = 2;
const CREATE_FAR: u16 = 3;
const FORWARDING: u16 = 4;
const UPDATE_PDR: u16 = 9;
const UPDATE_FAR: u16 = 10;
const UPDATE_FORWARDING: u16 = 11;
const REMOVE_PDR: u16 = 15;
const REMOVE_FAR: u16 = 16;
const CAUSE: u16 = 19;
const SOURCE_INTERFACE: u16 = 20;
const FTEID: u16 = 21;
const PRECEDENCE: u16 = 29;
const DEST_INTERFACE: u16 = 42;
const APPLY_ACTION: u16 = 44;
const PDR_ID: u16 = 56;
const FSEID: u16 = 57;
const NODE_ID: u16 = 60;
const OUTER_CREATION: u16 = 84;
const UE_IP: u16 = 93;
const OUTER_REMOVAL: u16 = 95;
const FAR_ID: u16 = 108;
const QFI: u16 = 124;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Header,
    BadLength,
    Unsupported,
    MissingIe,
    DuplicateIe,
    InvalidRule,
    InvalidSeid,
    Unauthorized,
    UnknownSession,
    ReplayConflict,
    Capacity,
    Collision,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FTeid {
    pub teid: u32,
    pub ipv4: Ipv4Addr,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FSeid {
    pub seid: u64,
    pub ipv4: Ipv4Addr,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Interface {
    Access = 0,
    Core = 1,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UeAddress {
    Source(Ipv4Addr),
    Destination(Ipv4Addr),
}
impl UeAddress {
    pub fn ipv4(self) -> Ipv4Addr {
        match self {
            Self::Source(ip) | Self::Destination(ip) => ip,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdi {
    pub source: Interface,
    pub fteid: Option<FTeid>,
    pub ue: UeAddress,
    pub qfi: Option<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdr {
    pub id: u16,
    pub precedence: u32,
    pub pdi: Pdi,
    pub outer_removal: bool,
    pub far_id: u32,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Drop,
    Forward {
        destination: Interface,
        outer: Option<FTeid>,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Far {
    pub id: u32,
    pub action: Action,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    pub pdrs: Vec<Pdr>,
    pub fars: Vec<Far>,
}
impl Rules {
    pub fn validate(&self) -> Result<(), Error> {
        if self.pdrs.is_empty()
            || self.fars.is_empty()
            || self.pdrs.len() > MAX_RULES
            || self.fars.len() > MAX_RULES
        {
            return Err(Error::InvalidRule);
        }
        let mut pids = HashSet::new();
        let mut fids = HashSet::new();
        let mut tunnels = HashSet::new();
        let mut filters = HashSet::new();
        let ue = self.pdrs[0].pdi.ue.ipv4();
        for f in &self.fars {
            validate_far(f)?;
            if !fids.insert(f.id) {
                return Err(Error::DuplicateIe);
            }
        }
        for p in &self.pdrs {
            validate_pdr(p)?;
            if !pids.insert(p.id) || !fids.contains(&p.far_id) || ue != p.pdi.ue.ipv4() {
                return Err(Error::InvalidRule);
            }
            if let Some(t) = p.pdi.fteid {
                if !tunnels.insert(t) {
                    return Err(Error::Collision);
                }
            }
            if !filters.insert((p.pdi.source, p.pdi.fteid, p.pdi.ue, p.pdi.qfi)) {
                return Err(Error::Collision);
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdrUpdate {
    pub id: u16,
    pub precedence: Option<u32>,
    pub pdi: Option<Pdi>,
    pub add_outer_removal: bool,
    pub far_id: Option<u32>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    CreatePdr(Pdr),
    CreateFar(Far),
    UpdatePdr(PdrUpdate),
    UpdateFar(Far),
    RemovePdr(u16),
    RemoveFar(u32),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestBody {
    Establish {
        node: Ipv4Addr,
        cp: FSeid,
        rules: Rules,
    },
    Modify {
        up_seid: u64,
        changes: Vec<Change>,
    },
    Delete {
        up_seid: u64,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRequest {
    pub sequence: u32,
    pub body: RequestBody,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Cause {
    Accepted = 1,
    Rejected = 64,
    ContextNotFound = 65,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseBody {
    Established {
        cp_seid: u64,
        node: Ipv4Addr,
        cause: Cause,
        up: Option<FSeid>,
    },
    Modified {
        cp_seid: u64,
        cause: Cause,
    },
    Deleted {
        cp_seid: u64,
        cause: Cause,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionResponse {
    pub sequence: u32,
    pub body: ResponseBody,
}

fn ip_valid(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
}
fn validate_fteid(t: FTeid) -> Result<(), Error> {
    if t.teid == 0 || !ip_valid(t.ipv4) {
        Err(Error::InvalidRule)
    } else {
        Ok(())
    }
}
fn validate_fseid(t: FSeid) -> Result<(), Error> {
    if t.seid == 0 || !ip_valid(t.ipv4) {
        Err(Error::InvalidSeid)
    } else {
        Ok(())
    }
}
fn validate_pdi(p: &Pdi) -> Result<(), Error> {
    if !ip_valid(p.ue.ipv4()) || p.qfi.is_some_and(|v| v == 0 || v > 63) {
        return Err(Error::InvalidRule);
    }
    if let Some(t) = p.fteid {
        validate_fteid(t)?;
    }
    Ok(())
}
fn validate_pdr(p: &Pdr) -> Result<(), Error> {
    validate_pdi(&p.pdi)?;
    if p.id == 0 || p.far_id == 0 || p.outer_removal != p.pdi.fteid.is_some() {
        return Err(Error::InvalidRule);
    }
    Ok(())
}
fn validate_far(f: &Far) -> Result<(), Error> {
    if f.id == 0 {
        return Err(Error::InvalidRule);
    }
    if let Action::Forward { outer: Some(t), .. } = f.action {
        validate_fteid(t)?;
    }
    Ok(())
}
fn ie(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}
fn ies(mut bytes: &[u8]) -> Result<Vec<(u16, &[u8])>, Error> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 4 || out.len() >= 64 {
            return Err(Error::BadLength);
        }
        let k = u16::from_be_bytes([bytes[0], bytes[1]]);
        let n = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        if n == 0 || n > bytes.len() - 4 {
            return Err(Error::BadLength);
        }
        out.push((k, &bytes[4..4 + n]));
        bytes = &bytes[4 + n..];
    }
    Ok(out)
}
fn once<T>(dst: &mut Option<T>, v: T) -> Result<(), Error> {
    if dst.is_some() {
        return Err(Error::DuplicateIe);
    }
    *dst = Some(v);
    Ok(())
}
fn must<T>(v: Option<T>) -> Result<T, Error> {
    v.ok_or(Error::MissingIe)
}
fn arr<const N: usize>(b: &[u8]) -> Result<[u8; N], Error> {
    b.try_into().map_err(|_| Error::BadLength)
}
fn u16v(b: &[u8]) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(arr(b)?))
}
fn u32v(b: &[u8]) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(arr(b)?))
}
fn ip4(b: &[u8]) -> Result<Ipv4Addr, Error> {
    Ok(Ipv4Addr::from(arr::<4>(b)?))
}
fn iface(b: &[u8]) -> Result<Interface, Error> {
    match b {
        [0] => Ok(Interface::Access),
        [1] => Ok(Interface::Core),
        _ => Err(Error::Unsupported),
    }
}
fn write_node(o: &mut Vec<u8>, ip: Ipv4Addr) -> Result<(), Error> {
    if !ip_valid(ip) {
        return Err(Error::InvalidRule);
    }
    let mut v = vec![0];
    v.extend_from_slice(&ip.octets());
    ie(o, NODE_ID, &v);
    Ok(())
}
fn read_node(v: &[u8]) -> Result<Ipv4Addr, Error> {
    if v.len() != 5 || v[0] != 0 {
        return Err(Error::Unsupported);
    }
    let ip = ip4(&v[1..])?;
    if !ip_valid(ip) {
        return Err(Error::InvalidRule);
    }
    Ok(ip)
}
fn write_fseid(o: &mut Vec<u8>, t: FSeid) -> Result<(), Error> {
    validate_fseid(t)?;
    let mut v = vec![2];
    v.extend_from_slice(&t.seid.to_be_bytes());
    v.extend_from_slice(&t.ipv4.octets());
    ie(o, FSEID, &v);
    Ok(())
}
fn read_fseid(v: &[u8]) -> Result<FSeid, Error> {
    if v.len() != 13 || v[0] != 2 {
        return Err(Error::Unsupported);
    }
    let t = FSeid {
        seid: u64::from_be_bytes(arr(&v[1..9])?),
        ipv4: ip4(&v[9..])?,
    };
    validate_fseid(t)?;
    Ok(t)
}
fn write_fteid(o: &mut Vec<u8>, t: FTeid, outer: bool) {
    let mut v = if outer { vec![1, 0] } else { vec![1] };
    v.extend_from_slice(&t.teid.to_be_bytes());
    v.extend_from_slice(&t.ipv4.octets());
    ie(o, if outer { OUTER_CREATION } else { FTEID }, &v);
}
fn read_fteid(v: &[u8], outer: bool) -> Result<FTeid, Error> {
    let offset = if outer { 2 } else { 1 };
    if v.len() != offset + 8 || &v[..offset] != if outer { &[1, 0][..] } else { &[1][..] } {
        return Err(Error::Unsupported);
    }
    let t = FTeid {
        teid: u32v(&v[offset..offset + 4])?,
        ipv4: ip4(&v[offset + 4..])?,
    };
    validate_fteid(t)?;
    Ok(t)
}
fn write_pdi(o: &mut Vec<u8>, p: &Pdi) -> Result<(), Error> {
    validate_pdi(p)?;
    let mut v = Vec::new();
    ie(&mut v, SOURCE_INTERFACE, &[p.source as u8]);
    if let Some(t) = p.fteid {
        write_fteid(&mut v, t, false);
    }
    let mut ue = vec![match p.ue {
        UeAddress::Source(_) => 2,
        UeAddress::Destination(_) => 6,
    }];
    ue.extend_from_slice(&p.ue.ipv4().octets());
    ie(&mut v, UE_IP, &ue);
    if let Some(q) = p.qfi {
        ie(&mut v, QFI, &[q]);
    }
    ie(o, PDI, &v);
    Ok(())
}
fn read_pdi(v: &[u8]) -> Result<Pdi, Error> {
    let (mut source, mut tunnel, mut ue, mut qfi) = (None, None, None, None);
    for (k, b) in ies(v)? {
        match k {
            SOURCE_INTERFACE => once(&mut source, iface(b)?)?,
            FTEID => once(&mut tunnel, read_fteid(b, false)?)?,
            UE_IP => {
                if b.len() != 5 {
                    return Err(Error::BadLength);
                }
                let ip = ip4(&b[1..])?;
                once(
                    &mut ue,
                    match b[0] {
                        2 => UeAddress::Source(ip),
                        6 => UeAddress::Destination(ip),
                        _ => return Err(Error::Unsupported),
                    },
                )?;
            }
            QFI => {
                let q = arr::<1>(b)?[0];
                once(&mut qfi, q)?;
            }
            _ => return Err(Error::Unsupported),
        }
    }
    let p = Pdi {
        source: must(source)?,
        fteid: tunnel,
        ue: must(ue)?,
        qfi,
    };
    validate_pdi(&p)?;
    Ok(p)
}
fn write_pdr(o: &mut Vec<u8>, p: &Pdr) -> Result<(), Error> {
    validate_pdr(p)?;
    let mut v = Vec::new();
    ie(&mut v, PDR_ID, &p.id.to_be_bytes());
    ie(&mut v, PRECEDENCE, &p.precedence.to_be_bytes());
    write_pdi(&mut v, &p.pdi)?;
    if p.outer_removal {
        ie(&mut v, OUTER_REMOVAL, &[0]);
    }
    ie(&mut v, FAR_ID, &p.far_id.to_be_bytes());
    ie(o, CREATE_PDR, &v);
    Ok(())
}
fn parse_pdr(v: &[u8]) -> Result<PdrUpdate, Error> {
    let (mut id, mut precedence, mut pdi, mut outer, mut far) = (None, None, None, None, None);
    for (k, b) in ies(v)? {
        match k {
            PDR_ID => once(&mut id, u16v(b)?)?,
            PRECEDENCE => once(&mut precedence, u32v(b)?)?,
            PDI => once(&mut pdi, read_pdi(b)?)?,
            OUTER_REMOVAL => {
                if b != [0] {
                    return Err(Error::Unsupported);
                }
                once(&mut outer, true)?;
            }
            FAR_ID => once(&mut far, u32v(b)?)?,
            _ => return Err(Error::Unsupported),
        }
    }
    let id = must(id)?;
    if id == 0 || far == Some(0) {
        return Err(Error::InvalidRule);
    }
    Ok(PdrUpdate {
        id,
        precedence,
        pdi,
        add_outer_removal: outer.is_some(),
        far_id: far,
    })
}
fn read_pdr(v: &[u8]) -> Result<Pdr, Error> {
    let p = parse_pdr(v)?;
    let p = Pdr {
        id: p.id,
        precedence: must(p.precedence)?,
        pdi: must(p.pdi)?,
        outer_removal: p.add_outer_removal,
        far_id: must(p.far_id)?,
    };
    validate_pdr(&p)?;
    Ok(p)
}
fn write_pdr_update(o: &mut Vec<u8>, p: &PdrUpdate) -> Result<(), Error> {
    if p.id == 0
        || p.far_id == Some(0)
        || (p.precedence.is_none() && p.pdi.is_none() && !p.add_outer_removal && p.far_id.is_none())
    {
        return Err(Error::InvalidRule);
    }
    let mut v = Vec::new();
    ie(&mut v, PDR_ID, &p.id.to_be_bytes());
    if let Some(x) = p.precedence {
        ie(&mut v, PRECEDENCE, &x.to_be_bytes());
    }
    if let Some(x) = &p.pdi {
        write_pdi(&mut v, x)?;
    }
    if p.add_outer_removal {
        ie(&mut v, OUTER_REMOVAL, &[0]);
    }
    if let Some(x) = p.far_id {
        ie(&mut v, FAR_ID, &x.to_be_bytes());
    }
    ie(o, UPDATE_PDR, &v);
    Ok(())
}
fn write_far(o: &mut Vec<u8>, f: &Far, update: bool) -> Result<(), Error> {
    validate_far(f)?;
    let mut v = Vec::new();
    ie(&mut v, FAR_ID, &f.id.to_be_bytes());
    match f.action {
        Action::Drop => ie(&mut v, APPLY_ACTION, &[1]),
        Action::Forward { destination, outer } => {
            ie(&mut v, APPLY_ACTION, &[2]);
            let mut p = Vec::new();
            ie(&mut p, DEST_INTERFACE, &[destination as u8]);
            if let Some(t) = outer {
                write_fteid(&mut p, t, true);
            }
            ie(
                &mut v,
                if update {
                    UPDATE_FORWARDING
                } else {
                    FORWARDING
                },
                &p,
            );
        }
    }
    ie(o, if update { UPDATE_FAR } else { CREATE_FAR }, &v);
    Ok(())
}
fn read_forward(v: &[u8]) -> Result<(Interface, Option<FTeid>), Error> {
    let (mut dest, mut outer) = (None, None);
    for (k, b) in ies(v)? {
        match k {
            DEST_INTERFACE => once(&mut dest, iface(b)?)?,
            OUTER_CREATION => once(&mut outer, read_fteid(b, true)?)?,
            _ => return Err(Error::Unsupported),
        }
    }
    Ok((must(dest)?, outer))
}
fn read_far(v: &[u8], update: bool) -> Result<Far, Error> {
    let (mut id, mut action, mut params) = (None, None, None);
    for (k, b) in ies(v)? {
        match k {
            FAR_ID => once(&mut id, u32v(b)?)?,
            APPLY_ACTION => once(&mut action, arr::<1>(b)?[0])?,
            FORWARDING if !update => once(&mut params, read_forward(b)?)?,
            UPDATE_FORWARDING if update => once(&mut params, read_forward(b)?)?,
            _ => return Err(Error::Unsupported),
        }
    }
    let action = match (must(action)?, params) {
        (1, None) => Action::Drop,
        (2, Some((destination, outer))) => Action::Forward { destination, outer },
        _ => return Err(Error::Unsupported),
    };
    let f = Far {
        id: must(id)?,
        action,
    };
    validate_far(&f)?;
    Ok(f)
}
fn write_remove(o: &mut Vec<u8>, p: Option<u16>, f: Option<u32>) -> Result<(), Error> {
    let mut v = Vec::new();
    match (p, f) {
        (Some(x), None) if x != 0 => {
            ie(&mut v, PDR_ID, &x.to_be_bytes());
            ie(o, REMOVE_PDR, &v);
        }
        (None, Some(x)) if x != 0 => {
            ie(&mut v, FAR_ID, &x.to_be_bytes());
            ie(o, REMOVE_FAR, &v);
        }
        _ => return Err(Error::InvalidRule),
    }
    Ok(())
}
fn read_remove(v: &[u8], pdr: bool) -> Result<Change, Error> {
    let a = ies(v)?;
    match a.as_slice() {
        [(PDR_ID, b)] if pdr => {
            let x = u16v(b)?;
            if x == 0 {
                return Err(Error::InvalidRule);
            }
            Ok(Change::RemovePdr(x))
        }
        [(FAR_ID, b)] if !pdr => {
            let x = u32v(b)?;
            if x == 0 {
                return Err(Error::InvalidRule);
            }
            Ok(Change::RemoveFar(x))
        }
        _ => Err(Error::Unsupported),
    }
}
fn header_encode(kind: u8, seid: u64, sequence: u32, v: &[u8]) -> Result<Vec<u8>, Error> {
    if v.len() + 16 > MAX_SESSION_PACKET {
        return Err(Error::BadLength);
    }
    Header {
        message_type: kind,
        seid: Some(seid),
        sequence,
        priority: None,
    }
    .encode(v)
    .map_err(|_| Error::Header)
}
fn header_decode(bytes: &[u8]) -> Result<(Header, &[u8]), Error> {
    if bytes.len() > MAX_SESSION_PACKET || bytes.len() < 16 {
        return Err(Error::BadLength);
    }
    let (h, b) = Header::decode(bytes).map_err(|_| Error::Header)?;
    if bytes[0] != 0x21 || bytes[15] != 0 || h.priority.is_some() {
        return Err(Error::Unsupported);
    }
    Ok((h, b))
}
impl SessionRequest {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut v = Vec::new();
        let (kind, seid) = match &self.body {
            RequestBody::Establish { node, cp, rules } => {
                rules.validate()?;
                write_node(&mut v, *node)?;
                write_fseid(&mut v, *cp)?;
                for p in &rules.pdrs {
                    write_pdr(&mut v, p)?;
                }
                for f in &rules.fars {
                    write_far(&mut v, f, false)?;
                }
                (50, 0)
            }
            RequestBody::Modify { up_seid, changes } => {
                if *up_seid == 0 || changes.is_empty() || changes.len() > MAX_RULES * 2 {
                    return Err(Error::InvalidRule);
                }
                for c in changes {
                    match c {
                        Change::CreatePdr(p) => write_pdr(&mut v, p)?,
                        Change::CreateFar(f) => write_far(&mut v, f, false)?,
                        Change::UpdatePdr(p) => write_pdr_update(&mut v, p)?,
                        Change::UpdateFar(f) => write_far(&mut v, f, true)?,
                        Change::RemovePdr(i) => write_remove(&mut v, Some(*i), None)?,
                        Change::RemoveFar(i) => write_remove(&mut v, None, Some(*i))?,
                    }
                }
                (52, *up_seid)
            }
            RequestBody::Delete { up_seid } => {
                if *up_seid == 0 {
                    return Err(Error::InvalidSeid);
                }
                (54, *up_seid)
            }
        };
        header_encode(kind, seid, self.sequence, &v)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (h, v) = header_decode(bytes)?;
        let seid = h.seid.ok_or(Error::InvalidSeid)?;
        let body = match h.message_type {
            50 if seid == 0 => {
                let (mut node, mut cp) = (None, None);
                let (mut pdrs, mut fars) = (Vec::new(), Vec::new());
                for (k, b) in ies(v)? {
                    match k {
                        NODE_ID => once(&mut node, read_node(b)?)?,
                        FSEID => once(&mut cp, read_fseid(b)?)?,
                        CREATE_PDR => pdrs.push(read_pdr(b)?),
                        CREATE_FAR => fars.push(read_far(b, false)?),
                        _ => return Err(Error::Unsupported),
                    }
                }
                let rules = Rules { pdrs, fars };
                rules.validate()?;
                RequestBody::Establish {
                    node: must(node)?,
                    cp: must(cp)?,
                    rules,
                }
            }
            52 if seid != 0 => {
                let mut changes = Vec::new();
                for (k, b) in ies(v)? {
                    let c = match k {
                        CREATE_PDR => Change::CreatePdr(read_pdr(b)?),
                        CREATE_FAR => Change::CreateFar(read_far(b, false)?),
                        UPDATE_PDR => {
                            let p = parse_pdr(b)?;
                            if p.precedence.is_none()
                                && p.pdi.is_none()
                                && !p.add_outer_removal
                                && p.far_id.is_none()
                            {
                                return Err(Error::InvalidRule);
                            }
                            Change::UpdatePdr(p)
                        }
                        UPDATE_FAR => Change::UpdateFar(read_far(b, true)?),
                        REMOVE_PDR => read_remove(b, true)?,
                        REMOVE_FAR => read_remove(b, false)?,
                        _ => return Err(Error::Unsupported),
                    };
                    changes.push(c);
                }
                if changes.is_empty() || changes.len() > MAX_RULES * 2 {
                    return Err(Error::InvalidRule);
                }
                RequestBody::Modify {
                    up_seid: seid,
                    changes,
                }
            }
            54 if seid != 0 && v.is_empty() => RequestBody::Delete { up_seid: seid },
            _ => return Err(Error::Unsupported),
        };
        Ok(Self {
            sequence: h.sequence,
            body,
        })
    }
}
fn cause(v: &[u8]) -> Result<Cause, Error> {
    match v {
        [1] => Ok(Cause::Accepted),
        [64] => Ok(Cause::Rejected),
        [65] => Ok(Cause::ContextNotFound),
        _ => Err(Error::Unsupported),
    }
}
impl SessionResponse {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut v = Vec::new();
        let (kind, seid) = match &self.body {
            ResponseBody::Established {
                cp_seid,
                node,
                cause,
                up,
            } => {
                if *cp_seid == 0 || (*cause == Cause::Accepted) != up.is_some() {
                    return Err(Error::InvalidSeid);
                }
                write_node(&mut v, *node)?;
                ie(&mut v, CAUSE, &[*cause as u8]);
                if let Some(up) = up {
                    write_fseid(&mut v, *up)?;
                }
                (51, *cp_seid)
            }
            ResponseBody::Modified { cp_seid, cause } => {
                if *cp_seid == 0 && *cause != Cause::ContextNotFound {
                    return Err(Error::InvalidSeid);
                }
                ie(&mut v, CAUSE, &[*cause as u8]);
                (53, *cp_seid)
            }
            ResponseBody::Deleted { cp_seid, cause } => {
                if *cp_seid == 0 && *cause != Cause::ContextNotFound {
                    return Err(Error::InvalidSeid);
                }
                ie(&mut v, CAUSE, &[*cause as u8]);
                (55, *cp_seid)
            }
        };
        header_encode(kind, seid, self.sequence, &v)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (h, v) = header_decode(bytes)?;
        let cp_seid = h.seid.ok_or(Error::InvalidSeid)?;
        let (mut node, mut result, mut up) = (None, None, None);
        for (k, b) in ies(v)? {
            match k {
                NODE_ID => once(&mut node, read_node(b)?)?,
                CAUSE => once(&mut result, cause(b)?)?,
                FSEID => once(&mut up, read_fseid(b)?)?,
                _ => return Err(Error::Unsupported),
            }
        }
        let cause = must(result)?;
        let body = match h.message_type {
            51 if cp_seid != 0 && (cause == Cause::Accepted) == up.is_some() => {
                ResponseBody::Established {
                    cp_seid,
                    node: must(node)?,
                    cause,
                    up,
                }
            }
            53 if node.is_none()
                && up.is_none()
                && (cp_seid != 0 || cause == Cause::ContextNotFound) =>
            {
                ResponseBody::Modified { cp_seid, cause }
            }
            55 if node.is_none()
                && up.is_none()
                && (cp_seid != 0 || cause == Cause::ContextNotFound) =>
            {
                ResponseBody::Deleted { cp_seid, cause }
            }
            _ => return Err(Error::Unsupported),
        };
        Ok(Self {
            sequence: h.sequence,
            body,
        })
    }
}
