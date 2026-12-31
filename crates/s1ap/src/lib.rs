#![forbid(unsafe_code)]
//! Restricted aligned PER LTE S1AP root messages, TS 36.413 Release 12.
pub mod auth;
use icell_identity::Plmn;
use ran_codec::{Criticality as C, Ie, Message, Pdu};
use rasn::prelude::*;
pub const MAX_NAS: usize = 4094;
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Envelope(ran_codec::Error),
    Limit,
    Aper,
    Unsupported,
    Missing(u16),
    Duplicate(u16),
    Criticality(u16),
}
impl From<ran_codec::Error> for Error {
    fn from(e: ran_codec::Error) -> Self {
        Self::Envelope(e)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(AsnType, Encode, Decode)]
#[rasn(automatic_tags)]
struct Body {
    #[rasn(size("0..65535"))]
    ies: Vec<Ie>,
}
fn exact<T: Decode + Encode>(bytes: &[u8]) -> Result<T> {
    let v: T = rasn::aper::decode(bytes).map_err(|_| Error::Aper)?;
    if rasn::aper::encode(&v).map_err(|_| Error::Aper)? != bytes {
        return Err(Error::Aper);
    }
    Ok(v)
}
fn validate(ies: &[Ie], fields: &[(u16, C)]) -> Result<()> {
    if ies.len() > 32
        || ies
            .iter()
            .any(|i| i.value.is_empty() || i.value.len() > 4096)
    {
        return Err(Error::Limit);
    }
    let mut seen = std::collections::HashSet::new();
    for i in ies {
        if !seen.insert(i.id) {
            return Err(Error::Duplicate(i.id));
        }
        if let Some((_, c)) = fields.iter().find(|(id, _)| *id == i.id) {
            if i.criticality != *c {
                return Err(Error::Criticality(i.id));
            }
        } else if i.criticality != C::Ignore {
            return Err(Error::Unsupported);
        }
    }
    for (id, _) in fields {
        if !seen.contains(id) {
            return Err(Error::Missing(*id));
        }
    }
    Ok(())
}
fn decode(bytes: &[u8], proc: u8, crit: C, success: bool, fields: &[(u16, C)]) -> Result<Vec<Ie>> {
    let msg = match ran_codec::decode_pdu(bytes)? {
        Pdu::Initiating(m) if !success => m,
        Pdu::Successful(m) if success => m,
        _ => return Err(Error::Unsupported),
    };
    if msg.procedure != proc || msg.criticality != crit || msg.value.len() < 3 || msg.value[0] != 0
    {
        return Err(Error::Unsupported);
    }
    if u16::from_be_bytes([msg.value[1], msg.value[2]]) > 32 {
        return Err(Error::Limit);
    }
    let body: Body = exact(&msg.value[1..])?;
    validate(&body.ies, fields)?;
    Ok(body.ies)
}
fn encode(proc: u8, crit: C, success: bool, ies: Vec<Ie>, fields: &[(u16, C)]) -> Result<Vec<u8>> {
    validate(&ies, fields)?;
    let mut value = vec![0];
    value.extend(rasn::aper::encode(&Body { ies }).map_err(|_| Error::Aper)?);
    let m = Message {
        procedure: proc,
        criticality: crit,
        value: value.into(),
    };
    Ok(ran_codec::encode_pdu(&if success {
        Pdu::Successful(m)
    } else {
        Pdu::Initiating(m)
    })?)
}
fn get(ies: &[Ie], id: u16) -> Result<&[u8]> {
    ies.iter()
        .find(|i| i.id == id)
        .map(|i| i.value.as_ref())
        .ok_or(Error::Missing(id))
}
fn ie(id: u16, c: C, v: Vec<u8>) -> Ie {
    Ie {
        id,
        criticality: c,
        value: v.into(),
    }
}
fn plmn(b: &[u8]) -> Result<Plmn> {
    Plmn::decode(b.try_into().map_err(|_| Error::Aper)?).map_err(|_| Error::Unsupported)
}
fn read_u32(b: &[u8]) -> Result<u32> {
    Ok(u32::from_be_bytes(b.try_into().map_err(|_| Error::Aper)?))
}
fn root_id(v: u32, width: usize) -> Result<Vec<u8>> {
    let b = v.to_be_bytes();
    let start = b.iter().position(|x| *x != 0).unwrap_or(3);
    let len = 4 - start;
    if len > width {
        return Err(Error::Limit);
    }
    let mut out = vec![((len - 1) as u8) << 6];
    out.extend(&b[start..]);
    Ok(out)
}
fn decode_id(b: &[u8], width: usize) -> Result<u32> {
    if b.len() < 2 || b[0] & 0x3f != 0 {
        return Err(Error::Aper);
    }
    let len = usize::from(b[0] >> 6) + 1;
    if len > width || b.len() != len + 1 || (len > 1 && b[1] == 0) {
        return Err(Error::Aper);
    }
    Ok(b[1..].iter().fold(0u32, |a, v| (a << 8) | u32::from(*v)))
}
fn nas_encode(v: &[u8]) -> Result<Vec<u8>> {
    if v.is_empty() || v.len() > MAX_NAS {
        return Err(Error::Limit);
    }
    rasn::aper::encode(&OctetString::from(v.to_vec())).map_err(|_| Error::Aper)
}
fn nas_decode(v: &[u8]) -> Result<Vec<u8>> {
    let n: OctetString = exact(v)?;
    if n.is_empty() || n.len() > MAX_NAS {
        return Err(Error::Limit);
    }
    Ok(n.to_vec())
}
const SETUP_REQ: &[(u16, C)] = &[(59, C::Reject), (64, C::Reject), (137, C::Ignore)];
const SETUP_RESP: &[(u16, C)] = &[(105, C::Reject), (87, C::Ignore)];
const INITIAL: &[(u16, C)] = &[
    (8, C::Reject),
    (26, C::Reject),
    (67, C::Reject),
    (100, C::Ignore),
    (134, C::Ignore),
];
const UPLINK: &[(u16, C)] = &[
    (0, C::Reject),
    (8, C::Reject),
    (26, C::Reject),
    (100, C::Ignore),
    (67, C::Ignore),
];
const DOWNLINK: &[(u16, C)] = &[(0, C::Reject), (8, C::Reject), (26, C::Reject)];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Paging {
    V32 = 0,
    V64 = 1,
    V128 = 2,
    V256 = 3,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RrcCause {
    Emergency = 0,
    HighPriorityAccess = 1,
    MtAccess = 2,
    MoSignalling = 3,
    MoData = 4,
}
impl RrcCause {
    fn decode(b: &[u8]) -> Result<Self> {
        match b {
            [0] => Ok(Self::Emergency),
            [0x10] => Ok(Self::HighPriorityAccess),
            [0x20] => Ok(Self::MtAccess),
            [0x30] => Ok(Self::MoSignalling),
            [0x40] => Ok(Self::MoData),
            _ => Err(Error::Unsupported),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupRequest {
    pub plmn: Plmn,
    pub enb_id: u32,
    pub tac: u16,
    pub paging: Paging,
}
impl SetupRequest {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.enb_id >= 1 << 20 {
            return Err(Error::Limit);
        }
        let mut g = vec![0];
        g.extend(self.plmn.encode());
        g.push(0);
        g.extend(&(self.enb_id << 4).to_be_bytes()[1..]);
        let mut ta = vec![0];
        ta.extend(&(u32::from(self.tac) << 6).to_be_bytes()[1..]);
        ta.extend(self.plmn.encode());
        encode(
            17,
            C::Reject,
            false,
            vec![
                ie(59, C::Reject, g),
                ie(64, C::Reject, ta),
                ie(137, C::Ignore, vec![(self.paging as u8) << 5]),
            ],
            SETUP_REQ,
        )
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let fields = decode(bytes, 17, C::Reject, false, SETUP_REQ)?;
        let g = get(&fields, 59)?;
        let t = get(&fields, 64)?;
        if g.len() != 8
            || g[0] != 0
            || g[4] != 0
            || g[7] & 15 != 0
            || t.len() != 7
            || t[0] != 0
            || t[1] & 0xc0 != 0
            || t[3] & 0x3f != 0
        {
            return Err(Error::Unsupported);
        }
        let p = plmn(&g[1..4])?;
        if p != plmn(&t[4..7])? {
            return Err(Error::Unsupported);
        }
        let enb_id = read_u32(&[0, g[5], g[6], g[7]])? >> 4;
        let tac = (read_u32(&[0, t[1], t[2], t[3]])? >> 6) as u16;
        let paging = match get(&fields, 137)? {
            [0] => Paging::V32,
            [0x20] => Paging::V64,
            [0x40] => Paging::V128,
            [0x60] => Paging::V256,
            _ => return Err(Error::Unsupported),
        };
        Ok(Self {
            plmn: p,
            enb_id,
            tac,
            paging,
        })
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupResponse {
    pub plmn: Plmn,
    pub group_id: u16,
    pub mme_code: u8,
    pub capacity: u8,
}
impl SetupResponse {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut g = vec![0, 0];
        g.extend(self.plmn.encode());
        g.extend([0, 0]);
        g.extend(self.group_id.to_be_bytes());
        g.extend([0, self.mme_code]);
        encode(
            17,
            C::Reject,
            true,
            vec![
                ie(105, C::Reject, g),
                ie(87, C::Ignore, vec![self.capacity]),
            ],
            SETUP_RESP,
        )
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let fields = decode(bytes, 17, C::Reject, true, SETUP_RESP)?;
        let g = get(&fields, 105)?;
        let c = get(&fields, 87)?;
        if g.len() != 11 || g[..2] != [0, 0] || g[5..7] != [0, 0] || g[9] != 0 || c.len() != 1 {
            return Err(Error::Unsupported);
        }
        Ok(Self {
            plmn: plmn(&g[2..5])?,
            group_id: u16::from_be_bytes([g[7], g[8]]),
            mme_code: g[10],
            capacity: c[0],
        })
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    pub tai_plmn: Plmn,
    pub tac: u16,
    pub cgi_plmn: Plmn,
    pub cell_id: u32,
}
impl Location {
    fn tai(&self) -> Vec<u8> {
        let mut v = vec![0];
        v.extend(self.tai_plmn.encode());
        v.extend(self.tac.to_be_bytes());
        v
    }
    fn ecgi(&self) -> Result<Vec<u8>> {
        if self.cell_id >= 1 << 28 {
            return Err(Error::Limit);
        }
        let mut v = vec![0];
        v.extend(self.cgi_plmn.encode());
        v.extend((self.cell_id << 4).to_be_bytes());
        Ok(v)
    }
    fn decode(t: &[u8], g: &[u8]) -> Result<Self> {
        if t.len() != 6 || t[0] != 0 || g.len() != 8 || g[0] != 0 || g[7] & 15 != 0 {
            return Err(Error::Unsupported);
        }
        Ok(Self {
            tai_plmn: plmn(&t[1..4])?,
            tac: u16::from_be_bytes([t[4], t[5]]),
            cgi_plmn: plmn(&g[1..4])?,
            cell_id: read_u32(&g[4..])? >> 4,
        })
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct InitialUeMessage {
    pub enb_ue_id: u32,
    pub nas: Vec<u8>,
    pub location: Location,
    pub cause: RrcCause,
}
impl InitialUeMessage {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(
            12,
            C::Ignore,
            false,
            vec![
                ie(8, C::Reject, root_id(self.enb_ue_id, 3)?),
                ie(26, C::Reject, nas_encode(&self.nas)?),
                ie(67, C::Reject, self.location.tai()),
                ie(100, C::Ignore, self.location.ecgi()?),
                ie(134, C::Ignore, vec![(self.cause as u8) << 4]),
            ],
            INITIAL,
        )
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let f = decode(bytes, 12, C::Ignore, false, INITIAL)?;
        Ok(Self {
            enb_ue_id: decode_id(get(&f, 8)?, 3)?,
            nas: nas_decode(get(&f, 26)?)?,
            location: Location::decode(get(&f, 67)?, get(&f, 100)?)?,
            cause: RrcCause::decode(get(&f, 134)?)?,
        })
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct UplinkNasTransport {
    pub mme_ue_id: u32,
    pub enb_ue_id: u32,
    pub nas: Vec<u8>,
    pub location: Location,
}
impl UplinkNasTransport {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(
            13,
            C::Ignore,
            false,
            vec![
                ie(0, C::Reject, root_id(self.mme_ue_id, 4)?),
                ie(8, C::Reject, root_id(self.enb_ue_id, 3)?),
                ie(26, C::Reject, nas_encode(&self.nas)?),
                ie(100, C::Ignore, self.location.ecgi()?),
                ie(67, C::Ignore, self.location.tai()),
            ],
            UPLINK,
        )
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let f = decode(bytes, 13, C::Ignore, false, UPLINK)?;
        Ok(Self {
            mme_ue_id: decode_id(get(&f, 0)?, 4)?,
            enb_ue_id: decode_id(get(&f, 8)?, 3)?,
            nas: nas_decode(get(&f, 26)?)?,
            location: Location::decode(get(&f, 67)?, get(&f, 100)?)?,
        })
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct DownlinkNasTransport {
    pub mme_ue_id: u32,
    pub enb_ue_id: u32,
    pub nas: Vec<u8>,
}
impl DownlinkNasTransport {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(
            11,
            C::Ignore,
            false,
            vec![
                ie(0, C::Reject, root_id(self.mme_ue_id, 4)?),
                ie(8, C::Reject, root_id(self.enb_ue_id, 3)?),
                ie(26, C::Reject, nas_encode(&self.nas)?),
            ],
            DOWNLINK,
        )
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let f = decode(bytes, 11, C::Ignore, false, DOWNLINK)?;
        Ok(Self {
            mme_ue_id: decode_id(get(&f, 0)?, 4)?,
            enb_ue_id: decode_id(get(&f, 8)?, 3)?,
            nas: nas_decode(get(&f, 26)?)?,
        })
    }
}

/// TS36.413 UE Capability Info Indication (procedure 22). Capability bytes
/// are bounded opaque RRC data; never interpreted as authorization.
#[derive(Clone, PartialEq, Eq)]
pub struct UeCapabilityInfo {
    pub mme_ue_id: u32,
    pub enb_ue_id: u32,
    pub capability: Vec<u8>,
}
impl UeCapabilityInfo {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let fields = decode(
            bytes,
            22,
            C::Ignore,
            false,
            &[(0, C::Reject), (8, C::Reject), (74, C::Ignore)],
        )?;
        Ok(Self {
            mme_ue_id: decode_id(get(&fields, 0)?, 4)?,
            enb_ue_id: decode_id(get(&fields, 8)?, 3)?,
            capability: nas_decode(get(&fields, 74)?)?,
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(
            22,
            C::Ignore,
            false,
            vec![
                ie(0, C::Reject, root_id(self.mme_ue_id, 4)?),
                ie(8, C::Reject, root_id(self.enb_ue_id, 3)?),
                ie(74, C::Ignore, nas_encode(&self.capability)?),
            ],
            &[(0, C::Reject), (8, C::Reject), (74, C::Ignore)],
        )
    }
}
