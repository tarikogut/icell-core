#![forbid(unsafe_code)]
//! Narrow TS 29.274 Release 8 GTPv2-C IPv4 codec, no deployed network.
use icell_identity::Plmn;
pub mod s11;
pub mod transport;
pub const MAX_PACKET: usize = 4096;
const MAX_IES: usize = 32;
const MAX_GROUP_IES: usize = 16;
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Truncated,
    Length,
    TooLarge,
    Header,
    MessageType,
    Instance,
    UnsupportedIe(u8),
    InvalidIe(u8),
    DuplicateIe,
    MissingIe(u8, u8),
    Profile,
    Correlation,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    CreateSessionRequest = 32,
    CreateSessionResponse = 33,
    ModifyBearerRequest = 34,
    ModifyBearerResponse = 35,
    DeleteSessionRequest = 36,
    DeleteSessionResponse = 37,
}
impl MessageType {
    fn parse(v: u8) -> Result<Self> {
        match v {
            32 => Ok(Self::CreateSessionRequest),
            33 => Ok(Self::CreateSessionResponse),
            34 => Ok(Self::ModifyBearerRequest),
            35 => Ok(Self::ModifyBearerResponse),
            36 => Ok(Self::DeleteSessionRequest),
            37 => Ok(Self::DeleteSessionResponse),
            _ => Err(Error::MessageType),
        }
    }
    pub fn response(self) -> Option<Self> {
        match self {
            Self::CreateSessionRequest => Some(Self::CreateSessionResponse),
            Self::ModifyBearerRequest => Some(Self::ModifyBearerResponse),
            Self::DeleteSessionRequest => Some(Self::DeleteSessionResponse),
            _ => None,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fteid {
    pub interface_type: u8,
    pub teid: u32,
    pub ipv4: [u8; 4],
}
#[derive(Clone, PartialEq, Eq)]
pub struct Ie {
    pub kind: u8,
    pub instance: u8,
    pub value: Vec<u8>,
}
impl std::fmt::Debug for Ie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ie")
            .field("kind", &self.kind)
            .field("instance", &self.instance)
            .field("length", &self.value.len())
            .finish()
    }
}
fn read_u32(s: &[u8]) -> u32 {
    u32::from_be_bytes([s[0], s[1], s[2], s[3]])
}
fn label_ok(s: &[u8]) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s[0].is_ascii_alphanumeric()
        && s[s.len() - 1].is_ascii_alphanumeric()
        && s.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}
fn decode_apn(mut data: &[u8]) -> Result<String> {
    if data.is_empty() || data.len() > 100 {
        return Err(Error::InvalidIe(71));
    }
    let mut labels = Vec::new();
    while !data.is_empty() {
        let len = data[0] as usize;
        if len + 1 > data.len() {
            return Err(Error::Truncated);
        }
        let label = &data[1..len + 1];
        if !label_ok(label) {
            return Err(Error::InvalidIe(71));
        }
        labels.push(std::str::from_utf8(label).map_err(|_| Error::InvalidIe(71))?);
        data = &data[len + 1..];
    }
    Ok(labels.join("."))
}
fn full_apn(s: &str) -> bool {
    let l = s.split('.').collect::<Vec<_>>();
    if l.len() < 4 {
        return false;
    }
    let mnc = l[l.len() - 3];
    let mcc = l[l.len() - 2];
    l[l.len() - 1].eq_ignore_ascii_case("gprs")
        && mnc.len() == 6
        && mnc[..3].eq_ignore_ascii_case("mnc")
        && mnc[3..].bytes().all(|b| b.is_ascii_digit())
        && mcc.len() == 6
        && mcc[..3].eq_ignore_ascii_case("mcc")
        && mcc[3..].bytes().all(|b| b.is_ascii_digit())
}
fn decode_imsi(data: &[u8]) -> Result<String> {
    if data.is_empty() || data.len() > 8 {
        return Err(Error::InvalidIe(1));
    }
    let mut s = String::new();
    for (i, b) in data.iter().enumerate() {
        let lo = b & 15;
        let hi = b >> 4;
        if lo > 9 {
            return Err(Error::InvalidIe(1));
        }
        s.push(char::from(b'0' + lo));
        if hi < 10 {
            s.push(char::from(b'0' + hi));
        } else if !(hi == 15 && i + 1 == data.len()) {
            return Err(Error::InvalidIe(1));
        }
    }
    if !(6..=15).contains(&s.len()) {
        return Err(Error::InvalidIe(1));
    }
    Ok(s)
}
fn decode_fteid(data: &[u8]) -> Result<Fteid> {
    if data.len() != 9 || data[0] & 0xe0 != 0x80 || !matches!(data[0] & 31, 0 | 1 | 4..=7 | 10 | 11)
    {
        return Err(Error::InvalidIe(87));
    }
    let f = Fteid {
        interface_type: data[0] & 31,
        teid: read_u32(&data[1..5]),
        ipv4: [data[5], data[6], data[7], data[8]],
    };
    if (f.teid == 0 && f.interface_type != 7) || f.ipv4 == [0; 4] {
        return Err(Error::InvalidIe(87));
    }
    Ok(f)
}
fn valid_cause(v: u8) -> bool {
    matches!(v,2..=7|16..=19|64..=70|72..=77)
}
fn plmn_valid(bytes: &[u8]) -> bool {
    bytes.len() == 3 && Plmn::decode([bytes[0], bytes[1], bytes[2]]).is_ok()
}
fn validate_ie(ie: &Ie, depth: usize) -> Result<()> {
    if ie.instance > 15 {
        return Err(Error::Instance);
    }
    let d = &ie.value;
    if d.len() > MAX_PACKET {
        return Err(Error::TooLarge);
    }
    let valid = match ie.kind {
        1 => {
            decode_imsi(d)?;
            true
        }
        2 => {
            (d.len() == 2 && valid_cause(d[0]) && !matches!(d[0], 69 | 70) && d[1] <= 1)
                || (d.len() == 6
                    && matches!(d[0], 69 | 70)
                    && d[1] <= 1
                    && d[3] == 0
                    && d[4] == 0
                    && d[5] <= 15)
        }
        3 => d.len() == 1,
        71 => {
            decode_apn(d)?;
            true
        }
        72 => d.len() == 8,
        73 => d.len() == 1 && (5..=15).contains(&d[0]),
        77 => d.as_slice() == [8, 0],
        79 => d.len() == 5 && d[0] == 1,
        80 => {
            d.len() == 22
                && d[0] & 0x82 == 0
                && (1..=15).contains(&((d[0] >> 2) & 15))
                && matches!(d[1], 5..=9)
                && d[2..].iter().all(|x| *x == 0)
        }
        82 => d.as_slice() == [6],
        83 => plmn_valid(d),
        86 => {
            d.len() == 13
                && d[0] == 0x18
                && plmn_valid(&d[1..4])
                && plmn_valid(&d[6..9])
                && d[9] & 0xf0 == 0
        }
        87 => {
            decode_fteid(d)?;
            true
        }
        93 => {
            if depth != 0 {
                return Err(Error::Profile);
            }
            let children = decode_ies(d, 1)?;
            !children.is_empty()
        }
        94 => d.len() == 4,
        99 => d.as_slice() == [1],
        127 => d.len() == 1 && d[0] <= 4,
        128 => d.len() == 1 && d[0] <= 2,
        other => return Err(Error::UnsupportedIe(other)),
    };
    if !valid {
        return Err(Error::InvalidIe(ie.kind));
    }
    Ok(())
}
fn encode_ies(ies: &[Ie], depth: usize) -> Result<Vec<u8>> {
    if ies.len() > if depth == 0 { MAX_IES } else { MAX_GROUP_IES } {
        return Err(Error::TooLarge);
    }
    let mut bytes = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for ie in ies {
        validate_ie(ie, depth)?;
        if !seen.insert((ie.kind, ie.instance)) {
            return Err(Error::DuplicateIe);
        }
        if bytes.len() + 4 + ie.value.len() > MAX_PACKET {
            return Err(Error::TooLarge);
        }
        bytes.push(ie.kind);
        bytes.extend((ie.value.len() as u16).to_be_bytes());
        bytes.push(ie.instance);
        bytes.extend_from_slice(&ie.value);
    }
    Ok(bytes)
}
fn decode_ies(mut bytes: &[u8], depth: usize) -> Result<Vec<Ie>> {
    if bytes.len() > MAX_PACKET {
        return Err(Error::TooLarge);
    }
    let mut ies = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return Err(Error::Truncated);
        }
        let len = u16::from_be_bytes([bytes[1], bytes[2]]) as usize;
        if bytes.len() < 4 + len {
            return Err(Error::Truncated);
        }
        if ies.len() >= if depth == 0 { MAX_IES } else { MAX_GROUP_IES } {
            return Err(Error::TooLarge);
        }
        let ie = Ie {
            kind: bytes[0],
            instance: bytes[3],
            value: bytes[4..4 + len].to_vec(),
        };
        validate_ie(&ie, depth)?;
        if !seen.insert((ie.kind, ie.instance)) {
            return Err(Error::DuplicateIe);
        }
        ies.push(ie);
        bytes = &bytes[4 + len..];
    }
    Ok(ies)
}
impl Ie {
    fn new(kind: u8, instance: u8, value: Vec<u8>) -> Result<Self> {
        let ie = Self {
            kind,
            instance,
            value,
        };
        validate_ie(&ie, 0)?;
        Ok(ie)
    }
    pub fn imsi(s: &str) -> Result<Self> {
        if !(6..=15).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidIe(1));
        }
        let data = s
            .as_bytes()
            .chunks(2)
            .map(|p| (p[0] - b'0') | (p.get(1).map_or(15, |b| b - b'0') << 4))
            .collect();
        Self::new(1, 0, data)
    }
    pub fn apn(s: &str) -> Result<Self> {
        let mut data = vec![];
        for l in s.split('.') {
            if !label_ok(l.as_bytes()) {
                return Err(Error::InvalidIe(71));
            }
            data.push(l.len() as u8);
            data.extend_from_slice(l.as_bytes());
            if data.len() > 100 {
                return Err(Error::InvalidIe(71));
            }
        }
        Self::new(71, 0, data)
    }
    pub fn fteid(instance: u8, f: Fteid) -> Result<Self> {
        if !matches!(f.interface_type, 0 | 1 | 4..=7 | 10 | 11) {
            return Err(Error::InvalidIe(87));
        }
        let mut b = vec![0x80 | f.interface_type];
        b.extend(f.teid.to_be_bytes());
        b.extend(f.ipv4);
        Self::new(87, instance, b)
    }
    pub fn ebi(v: u8) -> Result<Self> {
        Self::new(73, 0, vec![v])
    }
    pub fn cause(v: u8) -> Result<Self> {
        Self::new(2, 0, vec![v, 0])
    }
    /// Mandatory IE incorrect/missing includes the offending IE type and instance.
    pub fn offending_cause(v: u8, kind: u8, instance: u8) -> Result<Self> {
        if !matches!(v, 69 | 70) || kind == 0 || instance > 15 {
            return Err(Error::InvalidIe(2));
        }
        Self::new(2, 0, vec![v, 0, kind, 0, 0, instance])
    }
    pub fn paa_ipv4(v: [u8; 4]) -> Result<Self> {
        let mut b = vec![1];
        b.extend(v);
        Self::new(79, 0, b)
    }
    pub fn bearer(children: Vec<Ie>) -> Result<Self> {
        Self::new(93, 0, encode_ies(&children, 1)?)
    }
    pub fn rat_eutran() -> Result<Self> {
        Self::new(82, 0, vec![6])
    }
    pub fn serving_network(plmn: &Plmn) -> Result<Self> {
        Self::new(83, 0, plmn.encode().to_vec())
    }
    pub fn uli_tai_ecgi(plmn: &Plmn, tac: u16, eci: u32) -> Result<Self> {
        if eci > 0x0fff_ffff {
            return Err(Error::InvalidIe(86));
        }
        let mut b = vec![0x18];
        b.extend(plmn.encode());
        b.extend(tac.to_be_bytes());
        b.extend(plmn.encode());
        b.extend(eci.to_be_bytes());
        Self::new(86, 0, b)
    }
    pub fn selection_mode(v: u8) -> Result<Self> {
        Self::new(128, 0, vec![v])
    }
    pub fn pdn_ipv4() -> Result<Self> {
        Self::new(99, 0, vec![1])
    }
    pub fn apn_restriction(v: u8) -> Result<Self> {
        Self::new(127, 0, vec![v])
    }
    pub fn ambr(uplink: u32, downlink: u32) -> Result<Self> {
        let mut b = uplink.to_be_bytes().to_vec();
        b.extend(downlink.to_be_bytes());
        Self::new(72, 0, b)
    }
    pub fn bearer_qos_non_gbr(priority: u8, qci: u8) -> Result<Self> {
        if !(1..=15).contains(&priority) {
            return Err(Error::InvalidIe(80));
        }
        let mut b = vec![priority << 2, qci];
        b.extend([0; 20]);
        Self::new(80, 0, b)
    }
    pub fn charging_id(v: u32) -> Result<Self> {
        Self::new(94, 0, v.to_be_bytes().to_vec())
    }
    pub fn recovery(v: u8) -> Result<Self> {
        Self::new(3, 0, vec![v])
    }
    fn expect(&self, kind: u8) -> Result<()> {
        if self.kind != kind {
            return Err(Error::InvalidIe(self.kind));
        }
        validate_ie(self, 0)
    }
    pub fn as_fteid(&self) -> Result<Fteid> {
        self.expect(87)?;
        decode_fteid(&self.value)
    }
    pub fn as_ebi(&self) -> Result<u8> {
        self.expect(73)?;
        Ok(self.value[0])
    }
    pub fn as_cause(&self) -> Result<u8> {
        self.expect(2)?;
        Ok(self.value[0])
    }
    pub fn as_paa_ipv4(&self) -> Result<[u8; 4]> {
        self.expect(79)?;
        Ok([self.value[1], self.value[2], self.value[3], self.value[4]])
    }
    pub fn as_imsi(&self) -> Result<String> {
        self.expect(1)?;
        decode_imsi(&self.value)
    }
    pub fn as_apn(&self) -> Result<String> {
        self.expect(71)?;
        decode_apn(&self.value)
    }
    pub fn children(&self) -> Result<Vec<Ie>> {
        self.expect(93)?;
        decode_ies(&self.value, 1)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub message_type: MessageType,
    pub teid: u32,
    pub sequence: u32,
    pub ies: Vec<Ie>,
}
fn get(ies: &[Ie], kind: u8, instance: u8) -> Result<&Ie> {
    ies.iter()
        .find(|i| i.kind == kind && i.instance == instance)
        .ok_or(Error::MissingIe(kind, instance))
}
fn require(ies: &[Ie], fields: &[(u8, u8)]) -> Result<()> {
    for (k, i) in fields {
        get(ies, *k, *i)?;
    }
    Ok(())
}
fn allow(ies: &[Ie], fields: &[(u8, u8)]) -> Result<()> {
    if ies.iter().any(|i| !fields.contains(&(i.kind, i.instance))) {
        return Err(Error::Profile);
    }
    Ok(())
}
fn endpoint(ie: &Ie, interface: u8) -> Result<Fteid> {
    let f = ie.as_fteid()?;
    if f.interface_type != interface || f.teid == 0 {
        return Err(Error::Profile);
    }
    Ok(f)
}
impl Packet {
    pub fn ie(&self, kind: u8, instance: u8) -> Option<&Ie> {
        self.ies
            .iter()
            .find(|i| i.kind == kind && i.instance == instance)
    }
    fn header_ok(&self) -> Result<()> {
        if self.sequence > 0xff_ffff {
            return Err(Error::Header);
        }
        if self.message_type == MessageType::CreateSessionRequest {
            if self.teid != 0 {
                return Err(Error::Profile);
            }
        } else if self.teid == 0 {
            return Err(Error::Profile);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.header_ok()?;
        let ies = encode_ies(&self.ies, 0)?;
        if ies.len() + 12 > MAX_PACKET {
            return Err(Error::TooLarge);
        }
        let mut b = vec![0x48, self.message_type as u8];
        b.extend(((ies.len() + 8) as u16).to_be_bytes());
        b.extend(self.teid.to_be_bytes());
        b.extend(&self.sequence.to_be_bytes()[1..]);
        b.push(0);
        b.extend(ies);
        Ok(b)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PACKET {
            return Err(Error::TooLarge);
        }
        if bytes.len() < 12 {
            return Err(Error::Truncated);
        }
        if bytes[0] != 0x48 || bytes[11] != 0 {
            return Err(Error::Header);
        }
        if u16::from_be_bytes([bytes[2], bytes[3]]) as usize + 4 != bytes.len() {
            return Err(Error::Length);
        }
        let p = Self {
            message_type: MessageType::parse(bytes[1])?,
            teid: read_u32(&bytes[4..8]),
            sequence: read_u32(&[0, bytes[8], bytes[9], bytes[10]]),
            ies: decode_ies(&bytes[12..], 0)?,
        };
        p.header_ok()?;
        Ok(p)
    }
    /// Strict one-bearer lab profile; not full conditional IE validation for
    /// mobility, inter-RAT, restoration, interworking or partner peers.
    pub fn validate_s8(&self) -> Result<()> {
        self.encode()?;
        let i = &self.ies;
        match self.message_type {
            MessageType::CreateSessionRequest => {
                let fields = [
                    (1, 0),
                    (71, 0),
                    (72, 0),
                    (79, 0),
                    (82, 0),
                    (83, 0),
                    (86, 0),
                    (87, 0),
                    (93, 0),
                    (99, 0),
                    (127, 0),
                    (128, 0),
                ];
                require(i, &fields)?;
                let mut a = fields.to_vec();
                a.push((3, 0));
                allow(i, &a)?;
                if !full_apn(&get(i, 71, 0)?.as_apn()?) || get(i, 128, 0)?.value != [0] {
                    return Err(Error::Profile);
                }
                endpoint(get(i, 87, 0)?, 6)?;
                let g = get(i, 93, 0)?.children()?;
                require(&g, &[(73, 0), (87, 2), (80, 0)])?;
                allow(&g, &[(73, 0), (87, 2), (80, 0)])?;
                endpoint(get(&g, 87, 2)?, 4)?;
            }
            MessageType::CreateSessionResponse => {
                let cause = get(i, 2, 0)?.as_cause()?;
                if cause == 16 {
                    require(i, &[(2, 0), (87, 1), (79, 0), (127, 0), (93, 0)])?;
                    allow(
                        i,
                        &[(2, 0), (87, 1), (79, 0), (127, 0), (93, 0), (72, 0), (3, 0)],
                    )?;
                    endpoint(get(i, 87, 1)?, 7)?;
                    let g = get(i, 93, 0)?.children()?;
                    require(&g, &[(73, 0), (2, 0), (87, 2), (94, 0)])?;
                    allow(&g, &[(73, 0), (2, 0), (87, 2), (94, 0), (80, 0)])?;
                    if get(&g, 2, 0)?.as_cause()? != 16 {
                        return Err(Error::Profile);
                    }
                    endpoint(get(&g, 87, 2)?, 5)?;
                } else if cause >= 64 {
                    allow(i, &[(2, 0), (3, 0)])?;
                } else {
                    return Err(Error::Profile);
                }
            }
            MessageType::ModifyBearerRequest => {
                require(i, &[(87, 0), (93, 0)])?;
                allow(
                    i,
                    &[(87, 0), (93, 0), (83, 0), (82, 0), (86, 0), (3, 0), (72, 0)],
                )?;
                endpoint(get(i, 87, 0)?, 6)?;
                let g = get(i, 93, 0)?.children()?;
                require(&g, &[(73, 0), (87, 1)])?;
                allow(&g, &[(73, 0), (87, 1)])?;
                endpoint(get(&g, 87, 1)?, 4)?;
            }
            MessageType::ModifyBearerResponse => {
                let cause = get(i, 2, 0)?.as_cause()?;
                if cause == 16 {
                    require(i, &[(2, 0), (93, 0)])?;
                    allow(i, &[(2, 0), (93, 0), (3, 0), (72, 0), (127, 0)])?;
                    let g = get(i, 93, 0)?.children()?;
                    require(&g, &[(73, 0), (2, 0)])?;
                    allow(&g, &[(73, 0), (2, 0), (94, 0)])?;
                    if get(&g, 2, 0)?.as_cause()? != 16 {
                        return Err(Error::Profile);
                    }
                } else if cause >= 64 {
                    allow(i, &[(2, 0), (3, 0)])?;
                } else {
                    return Err(Error::Profile);
                }
            }
            MessageType::DeleteSessionRequest => {
                require(i, &[(73, 0)])?;
                allow(i, &[(73, 0), (86, 0), (3, 0)])?;
            }
            MessageType::DeleteSessionResponse => {
                let c = get(i, 2, 0)?.as_cause()?;
                if c != 16 && c < 64 {
                    return Err(Error::Profile);
                }
                allow(i, &[(2, 0), (3, 0)])?;
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EstablishedS8 {
    pub ebi: u8,
    pub paa: [u8; 4],
    pub sgw_user: Fteid,
    pub pgw_user: Fteid,
    pub sgw_control: Fteid,
    pub pgw_control: Fteid,
}
impl EstablishedS8 {
    pub fn from_exchange(req: &Packet, resp: &Packet) -> Result<Self> {
        req.validate_s8()?;
        resp.validate_s8()?;
        if req.message_type != MessageType::CreateSessionRequest
            || resp.message_type != MessageType::CreateSessionResponse
            || req.sequence != resp.sequence
            || get(&resp.ies, 2, 0)?.as_cause()? != 16
        {
            return Err(Error::Correlation);
        }
        let sg = endpoint(get(&req.ies, 87, 0)?, 6)?;
        if resp.teid != sg.teid {
            return Err(Error::Correlation);
        }
        let pg = endpoint(get(&resp.ies, 87, 1)?, 7)?;
        let rg = get(&req.ies, 93, 0)?.children()?;
        let sgp = get(&resp.ies, 93, 0)?.children()?;
        let e = get(&rg, 73, 0)?.as_ebi()?;
        if e != get(&sgp, 73, 0)?.as_ebi()? {
            return Err(Error::Correlation);
        }
        let paa = get(&resp.ies, 79, 0)?.as_paa_ipv4()?;
        if paa == [0; 4] {
            return Err(Error::Profile);
        }
        Ok(Self {
            ebi: e,
            paa,
            sgw_user: endpoint(get(&rg, 87, 2)?, 4)?,
            pgw_user: endpoint(get(&sgp, 87, 2)?, 5)?,
            sgw_control: sg,
            pgw_control: pg,
        })
    }
}
