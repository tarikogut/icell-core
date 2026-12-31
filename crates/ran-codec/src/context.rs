//! TS 38.413 Rel-15 root NGAP context setup and single IPv4 PDU resource setup.
//! Synthetic lab scope; does not authorize NAS or user-plane context.
use super::*;
pub const INITIAL_CONTEXT_SETUP: u8 = 14;
pub const PDU_SESSION_RESOURCE_SETUP: u8 = 29;
const AMF: u16 = 10;
const RAN: u16 = 85;
const NAS: u16 = 38;
const AMBR: u16 = 110;
const GUAMI: u16 = 28;
const ALLOWED: u16 = 0;
const CAPS: u16 = 119;
const KEY: u16 = 94;
const SETUP_REQ: u16 = 74;
const SETUP_RES: u16 = 75;
const FAILED_RES: u16 = 58;
const MAX_BIT_RATE: u64 = 4_000_000_000_000;
const MAX_NAS: usize = 4094;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guami {
    pub plmn: [u8; 3],
    pub region: u8,
    pub set_id: u16,
    pub pointer: u8,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityCapabilities {
    pub nr_encryption: u16,
    pub nr_integrity: u16,
    pub eutra_encryption: u16,
    pub eutra_integrity: u16,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ambr {
    pub downlink: u64,
    pub uplink: u64,
}
/// Key is caller-derived and intentionally not Debug.
pub struct InitialContextSetupRequest {
    pub amf_ue_id: u64,
    pub ran_ue_id: u32,
    pub guami: Guami,
    pub allowed_sst: u8,
    pub allowed_sd: Option<[u8; 3]>,
    pub security: SecurityCapabilities,
    pub security_key: [u8; 32],
    pub ambr: Option<Ambr>,
    pub nas: Option<Vec<u8>>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextResponse {
    pub amf_ue_id: u64,
    pub ran_ue_id: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tunnel {
    pub ipv4: [u8; 4],
    pub teid: u32,
}
#[derive(Clone, PartialEq, Eq)]
pub struct SessionSetupRequest {
    pub amf_ue_id: u64,
    pub ran_ue_id: u32,
    pub psi: u8,
    pub sst: u8,
    pub sd: Option<[u8; 3]>,
    pub nas: Option<Vec<u8>>,
    pub uplink: Tunnel,
    pub qfi: u8,
    pub five_qi: u8,
    pub arp_priority: u8,
    pub ambr: Option<Ambr>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionSetupResponse {
    pub amf_ue_id: u64,
    pub ran_ue_id: u32,
    pub psi: u8,
    pub downlink: Tunnel,
    pub qfi: u8,
}
struct Bits {
    out: Vec<u8>,
    used: u8,
}
impl Bits {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            used: 0,
        }
    }
    fn put(&mut self, n: u64, count: u8) {
        for i in (0..count).rev() {
            if self.used == 0 {
                self.out.push(0)
            }
            let last = self.out.len() - 1;
            self.out[last] |= (((n >> i) & 1) as u8) << (7 - self.used);
            self.used = (self.used + 1) % 8;
        }
    }
    fn align(&mut self) {
        self.used = 0;
    }
    fn bytes(&mut self, data: &[u8]) {
        self.align();
        self.out.extend(data);
    }
    fn octets(&mut self, data: &[u8]) -> Result<(), Error> {
        if data.is_empty() || data.len() > MAX_NAS {
            return Err(Error::Limit);
        }
        self.align();
        if data.len() < 128 {
            self.out.push(data.len() as u8)
        } else {
            self.out.extend((0x8000 | data.len() as u16).to_be_bytes())
        }
        self.out.extend(data);
        Ok(())
    }
    fn finish(self) -> Vec<u8> {
        self.out
    }
}
struct ReadBits<'a> {
    data: &'a [u8],
    pos: usize,
}
impl<'a> ReadBits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn get(&mut self, count: usize) -> Result<u64, Error> {
        if count > 64 || self.pos + count > self.data.len() * 8 {
            return Err(Error::InvalidAper);
        }
        let mut v = 0;
        for _ in 0..count {
            v = (v << 1) | u64::from((self.data[self.pos / 8] >> (7 - self.pos % 8)) & 1);
            self.pos += 1;
        }
        Ok(v)
    }
    fn zero(&mut self, count: usize) -> Result<(), Error> {
        if self.get(count)? != 0 {
            Err(Error::Unsupported)
        } else {
            Ok(())
        }
    }
    fn align(&mut self) -> Result<(), Error> {
        self.zero((8 - self.pos % 8) % 8)
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        self.align()?;
        let i = self.pos / 8;
        let end = i.checked_add(n).ok_or(Error::Limit)?;
        let v = self.data.get(i..end).ok_or(Error::InvalidAper)?;
        self.pos = end * 8;
        Ok(v)
    }
    fn octets(&mut self) -> Result<&'a [u8], Error> {
        let first = self.bytes(1)?[0];
        let n = if first & 0x80 == 0 {
            first as usize
        } else if first & 0xc0 == 0x80 {
            let n = ((first as usize & 0x3f) << 8) | self.bytes(1)?[0] as usize;
            if n < 128 {
                return Err(Error::InvalidAper);
            }
            n
        } else {
            return Err(Error::Unsupported);
        };
        if n == 0 || n > MAX_NAS {
            return Err(Error::Limit);
        }
        self.bytes(n)
    }
    fn done(&mut self) -> Result<(), Error> {
        self.align()?;
        if self.pos != self.data.len() * 8 {
            Err(Error::InvalidAper)
        } else {
            Ok(())
        }
    }
}
fn id_bytes(v: u64, width: usize) -> Result<Vec<u8>, Error> {
    if v >= (1u64 << (8 * width)) {
        return Err(Error::Limit);
    }
    let data = v.to_be_bytes();
    let pos = data.iter().position(|x| *x != 0).unwrap_or(7);
    let n = 8 - pos;
    let shift = if width == 4 { 6 } else { 5 };
    let mut out = vec![((n - 1) as u8) << shift];
    out.extend(&data[pos..]);
    Ok(out)
}
fn id_read(data: &[u8], width: usize) -> Result<u64, Error> {
    if data.len() < 2 {
        return Err(Error::InvalidAper);
    }
    let v = data[1..].iter().try_fold(0u64, |a, &b| {
        if a > u64::MAX >> 8 {
            Err(Error::Limit)
        } else {
            Ok((a << 8) | u64::from(b))
        }
    })?;
    if id_bytes(v, width)? != data {
        return Err(Error::InvalidAper);
    }
    Ok(v)
}
fn ie(id: u16, criticality: Criticality, value: Vec<u8>) -> Ie {
    Ie {
        id,
        criticality,
        value: value.into(),
    }
}
fn inner(ies: Vec<Ie>) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0];
    bytes.extend(rasn::aper::encode(&Body { ies }).map_err(|_| Error::InvalidAper)?);
    Ok(bytes)
}
fn outer(proc: u8, success: bool, ies: Vec<Ie>) -> Result<Vec<u8>, Error> {
    let message = Message {
        procedure: proc,
        criticality: Criticality::Reject,
        value: inner(ies)?.into(),
    };
    encode_pdu(&if success {
        Pdu::Successful(message)
    } else {
        Pdu::Initiating(message)
    })
}
fn parse_inner(data: &[u8]) -> Result<Vec<Ie>, Error> {
    if data.len() < 3 || data[0] != 0 {
        return Err(Error::Unsupported);
    }
    if u16::from_be_bytes([data[1], data[2]]) > 32 {
        return Err(Error::Limit);
    }
    let body: Body = decode_exact(&data[1..])?;
    Ok(body.ies)
}
fn parse_outer(bytes: &[u8], proc: u8, success: bool) -> Result<Vec<Ie>, Error> {
    let m = match decode_pdu(bytes)? {
        Pdu::Successful(m) if success => m,
        Pdu::Initiating(m) if !success => m,
        _ => return Err(Error::Unsupported),
    };
    if m.procedure != proc || m.criticality != Criticality::Reject {
        return Err(Error::Unsupported);
    }
    parse_inner(&m.value)
}
fn require(ies: &[Ie], spec: &[(u16, Criticality)]) -> Result<(), Error> {
    validate_ies(ies, spec)
}
fn get(ies: &[Ie], id: u16) -> Result<&[u8], Error> {
    ies.iter()
        .find(|i| i.id == id)
        .map(|i| i.value.as_ref())
        .ok_or(Error::Missing(id))
}
fn plmn_valid(plmn: [u8; 3]) -> bool {
    let [a, b, c] = plmn;
    (a & 15) <= 9
        && (a >> 4) <= 9
        && (b & 15) <= 9
        && ((b >> 4) <= 9 || (b >> 4) == 15)
        && (c & 15) <= 9
        && (c >> 4) <= 9
}
fn guami(v: Guami) -> Result<Vec<u8>, Error> {
    if !plmn_valid(v.plmn) || v.set_id > 1023 || v.pointer > 63 {
        return Err(Error::Unsupported);
    }
    let mut out = vec![0];
    out.extend(v.plmn);
    out.push(v.region);
    out.extend(((v.set_id << 6) | u16::from(v.pointer)).to_be_bytes());
    Ok(out)
}
fn slice(w: &mut Bits, sst: u8, sd: Option<[u8; 3]>) -> Result<(), Error> {
    if sst == 0 {
        return Err(Error::Unsupported);
    }
    w.put(0, 1);
    w.put(sd.is_some() as u64, 1);
    w.put(0, 1);
    w.put(sst as u64, 8);
    if let Some(v) = sd {
        w.bytes(&v)
    }
    Ok(())
}
fn allowed(sst: u8, sd: Option<[u8; 3]>) -> Result<Vec<u8>, Error> {
    let mut w = Bits::new();
    w.put(0, 5);
    slice(&mut w, sst, sd)?;
    Ok(w.finish())
}
fn caps(v: SecurityCapabilities) -> Vec<u8> {
    let mut w = Bits::new();
    w.put(0, 2);
    for mask in [
        v.nr_encryption,
        v.nr_integrity,
        v.eutra_encryption,
        v.eutra_integrity,
    ] {
        w.put(0, 1);
        w.put(mask as u64, 16);
    }
    w.finish()
}
fn bit_rate(w: &mut Bits, v: u64) -> Result<(), Error> {
    if v > MAX_BIT_RATE {
        return Err(Error::Limit);
    }
    let data = v.to_be_bytes();
    let pos = data.iter().position(|x| *x != 0).unwrap_or(7);
    w.put(0, 1);
    w.put((7 - pos) as u64, 3);
    w.bytes(&data[pos..]);
    Ok(())
}
fn ambr(v: Ambr) -> Result<Vec<u8>, Error> {
    let mut w = Bits::new();
    w.put(0, 2);
    bit_rate(&mut w, v.downlink)?;
    bit_rate(&mut w, v.uplink)?;
    Ok(w.finish())
}
fn nas(v: &[u8]) -> Result<Vec<u8>, Error> {
    let mut w = Bits::new();
    w.octets(v)?;
    Ok(w.finish())
}
fn ids(amf: u64, ran: u32, c: Criticality) -> Result<Vec<Ie>, Error> {
    Ok(vec![
        ie(AMF, c, id_bytes(amf, 5)?),
        ie(RAN, c, id_bytes(ran as u64, 4)?),
    ])
}
fn resp_ids(ies: &[Ie]) -> Result<ContextResponse, Error> {
    Ok(ContextResponse {
        amf_ue_id: id_read(get(ies, AMF)?, 5)?,
        ran_ue_id: id_read(get(ies, RAN)?, 4)? as u32,
    })
}

pub fn encode_initial_context_setup_request(
    r: &InitialContextSetupRequest,
) -> Result<Vec<u8>, Error> {
    use Criticality::{Ignore, Reject};
    let mut ies = ids(r.amf_ue_id, r.ran_ue_id, Reject)?;
    if let Some(v) = r.ambr {
        ies.push(ie(AMBR, Reject, ambr(v)?))
    }
    ies.push(ie(GUAMI, Reject, guami(r.guami)?));
    ies.push(ie(ALLOWED, Ignore, allowed(r.allowed_sst, r.allowed_sd)?));
    ies.push(ie(CAPS, Reject, caps(r.security)));
    ies.push(ie(KEY, Reject, r.security_key.to_vec()));
    if let Some(v) = &r.nas {
        ies.push(ie(NAS, Ignore, nas(v)?))
    }
    outer(INITIAL_CONTEXT_SETUP, false, ies)
}
pub fn encode_initial_context_setup_response(r: ContextResponse) -> Result<Vec<u8>, Error> {
    outer(
        INITIAL_CONTEXT_SETUP,
        true,
        ids(r.amf_ue_id, r.ran_ue_id, Criticality::Ignore)?,
    )
}
pub fn decode_initial_context_setup_response(bytes: &[u8]) -> Result<ContextResponse, Error> {
    use Criticality::Ignore;
    let ies = parse_outer(bytes, INITIAL_CONTEXT_SETUP, true)?;
    require(&ies, &[(AMF, Ignore), (RAN, Ignore)])?;
    if ies.iter().any(|i| matches!(i.id, 55 | 72)) {
        return Err(Error::Unsupported);
    }
    resp_ids(&ies)
}

fn tunnel(w: &mut Bits, v: Tunnel) -> Result<(), Error> {
    if v.teid == 0 || v.ipv4 == [0; 4] || v.ipv4[0] >= 224 {
        return Err(Error::Unsupported);
    }
    w.put(0, 4); // choice, Tunnel extension/optional, address extension
    w.put(31, 8);
    w.bytes(&v.ipv4);
    w.bytes(&v.teid.to_be_bytes());
    Ok(())
}
fn read_tunnel(r: &mut ReadBits) -> Result<Tunnel, Error> {
    r.zero(4)?;
    if r.get(8)? != 31 {
        return Err(Error::Unsupported);
    }
    let ipv4 = r.bytes(4)?.try_into().map_err(|_| Error::InvalidAper)?;
    let teid = u32::from_be_bytes(r.bytes(4)?.try_into().map_err(|_| Error::InvalidAper)?);
    let v = Tunnel { ipv4, teid };
    let mut w = Bits::new();
    tunnel(&mut w, v)?;
    Ok(v)
}
fn qos_request(qfi: u8, five_qi: u8, arp: u8) -> Result<Vec<u8>, Error> {
    if !(1..=63).contains(&qfi) || five_qi == 0 || !(1..=15).contains(&arp) {
        return Err(Error::Unsupported);
    }
    let mut w = Bits::new();
    w.put(0, 6); // list count = 1
    w.put(0, 3); // root item, no optional
    w.put(0, 1);
    w.put(qfi as u64, 6);
    w.put(0, 5); // QoS parameters root, no optional
    w.put(0, 2); // nonDynamic choice
    w.put(0, 5); // descriptor root, no optional
    w.put(0, 1);
    w.bytes(&[five_qi]);
    w.put(0, 2); // ARP root, no optional
    w.put((arp - 1) as u64, 4);
    w.put(0, 4); // two extensible root enums, both no
    Ok(w.finish())
}
fn transfer_request(r: &SessionSetupRequest) -> Result<Vec<u8>, Error> {
    use Criticality::Reject;
    let mut ies = vec![];
    if let Some(v) = r.ambr {
        ies.push(ie(130, Reject, ambr(v)?));
    }
    let mut w = Bits::new();
    tunnel(&mut w, r.uplink)?;
    ies.extend([
        ie(139, Reject, w.finish()),
        ie(134, Reject, vec![0]),
        ie(136, Reject, qos_request(r.qfi, r.five_qi, r.arp_priority)?),
    ]);
    inner(ies)
}
pub fn encode_pdu_session_resource_setup_request(
    r: &SessionSetupRequest,
) -> Result<Vec<u8>, Error> {
    use Criticality::Reject;
    if !(1..=15).contains(&r.psi) {
        return Err(Error::Unsupported);
    }
    let mut w = Bits::new();
    w.put(0, 8); // single session
    w.put(0, 1);
    w.put(r.nas.is_some() as u64, 1);
    w.put(0, 1);
    w.bytes(&[r.psi]);
    if let Some(v) = &r.nas {
        w.octets(v)?
    }
    slice(&mut w, r.sst, r.sd)?;
    w.octets(&transfer_request(r)?)?;
    let mut ies = ids(r.amf_ue_id, r.ran_ue_id, Reject)?;
    ies.push(ie(SETUP_REQ, Reject, w.finish()));
    outer(PDU_SESSION_RESOURCE_SETUP, false, ies)
}
fn response_transfer(r: &SessionSetupResponse) -> Result<Vec<u8>, Error> {
    if !(1..=63).contains(&r.qfi) {
        return Err(Error::Unsupported);
    }
    let mut w = Bits::new();
    w.put(0, 7);
    tunnel(&mut w, r.downlink)?;
    w.put(0, 10);
    w.put(r.qfi as u64, 6);
    Ok(w.finish())
}
pub fn encode_pdu_session_resource_setup_response(
    r: &SessionSetupResponse,
) -> Result<Vec<u8>, Error> {
    use Criticality::Ignore;
    if !(1..=15).contains(&r.psi) {
        return Err(Error::Unsupported);
    }
    let mut w = Bits::new();
    w.put(0, 10);
    w.bytes(&[r.psi]);
    w.octets(&response_transfer(r)?)?;
    let mut ies = ids(r.amf_ue_id, r.ran_ue_id, Ignore)?;
    ies.push(ie(SETUP_RES, Ignore, w.finish()));
    outer(PDU_SESSION_RESOURCE_SETUP, true, ies)
}
pub fn decode_pdu_session_resource_setup_response(
    bytes: &[u8],
) -> Result<SessionSetupResponse, Error> {
    use Criticality::Ignore;
    let ies = parse_outer(bytes, PDU_SESSION_RESOURCE_SETUP, true)?;
    require(&ies, &[(AMF, Ignore), (RAN, Ignore), (SETUP_RES, Ignore)])?;
    if ies.iter().any(|i| i.id == FAILED_RES) {
        return Err(Error::Unsupported);
    }
    let ids = resp_ids(&ies)?;
    let mut list = ReadBits::new(get(&ies, SETUP_RES)?);
    list.zero(10)?;
    let psi = list.bytes(1)?[0];
    if !(1..=15).contains(&psi) {
        return Err(Error::Unsupported);
    }
    let content = list.octets()?;
    list.done()?;
    let mut r = ReadBits::new(content);
    r.zero(7)?;
    let downlink = read_tunnel(&mut r)?;
    r.zero(10)?;
    let qfi = r.get(6)? as u8;
    if qfi == 0 {
        return Err(Error::Unsupported);
    }
    r.done()?;
    Ok(SessionSetupResponse {
        amf_ue_id: ids.amf_ue_id,
        ran_ue_id: ids.ran_ue_id,
        psi,
        downlink,
        qfi,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> {
        s.trim()
            .as_bytes()
            .chunks_exact(2)
            .map(|v| u8::from_str_radix(std::str::from_utf8(v).unwrap(), 16).unwrap())
            .collect()
    }
    const IDS: ContextResponse = ContextResponse {
        amf_ue_id: 0x0102030405,
        ran_ue_id: 0x01020304,
    };
    const AMBR_FIX: Ambr = Ambr {
        downlink: 100000000,
        uplink: 50000000,
    };
    #[test]
    fn initial_context_fixtures() {
        let req = InitialContextSetupRequest {
            amf_ue_id: IDS.amf_ue_id,
            ran_ue_id: IDS.ran_ue_id,
            guami: Guami {
                plmn: [0x99, 0xf9, 0x07],
                region: 1,
                set_id: 1,
                pointer: 1,
            },
            allowed_sst: 1,
            allowed_sd: Some([1, 2, 3]),
            security: SecurityCapabilities {
                nr_encryption: 0x6000,
                nr_integrity: 0x2000,
                eutra_encryption: 0,
                eutra_integrity: 0,
            },
            security_key: std::array::from_fn(|i| i as u8),
            ambr: Some(AMBR_FIX),
            nas: Some(vec![0x7e, 0, 0x42]),
        };
        assert_eq!(
            encode_initial_context_setup_request(&req).unwrap(),
            hex(include_str!("../fixtures/context-request.hex"))
        );
        let res = hex(include_str!("../fixtures/context-response.hex"));
        assert_eq!(encode_initial_context_setup_response(IDS).unwrap(), res);
        assert_eq!(decode_initial_context_setup_response(&res).unwrap(), IDS);
        for i in 0..res.len() {
            assert!(decode_initial_context_setup_response(&res[..i]).is_err())
        }
    }
    #[test]
    fn setup_resource_fixtures() {
        let req = SessionSetupRequest {
            amf_ue_id: IDS.amf_ue_id,
            ran_ue_id: IDS.ran_ue_id,
            psi: 1,
            sst: 1,
            sd: Some([1, 2, 3]),
            nas: Some(vec![0x7e, 0, 0x42]),
            uplink: Tunnel {
                ipv4: [127, 0, 0, 1],
                teid: 0x10203040,
            },
            qfi: 9,
            five_qi: 9,
            arp_priority: 8,
            ambr: Some(AMBR_FIX),
        };
        assert_eq!(
            qos_request(9, 9, 8).unwrap(),
            hex(include_str!("../fixtures/session-transfer-ie-136.hex"))
        );
        assert_eq!(
            encode_pdu_session_resource_setup_request(&req).unwrap(),
            hex(include_str!("../fixtures/session-request.hex"))
        );
        let res = SessionSetupResponse {
            amf_ue_id: IDS.amf_ue_id,
            ran_ue_id: IDS.ran_ue_id,
            psi: 1,
            downlink: Tunnel {
                ipv4: [127, 0, 0, 2],
                teid: 0x50607080,
            },
            qfi: 9,
        };
        let wire = hex(include_str!("../fixtures/session-response.hex"));
        assert_eq!(
            encode_pdu_session_resource_setup_response(&res).unwrap(),
            wire
        );
        assert_eq!(
            decode_pdu_session_resource_setup_response(&wire).unwrap(),
            res
        );
        for i in 0..wire.len() {
            assert!(decode_pdu_session_resource_setup_response(&wire[..i]).is_err())
        }
    }
}
