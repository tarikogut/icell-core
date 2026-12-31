//! TS 36.413 Rel10 Initial Context Setup with one non-GBR IPv4 E-RAB.
//! No actual UE context or security key derivation at this layer.
use super::*;
pub const INITIAL_CONTEXT_SETUP: u8 = 9;
const MME: u16 = 0;
const ENB: u16 = 8;
const AMBR: u16 = 66;
const ERAB_REQ: u16 = 24;
const ERAB_REQ_ITEM: u16 = 52;
const ERAB_RES: u16 = 51;
const ERAB_RES_ITEM: u16 = 50;
const ERAB_FAILED: u16 = 48;
const CAPS: u16 = 107;
const KEY: u16 = 73;
#[derive(Clone, PartialEq, Eq)]
pub struct ErabSetup {
    pub ebi: u8,
    pub qci: u8,
    pub arp_priority: u8,
    pub uplink_ipv4: [u8; 4],
    pub uplink_teid: u32,
    pub nas: Option<Vec<u8>>,
}
pub struct InitialContextSetupRequest {
    pub mme_ue_id: u32,
    pub enb_ue_id: u32,
    pub ambr_downlink: u64,
    pub ambr_uplink: u64,
    pub security_encryption: u16,
    pub security_integrity: u16,
    pub security_key: [u8; 32],
    pub bearer: ErabSetup,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextResponse {
    pub mme_ue_id: u32,
    pub enb_ue_id: u32,
    pub ebi: u8,
    pub downlink_ipv4: [u8; 4],
    pub downlink_teid: u32,
}
struct Bits {
    data: Vec<u8>,
    used: u8,
}
impl Bits {
    fn new() -> Self {
        Self {
            data: vec![],
            used: 0,
        }
    }
    fn put(&mut self, v: u64, n: u8) {
        for i in (0..n).rev() {
            if self.used == 0 {
                self.data.push(0)
            }
            let last = self.data.len() - 1;
            self.data[last] |= (((v >> i) & 1) as u8) << (7 - self.used);
            self.used = (self.used + 1) % 8;
        }
    }
    fn bytes(&mut self, v: &[u8]) {
        self.used = 0;
        self.data.extend(v)
    }
}
fn id(v: u32, width: usize) -> Result<Vec<u8>, Error> {
    if u64::from(v) >= (1u64 << (width * 8)) {
        return Err(Error::Limit);
    }
    let raw = v.to_be_bytes();
    let pos = raw.iter().position(|x| *x != 0).unwrap_or(3);
    let mut out = vec![((3 - pos) as u8) << 6];
    out.extend(&raw[pos..]);
    Ok(out)
}
fn decode_id(data: &[u8], width: usize) -> Result<u32, Error> {
    if data.len() < 2 || data.len() > width + 1 {
        return Err(Error::InvalidAper);
    }
    let n = data[1..].iter().fold(0u32, |v, b| (v << 8) | u32::from(*b));
    if id(n, width)? != data {
        return Err(Error::InvalidAper);
    }
    Ok(n)
}
fn ie(id: u16, criticality: Criticality, value: Vec<u8>) -> Ie {
    Ie {
        id,
        criticality,
        value: value.into(),
    }
}
fn ids(mme: u32, enb: u32, c: Criticality) -> Result<Vec<Ie>, Error> {
    Ok(vec![ie(MME, c, id(mme, 4)?), ie(ENB, c, id(enb, 3)?)])
}
fn bitrate(w: &mut Bits, v: u64) -> Result<(), Error> {
    if v > 10_000_000_000 {
        return Err(Error::Limit);
    }
    let b = v.to_be_bytes();
    let pos = b.iter().position(|x| *x != 0).unwrap_or(7);
    w.put((7 - pos) as u64, 3);
    w.bytes(&b[pos..]);
    Ok(())
}
fn ambr(down: u64, up: u64) -> Result<Vec<u8>, Error> {
    let mut w = Bits::new();
    w.put(0, 2);
    bitrate(&mut w, down)?;
    bitrate(&mut w, up)?;
    Ok(w.data)
}
fn caps(enc: u16, int: u16) -> Vec<u8> {
    let mut w = Bits::new();
    w.put(0, 3);
    w.put(enc as u64, 16);
    w.put(0, 1);
    w.put(int as u64, 16);
    w.data
}
fn valid_tunnel(ebi: u8, ip: [u8; 4], teid: u32) -> Result<(), Error> {
    if !(5..=15).contains(&ebi) || ip == [0; 4] || ip[0] >= 224 || teid == 0 {
        return Err(Error::Unsupported);
    }
    Ok(())
}
fn single_item(id: u16, c: Criticality, value: Vec<u8>) -> Result<Vec<u8>, Error> {
    // SEQUENCE OF SIZE(1..256), single open IE.
    let mut out = vec![0];
    out.extend(rasn::aper::encode(&ie(id, c, value)).map_err(|_| Error::InvalidAper)?);
    Ok(out)
}
fn read_single(data: &[u8], id: u16, c: Criticality) -> Result<Vec<u8>, Error> {
    if data.first() != Some(&0) {
        return Err(Error::Unsupported);
    }
    let v: Ie = decode_exact(&data[1..])?;
    if v.id != id || v.criticality != c {
        return Err(Error::Unsupported);
    }
    Ok(v.value.to_vec())
}
fn erab_req(b: &ErabSetup) -> Result<Vec<u8>, Error> {
    valid_tunnel(b.ebi, b.uplink_ipv4, b.uplink_teid)?;
    if b.qci == 0 || !(1..=15).contains(&b.arp_priority) {
        return Err(Error::Unsupported);
    }
    let mut w = Bits::new();
    w.put(0, 1);
    w.put(b.nas.is_some() as u64, 1);
    w.put(0, 2);
    w.put(b.ebi as u64, 4);
    w.put(0, 3);
    w.bytes(&[b.qci]); // non-GBR E-RAB level QoS
    w.put(0, 2);
    w.put(b.arp_priority as u64, 4);
    w.put(0, 2); // root ARP, both no
    w.put(0, 1);
    w.put(31, 8);
    w.bytes(&b.uplink_ipv4);
    w.bytes(&b.uplink_teid.to_be_bytes());
    if let Some(nas) = &b.nas {
        if nas.is_empty() || nas.len() > 4094 {
            return Err(Error::Limit);
        }
        w.bytes(
            &rasn::aper::encode(&OctetString::from(nas.clone())).map_err(|_| Error::InvalidAper)?,
        );
    }
    single_item(ERAB_REQ_ITEM, Criticality::Reject, w.data)
}
fn erab_res(r: ContextResponse) -> Result<Vec<u8>, Error> {
    valid_tunnel(r.ebi, r.downlink_ipv4, r.downlink_teid)?;
    let mut val = vec![r.ebi << 1, 31];
    val.extend(r.downlink_ipv4);
    val.extend(r.downlink_teid.to_be_bytes());
    single_item(ERAB_RES_ITEM, Criticality::Ignore, val)
}
fn outer(success: bool, ies: Vec<Ie>) -> Result<Vec<u8>, Error> {
    let mut value = vec![0];
    value.extend(rasn::aper::encode(&Body { ies }).map_err(|_| Error::InvalidAper)?);
    let m = Message {
        procedure: INITIAL_CONTEXT_SETUP,
        criticality: Criticality::Reject,
        value: value.into(),
    };
    encode_pdu(&if success {
        Pdu::Successful(m)
    } else {
        Pdu::Initiating(m)
    })
}
pub fn encode_initial_context_setup_request(
    r: &InitialContextSetupRequest,
) -> Result<Vec<u8>, Error> {
    use Criticality::Reject;
    let mut ies = ids(r.mme_ue_id, r.enb_ue_id, Reject)?;
    ies.push(ie(AMBR, Reject, ambr(r.ambr_downlink, r.ambr_uplink)?));
    ies.push(ie(ERAB_REQ, Reject, erab_req(&r.bearer)?));
    ies.push(ie(
        CAPS,
        Reject,
        caps(r.security_encryption, r.security_integrity),
    ));
    ies.push(ie(KEY, Reject, r.security_key.to_vec()));
    outer(false, ies)
}
/// Strict inverse of the single IPv4 E-RAB InitialContextSetupRequest subset.
pub fn decode_initial_context_setup_request(
    data: &[u8],
) -> Result<InitialContextSetupRequest, Error> {
    use Criticality::Reject;
    let Pdu::Initiating(m) = decode_pdu(data)? else {
        return Err(Error::Unsupported);
    };
    if m.procedure != INITIAL_CONTEXT_SETUP || m.criticality != Reject {
        return Err(Error::Unsupported);
    }
    let data = &m.value;
    if data.len() < 3 || data[0] != 0 || u16::from_be_bytes([data[1], data[2]]) != 6 {
        return Err(Error::Unsupported);
    }
    let body: Body = decode_exact(&data[1..])?;
    validate_ies(
        &body.ies,
        &[
            (MME, Reject),
            (ENB, Reject),
            (AMBR, Reject),
            (ERAB_REQ, Reject),
            (CAPS, Reject),
            (KEY, Reject),
        ],
    )?;
    let get = |id| {
        body.ies
            .iter()
            .find(|i| i.id == id)
            .map(|i| i.value.as_ref())
            .ok_or(Error::Missing(id))
    };
    let rates = get(AMBR)?;
    fn bit_rate(data: &[u8], first: bool) -> Result<(u64, &[u8]), Error> {
        let o = *data.first().ok_or(Error::InvalidAper)?;
        let shift = if first { 3 } else { 5 };
        let n = ((o >> shift) & 7) as usize + 1;
        let value = data.get(1..1 + n).ok_or(Error::InvalidAper)?;
        if n > 5 {
            return Err(Error::Unsupported);
        }
        let v = value.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
        Ok((v, &data[n + 1..]))
    }
    let (down, tail) = bit_rate(rates, true)?;
    let (up, tail) = bit_rate(tail, false)?;
    if !tail.is_empty() || ambr(down, up)? != rates {
        return Err(Error::InvalidAper);
    }
    let caps_raw = get(CAPS)?;
    if caps_raw.len() != 5 {
        return Err(Error::InvalidAper);
    }
    let raw = caps_raw.iter().fold(0u64, |v, b| (v << 8) | u64::from(*b));
    let security_encryption = (raw >> 21) as u16;
    let security_integrity = (raw >> 4) as u16;
    if caps(security_encryption, security_integrity) != caps_raw {
        return Err(Error::InvalidAper);
    }
    let item = read_single(get(ERAB_REQ)?, ERAB_REQ_ITEM, Reject)?;
    if item.len() < 14
        || item[0] & 0xb0 != 0
        || item[1] != 0
        || item[3] & 0xc3 != 0
        || item[4..6] != [0x0f, 0x80]
    {
        return Err(Error::Unsupported);
    }
    let nas = if item[0] & 0x40 != 0 {
        let v: OctetString = decode_exact(&item[14..])?;
        if v.is_empty() || v.len() > 4094 {
            return Err(Error::Limit);
        }
        Some(v.to_vec())
    } else {
        if item.len() != 14 {
            return Err(Error::Unsupported);
        }
        None
    };
    let bearer = ErabSetup {
        ebi: item[0] & 15,
        qci: item[2],
        arp_priority: item[3] >> 2,
        uplink_ipv4: item[6..10].try_into().map_err(|_| Error::InvalidAper)?,
        uplink_teid: u32::from_be_bytes(item[10..14].try_into().map_err(|_| Error::InvalidAper)?),
        nas,
    };
    if erab_req(&bearer)? != get(ERAB_REQ)? {
        return Err(Error::InvalidAper);
    }
    Ok(InitialContextSetupRequest {
        mme_ue_id: decode_id(get(MME)?, 4)?,
        enb_ue_id: decode_id(get(ENB)?, 3)?,
        ambr_downlink: down,
        ambr_uplink: up,
        security_encryption,
        security_integrity,
        security_key: get(KEY)?.try_into().map_err(|_| Error::InvalidAper)?,
        bearer,
    })
}
pub fn encode_initial_context_setup_response(r: ContextResponse) -> Result<Vec<u8>, Error> {
    use Criticality::Ignore;
    let mut ies = ids(r.mme_ue_id, r.enb_ue_id, Ignore)?;
    ies.push(ie(ERAB_RES, Ignore, erab_res(r)?));
    outer(true, ies)
}
pub fn decode_initial_context_setup_response(data: &[u8]) -> Result<ContextResponse, Error> {
    use Criticality::{Ignore, Reject};
    let Pdu::Successful(m) = decode_pdu(data)? else {
        return Err(Error::Unsupported);
    };
    if m.procedure != INITIAL_CONTEXT_SETUP || m.criticality != Reject {
        return Err(Error::Unsupported);
    }
    let data = &m.value;
    if data.len() < 3 || data[0] != 0 {
        return Err(Error::Unsupported);
    }
    if u16::from_be_bytes([data[1], data[2]]) > 32 {
        return Err(Error::Limit);
    }
    let body: Body = decode_exact(&data[1..])?;
    validate_ies(
        &body.ies,
        &[(MME, Ignore), (ENB, Ignore), (ERAB_RES, Ignore)],
    )?;
    if body.ies.iter().any(|i| i.id == ERAB_FAILED) {
        return Err(Error::Unsupported);
    }
    let get = |id| {
        body.ies
            .iter()
            .find(|i| i.id == id)
            .map(|i| i.value.as_ref())
            .ok_or(Error::Missing(id))
    };
    let item = read_single(get(ERAB_RES)?, ERAB_RES_ITEM, Ignore)?;
    if item.len() != 10 || item[0] & 0xe1 != 0 || item[1] != 31 {
        return Err(Error::Unsupported);
    }
    let r = ContextResponse {
        mme_ue_id: decode_id(get(MME)?, 4)?,
        enb_ue_id: decode_id(get(ENB)?, 3)?,
        ebi: item[0] >> 1,
        downlink_ipv4: item[2..6].try_into().map_err(|_| Error::InvalidAper)?,
        downlink_teid: u32::from_be_bytes(item[6..].try_into().map_err(|_| Error::InvalidAper)?),
    };
    valid_tunnel(r.ebi, r.downlink_ipv4, r.downlink_teid)?;
    Ok(r)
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
    #[test]
    fn independent_s1apy_context_fixtures() {
        let req = InitialContextSetupRequest {
            mme_ue_id: 0x01020304,
            enb_ue_id: 0x010203,
            ambr_downlink: 100000000,
            ambr_uplink: 50000000,
            security_encryption: 0x6000,
            security_integrity: 0x2000,
            security_key: std::array::from_fn(|i| i as u8),
            bearer: ErabSetup {
                ebi: 5,
                qci: 9,
                arp_priority: 8,
                uplink_ipv4: [127, 0, 0, 1],
                uplink_teid: 0x10203040,
                nas: Some(vec![0x07, 0x42]),
            },
        };
        assert_eq!(
            encode_initial_context_setup_request(&req).unwrap(),
            hex(include_str!("../fixtures/s1context-request.hex"))
        );
        let decoded = decode_initial_context_setup_request(&hex(include_str!(
            "../fixtures/s1context-request.hex"
        )))
        .unwrap();
        assert_eq!(decoded.mme_ue_id, req.mme_ue_id);
        assert_eq!(decoded.enb_ue_id, req.enb_ue_id);
        assert_eq!(decoded.ambr_downlink, req.ambr_downlink);
        assert_eq!(decoded.ambr_uplink, req.ambr_uplink);
        assert_eq!(decoded.security_encryption, req.security_encryption);
        assert_eq!(decoded.security_integrity, req.security_integrity);
        assert!(decoded.bearer == req.bearer);
        assert_eq!(
            encode_initial_context_setup_request(&decoded).unwrap(),
            hex(include_str!("../fixtures/s1context-request.hex"))
        );
        let r = ContextResponse {
            mme_ue_id: req.mme_ue_id,
            enb_ue_id: req.enb_ue_id,
            ebi: 5,
            downlink_ipv4: [127, 0, 0, 2],
            downlink_teid: 0x50607080,
        };
        let wire = hex(include_str!("../fixtures/s1context-response.hex"));
        assert_eq!(encode_initial_context_setup_response(r).unwrap(), wire);
        assert_eq!(decode_initial_context_setup_response(&wire).unwrap(), r);
        for i in 0..wire.len() {
            assert!(decode_initial_context_setup_response(&wire[..i]).is_err())
        }
        let bad = ContextResponse {
            downlink_teid: 0,
            ..r
        };
        assert!(encode_initial_context_setup_response(bad).is_err());
    }
}
