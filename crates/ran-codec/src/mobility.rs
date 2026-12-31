//! NGAP TS38.413 Rel-15 Release Request/Command/Complete and Paging.
//! Bounded mandatory-root IE profiles; authentication/correlation is external.
use super::*;
pub const PAGING: u8 = 24;
pub const RELEASE: u8 = 41;
pub const RELEASE_REQUEST: u8 = 42;
const AMF: u16 = 10;
const RAN: u16 = 85;
const CAUSE: u16 = 15;
const UE_IDS: u16 = 114;
const STMSI: u16 = 115;
const TAI_LIST: u16 = 103;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ids {
    pub amf: u64,
    pub ran: u32,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum ReleaseCause {
    Unspecified = 0,
    RanGenerated = 3,
    CoreGenerated = 4,
    UserInactivity = 20,
    RadioLost = 21,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ReleaseMessage {
    pub ids: Ids,
    pub cause: ReleaseCause,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Paging {
    pub stmsi: [u8; 6],
    pub tais: Vec<[u8; 6]>,
}
impl std::fmt::Debug for Paging {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Paging")
            .field("tai_count", &self.tais.len())
            .finish_non_exhaustive()
    }
}
fn ie(id: u16, criticality: Criticality, value: Vec<u8>) -> Ie {
    Ie {
        id,
        criticality,
        value: value.into(),
    }
}
fn outer(proc: u8, c: Criticality, success: bool, ies: Vec<Ie>) -> Result<Vec<u8>, Error> {
    let mut value = vec![0];
    value.extend(rasn::aper::encode(&Body { ies }).map_err(|_| Error::InvalidAper)?);
    let m = Message {
        procedure: proc,
        criticality: c,
        value: value.into(),
    };
    encode_pdu(&if success {
        Pdu::Successful(m)
    } else {
        Pdu::Initiating(m)
    })
}
fn parse(
    p: &[u8],
    proc: u8,
    c: Criticality,
    success: bool,
    spec: &[(u16, Criticality)],
) -> Result<Vec<Ie>, Error> {
    let m = match decode_pdu(p)? {
        Pdu::Successful(m) if success => m,
        Pdu::Initiating(m) if !success => m,
        _ => return Err(Error::Unsupported),
    };
    if m.procedure != proc
        || m.criticality != c
        || m.value.len() < 3
        || m.value[0] != 0
        || u16::from_be_bytes([m.value[1], m.value[2]]) > 32
    {
        return Err(Error::Unsupported);
    }
    let body: Body = decode_exact(&m.value[1..])?;
    validate_ies(&body.ies, spec)?;
    Ok(body.ies)
}
fn get(ies: &[Ie], id: u16) -> Result<&[u8], Error> {
    ies.iter()
        .find(|v| v.id == id)
        .map(|v| v.value.as_ref())
        .ok_or(Error::Missing(id))
}
fn ids(v: Ids, c: Criticality) -> Result<Vec<Ie>, Error> {
    Ok(vec![
        ie(AMF, c, nas::encode_id(v.amf, 5)?),
        ie(RAN, c, nas::encode_id(v.ran.into(), 4)?),
    ])
}
fn read_ids(ies: &[Ie]) -> Result<Ids, Error> {
    Ok(Ids {
        amf: nas::decode_id(get(ies, AMF)?, 5)?,
        ran: nas::decode_id(get(ies, RAN)?, 4)? as u32,
    })
}
fn pair(v: Ids) -> Result<Vec<u8>, Error> {
    // CHOICE pair (00), SEQUENCE extension and optional bits (00), 3-bit AMF
    // magnitude length plus alignment; remaining RAN ID as standalone.
    let mut a = nas::encode_id(v.amf, 5)?;
    a[0] >>= 4;
    a.extend(nas::encode_id(v.ran.into(), 4)?);
    Ok(a)
}
fn read_pair(p: &[u8]) -> Result<Ids, Error> {
    let first = *p.first().ok_or(Error::InvalidAper)?;
    if first & 0xf1 != 0 {
        return Err(Error::Unsupported);
    }
    let len = usize::from(first >> 1) + 1;
    if len > 5 || p.len() < len + 3 {
        return Err(Error::InvalidAper);
    }
    let mut a = vec![first << 4];
    a.extend_from_slice(&p[1..=len]);
    let v = Ids {
        amf: nas::decode_id(&a, 5)?,
        ran: nas::decode_id(&p[len + 1..], 4)? as u32,
    };
    if pair(v)? != p {
        return Err(Error::InvalidAper);
    }
    Ok(v)
}
fn reason(c: ReleaseCause) -> Vec<u8> {
    // Root CHOICE radioNetwork index 0, extensible root CauseRadioNetwork
    // value: 3 + 1 + 6 bits, padded to octet.
    (u16::from(c as u8) << 6).to_be_bytes().to_vec()
}
fn read_reason(p: &[u8]) -> Result<ReleaseCause, Error> {
    let [a, b] = p else {
        return Err(Error::InvalidAper);
    };
    if a & 0xf0 != 0 || b & 0x3f != 0 {
        return Err(Error::Unsupported);
    }
    match (u16::from_be_bytes([*a, *b]) >> 6) as u8 {
        0 => Ok(ReleaseCause::Unspecified),
        3 => Ok(ReleaseCause::RanGenerated),
        4 => Ok(ReleaseCause::CoreGenerated),
        20 => Ok(ReleaseCause::UserInactivity),
        21 => Ok(ReleaseCause::RadioLost),
        _ => Err(Error::Unsupported),
    }
}
pub fn encode_release_request(v: ReleaseMessage) -> Result<Vec<u8>, Error> {
    let mut ies = ids(v.ids, Criticality::Reject)?;
    ies.push(ie(CAUSE, Criticality::Ignore, reason(v.cause)));
    outer(RELEASE_REQUEST, Criticality::Ignore, false, ies)
}
pub fn decode_release_request(p: &[u8]) -> Result<ReleaseMessage, Error> {
    let ies = parse(
        p,
        RELEASE_REQUEST,
        Criticality::Ignore,
        false,
        &[
            (AMF, Criticality::Reject),
            (RAN, Criticality::Reject),
            (CAUSE, Criticality::Ignore),
        ],
    )?;
    Ok(ReleaseMessage {
        ids: read_ids(&ies)?,
        cause: read_reason(get(&ies, CAUSE)?)?,
    })
}
pub fn encode_release_command(v: ReleaseMessage) -> Result<Vec<u8>, Error> {
    outer(
        RELEASE,
        Criticality::Reject,
        false,
        vec![
            ie(UE_IDS, Criticality::Reject, pair(v.ids)?),
            ie(CAUSE, Criticality::Ignore, reason(v.cause)),
        ],
    )
}
pub fn decode_release_command(p: &[u8]) -> Result<ReleaseMessage, Error> {
    let ies = parse(
        p,
        RELEASE,
        Criticality::Reject,
        false,
        &[(UE_IDS, Criticality::Reject), (CAUSE, Criticality::Ignore)],
    )?;
    Ok(ReleaseMessage {
        ids: read_pair(get(&ies, UE_IDS)?)?,
        cause: read_reason(get(&ies, CAUSE)?)?,
    })
}
pub fn encode_release_complete(v: Ids) -> Result<Vec<u8>, Error> {
    outer(
        RELEASE,
        Criticality::Reject,
        true,
        ids(v, Criticality::Ignore)?,
    )
}
pub fn decode_release_complete(p: &[u8]) -> Result<Ids, Error> {
    let ies = parse(
        p,
        RELEASE,
        Criticality::Reject,
        true,
        &[(AMF, Criticality::Ignore), (RAN, Criticality::Ignore)],
    )?;
    read_ids(&ies)
}
fn paging_id(v: [u8; 6]) -> Result<Vec<u8>, Error> {
    if v[2..] == [0; 4] {
        return Err(Error::Unsupported);
    }
    let prefix = u16::from_be_bytes(v[..2].try_into().unwrap());
    let mut out = vec![
        (prefix >> 11) as u8,
        (prefix >> 3) as u8,
        (prefix << 5) as u8,
    ];
    out.extend_from_slice(&v[2..]);
    Ok(out)
}
fn read_paging_id(p: &[u8]) -> Result<[u8; 6], Error> {
    if p.len() != 7 || p[0] & 0xe0 != 0 || p[2] & 0x1f != 0 {
        return Err(Error::Unsupported);
    }
    let prefix = (u16::from(p[0]) << 11) | (u16::from(p[1]) << 3) | u16::from(p[2] >> 5);
    let mut v = [0; 6];
    v[..2].copy_from_slice(&prefix.to_be_bytes());
    v[2..].copy_from_slice(&p[3..]);
    if paging_id(v)? != p {
        return Err(Error::InvalidAper);
    }
    Ok(v)
}
fn valid_tai(t: &[u8; 6]) -> bool {
    let [a, b, c, d, e, f] = *t;
    [a & 15, a >> 4, b & 15, c & 15, c >> 4]
        .iter()
        .all(|v| *v <= 9)
        && (b >> 4 <= 9 || b >> 4 == 15)
        && !matches!(
            [d, e, f],
            [0, 0, 0] | [0xff, 0xff, 0xfe] | [0xff, 0xff, 0xff]
        )
}
fn tai_list(v: &[[u8; 6]]) -> Result<Vec<u8>, Error> {
    if v.is_empty()
        || v.len() > 16
        || v.iter().any(|t| !valid_tai(t))
        || v.iter().collect::<BTreeSet<_>>().len() != v.len()
    {
        return Err(Error::Unsupported);
    }
    // SIZE(1..16) count-1 four bits, then item and TAI ext/optional bits
    // (2+2 zero), octet-aligned PLMN+TAC. Following items use a zero octet.
    let mut out = Vec::new();
    for (i, t) in v.iter().enumerate() {
        out.push(if i == 0 {
            ((v.len() - 1) as u8) << 4
        } else {
            0
        });
        out.extend(t);
    }
    Ok(out)
}
fn read_tai_list(p: &[u8]) -> Result<Vec<[u8; 6]>, Error> {
    if p.is_empty() || p.len() % 7 != 0 || p[0] & 15 != 0 {
        return Err(Error::InvalidAper);
    }
    let n = usize::from(p[0] >> 4) + 1;
    if p.len() != 7 * n {
        return Err(Error::InvalidAper);
    }
    let out = p
        .chunks_exact(7)
        .map(|t| t[1..].try_into().unwrap())
        .collect::<Vec<[u8; 6]>>();
    if tai_list(&out)? != p {
        return Err(Error::InvalidAper);
    }
    Ok(out)
}
pub fn encode_paging(v: &Paging) -> Result<Vec<u8>, Error> {
    outer(
        PAGING,
        Criticality::Ignore,
        false,
        vec![
            ie(STMSI, Criticality::Ignore, paging_id(v.stmsi)?),
            ie(TAI_LIST, Criticality::Ignore, tai_list(&v.tais)?),
        ],
    )
}
pub fn decode_paging(p: &[u8]) -> Result<Paging, Error> {
    let ies = parse(
        p,
        PAGING,
        Criticality::Ignore,
        false,
        &[
            (STMSI, Criticality::Ignore),
            (TAI_LIST, Criticality::Ignore),
        ],
    )?;
    Ok(Paging {
        stmsi: read_paging_id(get(&ies, STMSI)?)?,
        tais: read_tai_list(get(&ies, TAI_LIST)?)?,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks_exact(2)
            .map(|v| u8::from_str_radix(std::str::from_utf8(v).unwrap(), 16).unwrap())
            .collect()
    }
    const IDS: Ids = Ids {
        amf: 0x0102030405,
        ran: 0x01020304,
    };
    const R: ReleaseMessage = ReleaseMessage {
        ids: IDS,
        cause: ReleaseCause::UserInactivity,
    };
    #[test]
    fn independent_aper_release_fixtures() {
        // Generated via asn1tools 0.167.0 with independent ASN.1 root definitions.
        let cmd = hex("002900180000020072000b080102030405c001020304000f40020500");
        let complete = hex("20290016000002000a400680010203040500554005c001020304");
        let request = hex("002a401c000003000a000680010203040500550005c001020304000f40020500");
        assert_eq!(encode_release_command(R).unwrap(), cmd);
        assert_eq!(decode_release_command(&cmd).unwrap(), R);
        assert_eq!(encode_release_complete(IDS).unwrap(), complete);
        assert_eq!(decode_release_complete(&complete).unwrap(), IDS);
        assert_eq!(encode_release_request(R).unwrap(), request);
        assert_eq!(decode_release_request(&request).unwrap(), R);
        assert!(decode_release_complete(&cmd).is_err());
        let mut extra = complete;
        extra.push(0);
        assert!(decode_release_complete(&extra).is_err());
    }
    #[test]
    fn independent_paging_fixture_and_bounds() {
        let v = Paging {
            stmsi: [0, 0x83, 0, 0, 0, 7],
            tais: vec![[0x99, 0xf9, 0x07, 0, 0, 1]],
        };
        let p = hex("001840190000020073400700106000000007006740070099f907000001");
        assert_eq!(encode_paging(&v).unwrap(), p);
        assert_eq!(decode_paging(&p).unwrap(), v);
        assert!(
            encode_paging(&Paging {
                tais: vec![v.tais[0], v.tais[0]],
                ..v.clone()
            })
            .is_err()
        );
        assert!(
            encode_paging(&Paging {
                stmsi: [0; 6],
                ..v.clone()
            })
            .is_err()
        );
        let mut q = p;
        q[4] = 0x80;
        assert!(decode_paging(&q).is_err());
    }
}
