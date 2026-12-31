//! Bounded root NGAP NAS procedures (TS 38.413 Rel-15).
//! This transports NAS octets, not NAS authentication or UE context ownership.
use super::*;

pub const INITIAL_UE_MESSAGE: u8 = 15;
pub const UPLINK_NAS_TRANSPORT: u8 = 46;
pub const DOWNLINK_NAS_TRANSPORT: u8 = 4;
pub const MAX_NAS_BYTES: usize = 4094;
pub const MAX_AMF_UE_ID: u64 = (1u64 << 40) - 1;
const AMF_ID: u16 = 10;
const RAN_ID: u16 = 85;
const NAS_PDU: u16 = 38;
const LOCATION: u16 = 121;
const RRC_CAUSE: u16 = 90;
const UE_CONTEXT_REQUEST: u16 = 112;

const INITIAL_REQUIRED: &[(u16, Criticality)] = &[
    (RAN_ID, Criticality::Reject),
    (NAS_PDU, Criticality::Reject),
    (LOCATION, Criticality::Reject),
    (RRC_CAUSE, Criticality::Ignore),
];
const UPLINK_REQUIRED: &[(u16, Criticality)] = &[
    (AMF_ID, Criticality::Reject),
    (RAN_ID, Criticality::Reject),
    (NAS_PDU, Criticality::Reject),
    (LOCATION, Criticality::Ignore),
];
const DOWNLINK_REQUIRED: &[(u16, Criticality)] = &[
    (AMF_ID, Criticality::Reject),
    (RAN_ID, Criticality::Reject),
    (NAS_PDU, Criticality::Reject),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NrLocation {
    pub cgi_plmn: [u8; 3],
    pub nr_cell_id: u64,
    pub tai_plmn: [u8; 3],
    pub tac: [u8; 3],
    pub timestamp: Option<[u8; 4]>,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum RrcCause {
    Emergency = 0,
    HighPriorityAccess,
    MtAccess,
    MoSignalling,
    MoData,
    MoVoiceCall,
    MoVideoCall,
    MoSms,
    MpsPriorityAccess,
    McsPriorityAccess,
}
impl TryFrom<u8> for RrcCause {
    type Error = Error;
    fn try_from(value: u8) -> Result<Self, Error> {
        Ok(match value {
            0 => Self::Emergency,
            1 => Self::HighPriorityAccess,
            2 => Self::MtAccess,
            3 => Self::MoSignalling,
            4 => Self::MoData,
            5 => Self::MoVoiceCall,
            6 => Self::MoVideoCall,
            7 => Self::MoSms,
            8 => Self::MpsPriorityAccess,
            9 => Self::McsPriorityAccess,
            _ => return Err(Error::Unsupported),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialUeMessage {
    pub ran_ue_id: u32,
    pub nas: Vec<u8>,
    pub location: NrLocation,
    pub cause: RrcCause,
    pub ue_context_requested: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UplinkNasTransport {
    pub amf_ue_id: u64,
    pub ran_ue_id: u32,
    pub nas: Vec<u8>,
    pub location: NrLocation,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownlinkNasTransport {
    pub amf_ue_id: u64,
    pub ran_ue_id: u32,
    pub nas: Vec<u8>,
}

fn decode_ies(
    bytes: &[u8],
    procedure: u8,
    required: &[(u16, Criticality)],
) -> Result<Vec<Ie>, Error> {
    let Pdu::Initiating(message) = decode_pdu(bytes)? else {
        return Err(Error::Unsupported);
    };
    if message.procedure != procedure || message.criticality != Criticality::Ignore {
        return Err(Error::Unsupported);
    }
    let value = &message.value;
    if value.len() < 3 || value[0] != 0 {
        return Err(Error::Unsupported);
    }
    if u16::from_be_bytes([value[1], value[2]]) > 32 {
        return Err(Error::Limit);
    }
    let body: Body = decode_exact(&value[1..])?;
    validate_ies(&body.ies, required)?;
    Ok(body.ies)
}
fn encode_ies(
    procedure: u8,
    ies: Vec<Ie>,
    required: &[(u16, Criticality)],
) -> Result<Vec<u8>, Error> {
    validate_ies(&ies, required)?;
    let mut value = vec![0];
    value.extend(rasn::aper::encode(&Body { ies }).map_err(|_| Error::InvalidAper)?);
    encode_pdu(&Pdu::Initiating(Message {
        procedure,
        criticality: Criticality::Ignore,
        value: value.into(),
    }))
}
fn get(ies: &[Ie], id: u16) -> Result<&[u8], Error> {
    ies.iter()
        .find(|ie| ie.id == id)
        .map(|ie| ie.value.as_ref())
        .ok_or(Error::Missing(id))
}
fn ie(id: u16, c: Criticality, value: Vec<u8>) -> Ie {
    Ie {
        id,
        criticality: c,
        value: value.into(),
    }
}

// X.691 large fully constrained whole numbers use a minimal octet count
// (constrained to 1..maximum width), followed by aligned magnitude octets.
pub(super) fn encode_id(value: u64, max_octets: usize) -> Result<Vec<u8>, Error> {
    if value >= (1u64 << (8 * max_octets)) {
        return Err(Error::Limit);
    }
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|x| *x != 0).unwrap_or(7);
    let len = 8 - start;
    let shift = if max_octets == 4 { 6 } else { 5 };
    let mut result = vec![((len - 1) as u8) << shift];
    result.extend(&bytes[start..]);
    Ok(result)
}
pub(super) fn decode_id(bytes: &[u8], max_octets: usize) -> Result<u64, Error> {
    if bytes.len() < 2 {
        return Err(Error::InvalidAper);
    }
    let shift = if max_octets == 4 { 6 } else { 5 };
    let len = usize::from(bytes[0] >> shift) + 1;
    if len > max_octets
        || bytes.len() != len + 1
        || (bytes[0] & ((1u8 << shift) - 1)) != 0
        || (len > 1 && bytes[1] == 0)
    {
        return Err(Error::InvalidAper);
    }
    let result = bytes[1..]
        .iter()
        .fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    if encode_id(result, max_octets)? != bytes {
        return Err(Error::InvalidAper);
    }
    Ok(result)
}
fn encode_nas(nas: &[u8]) -> Result<Vec<u8>, Error> {
    if nas.is_empty() || nas.len() > MAX_NAS_BYTES {
        return Err(Error::Limit);
    }
    rasn::aper::encode(&OctetString::from(nas.to_vec())).map_err(|_| Error::InvalidAper)
}
fn decode_nas(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let value: OctetString = decode_exact(bytes)?;
    if value.is_empty() || value.len() > MAX_NAS_BYTES {
        return Err(Error::Limit);
    }
    Ok(value.to_vec())
}

fn valid_plmn(plmn: [u8; 3]) -> bool {
    let [a, b, c] = plmn;
    (a & 15) <= 9
        && (a >> 4) <= 9
        && (b & 15) <= 9
        && ((b >> 4) <= 9 || (b >> 4) == 15)
        && (c & 15) <= 9
        && (c >> 4) <= 9
}
// NR root only, no NRCGI/TAI/location extensions. APER root alignment
// and exact length independently reproduced with Python asn1tools.
fn encode_location(loc: &NrLocation) -> Result<Vec<u8>, Error> {
    if !valid_plmn(loc.cgi_plmn) || !valid_plmn(loc.tai_plmn) || loc.nr_cell_id >= (1u64 << 36) {
        return Err(Error::Unsupported);
    }
    let mut result = vec![if loc.timestamp.is_some() { 0x50 } else { 0x40 }];
    result.extend(loc.cgi_plmn);
    result.extend(&(loc.nr_cell_id << 4).to_be_bytes()[3..]); // 36 bits left-aligned in 5 octets
    result.extend(loc.tai_plmn);
    result.extend(loc.tac);
    if let Some(ts) = loc.timestamp {
        result.extend(ts);
    }
    Ok(result)
}
fn decode_location(bytes: &[u8]) -> Result<NrLocation, Error> {
    let timestamp = match bytes.first() {
        Some(0x40) if bytes.len() == 15 => None,
        Some(0x50) if bytes.len() == 19 => Some(bytes[15..19].try_into().unwrap()),
        _ => return Err(Error::Unsupported),
    };
    if bytes[8] & 0x0f != 0 {
        return Err(Error::Unsupported);
    }
    let cell = bytes[4..9]
        .iter()
        .fold(0u64, |acc, x| (acc << 8) | u64::from(*x))
        >> 4;
    let loc = NrLocation {
        cgi_plmn: bytes[1..4].try_into().unwrap(),
        nr_cell_id: cell,
        tai_plmn: bytes[9..12].try_into().unwrap(),
        tac: bytes[12..15].try_into().unwrap(),
        timestamp,
    };
    if encode_location(&loc)? != bytes {
        return Err(Error::InvalidAper);
    }
    Ok(loc)
}
fn decode_rrc(bytes: &[u8]) -> Result<RrcCause, Error> {
    if bytes.len() != 1 || bytes[0] & 0x87 != 0 {
        return Err(Error::Unsupported);
    }
    RrcCause::try_from(bytes[0] >> 3)
}

pub fn decode_initial_ue_message(bytes: &[u8]) -> Result<InitialUeMessage, Error> {
    let ies = decode_ies(bytes, INITIAL_UE_MESSAGE, INITIAL_REQUIRED)?;
    let context = match ies.iter().find(|ie| ie.id == UE_CONTEXT_REQUEST) {
        None => false,
        Some(ie) if ie.criticality == Criticality::Ignore && ie.value.as_ref() == [0] => true,
        _ => return Err(Error::Unsupported),
    };
    Ok(InitialUeMessage {
        ran_ue_id: decode_id(get(&ies, RAN_ID)?, 4)? as u32,
        nas: decode_nas(get(&ies, NAS_PDU)?)?,
        location: decode_location(get(&ies, LOCATION)?)?,
        cause: decode_rrc(get(&ies, RRC_CAUSE)?)?,
        ue_context_requested: context,
    })
}
/// InitialUEMessage after idle paging. Only this decoder accepts optional
/// reject-criticality 5G-S-TMSI IE and correlates it with authenticated NAS.
pub fn decode_initial_mobility_message(
    bytes: &[u8],
) -> Result<(InitialUeMessage, Option<[u8; 6]>), Error> {
    let Pdu::Initiating(message) = decode_pdu(bytes)? else {
        return Err(Error::Unsupported);
    };
    if message.procedure != INITIAL_UE_MESSAGE || message.criticality != Criticality::Ignore {
        return Err(Error::Unsupported);
    }
    let v = &message.value;
    if v.len() < 3 || v[0] != 0 || u16::from_be_bytes([v[1], v[2]]) > 32 {
        return Err(Error::Limit);
    }
    let mut body: Body = decode_exact(&v[1..])?;
    let mut stmsi = None;
    if let Some(i) = body.ies.iter().position(|ie| ie.id == 26) {
        let ie = body.ies.remove(i);
        if ie.criticality != Criticality::Reject || body.ies.iter().any(|ie| ie.id == 26) {
            return Err(Error::Unsupported);
        }
        let p = ie.value.as_ref();
        if p.len() != 7 || p[0] & 0xc0 != 0 || p[2] & 0x3f != 0 {
            return Err(Error::InvalidAper);
        }
        let prefix = (u16::from(p[0]) << 10) | (u16::from(p[1]) << 2) | u16::from(p[2] >> 6);
        let mut out = [0; 6];
        out[..2].copy_from_slice(&prefix.to_be_bytes());
        out[2..].copy_from_slice(&p[3..]);
        stmsi = Some(out);
    }
    let plain = encode_ies(INITIAL_UE_MESSAGE, body.ies, INITIAL_REQUIRED)?;
    Ok((decode_initial_ue_message(&plain)?, stmsi))
}
pub fn encode_initial_ue_message(message: &InitialUeMessage) -> Result<Vec<u8>, Error> {
    let mut ies = vec![
        ie(
            RAN_ID,
            Criticality::Reject,
            encode_id(message.ran_ue_id.into(), 4)?,
        ),
        ie(NAS_PDU, Criticality::Reject, encode_nas(&message.nas)?),
        ie(
            LOCATION,
            Criticality::Reject,
            encode_location(&message.location)?,
        ),
        ie(
            RRC_CAUSE,
            Criticality::Ignore,
            vec![(message.cause as u8) << 3],
        ),
    ];
    if message.ue_context_requested {
        ies.push(ie(UE_CONTEXT_REQUEST, Criticality::Ignore, vec![0]));
    }
    encode_ies(INITIAL_UE_MESSAGE, ies, INITIAL_REQUIRED)
}
pub fn decode_uplink_nas_transport(bytes: &[u8]) -> Result<UplinkNasTransport, Error> {
    let ies = decode_ies(bytes, UPLINK_NAS_TRANSPORT, UPLINK_REQUIRED)?;
    Ok(UplinkNasTransport {
        amf_ue_id: decode_id(get(&ies, AMF_ID)?, 5)?,
        ran_ue_id: decode_id(get(&ies, RAN_ID)?, 4)? as u32,
        nas: decode_nas(get(&ies, NAS_PDU)?)?,
        location: decode_location(get(&ies, LOCATION)?)?,
    })
}
pub fn encode_uplink_nas_transport(message: &UplinkNasTransport) -> Result<Vec<u8>, Error> {
    let ies = vec![
        ie(
            AMF_ID,
            Criticality::Reject,
            encode_id(message.amf_ue_id, 5)?,
        ),
        ie(
            RAN_ID,
            Criticality::Reject,
            encode_id(message.ran_ue_id.into(), 4)?,
        ),
        ie(NAS_PDU, Criticality::Reject, encode_nas(&message.nas)?),
        ie(
            LOCATION,
            Criticality::Ignore,
            encode_location(&message.location)?,
        ),
    ];
    encode_ies(UPLINK_NAS_TRANSPORT, ies, UPLINK_REQUIRED)
}
pub fn decode_downlink_nas_transport(bytes: &[u8]) -> Result<DownlinkNasTransport, Error> {
    let ies = decode_ies(bytes, DOWNLINK_NAS_TRANSPORT, DOWNLINK_REQUIRED)?;
    Ok(DownlinkNasTransport {
        amf_ue_id: decode_id(get(&ies, AMF_ID)?, 5)?,
        ran_ue_id: decode_id(get(&ies, RAN_ID)?, 4)? as u32,
        nas: decode_nas(get(&ies, NAS_PDU)?)?,
    })
}
pub fn encode_downlink_nas_transport(message: &DownlinkNasTransport) -> Result<Vec<u8>, Error> {
    let ies = vec![
        ie(
            AMF_ID,
            Criticality::Reject,
            encode_id(message.amf_ue_id, 5)?,
        ),
        ie(
            RAN_ID,
            Criticality::Reject,
            encode_id(message.ran_ue_id.into(), 4)?,
        ),
        ie(NAS_PDU, Criticality::Reject, encode_nas(&message.nas)?),
    ];
    encode_ies(DOWNLINK_NAS_TRANSPORT, ies, DOWNLINK_REQUIRED)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> {
        s.trim()
            .as_bytes()
            .chunks_exact(2)
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect()
    }
    fn location(ts: Option<[u8; 4]>) -> NrLocation {
        NrLocation {
            cgi_plmn: [0x99, 0xf9, 0x07],
            nr_cell_id: 0x10,
            tai_plmn: [0x99, 0xf9, 0x07],
            tac: [0, 0, 1],
            timestamp: ts,
        }
    }
    const AMF: u64 = 0x0102030405;
    const RAN: u32 = 0x01020304;
    #[test]
    fn independent_initial_ue() {
        let fixture = hex(include_str!("../fixtures/initial-ue.hex"));
        let expected = InitialUeMessage {
            ran_ue_id: RAN,
            nas: hex("7e004179000d0199f907000000000001"),
            location: location(None),
            cause: RrcCause::MoSignalling,
            ue_context_requested: true,
        };
        assert_eq!(decode_initial_ue_message(&fixture).unwrap(), expected);
        assert_eq!(encode_initial_ue_message(&expected).unwrap(), fixture);
        for len in 0..fixture.len() {
            assert!(decode_initial_ue_message(&fixture[..len]).is_err());
        }
        let mut trail = fixture;
        trail.push(0);
        assert!(decode_initial_ue_message(&trail).is_err());
    }
    #[test]
    fn independent_uplink() {
        let fixture = hex(include_str!("../fixtures/uplink-nas.hex"));
        let expected = UplinkNasTransport {
            amf_ue_id: AMF,
            ran_ue_id: RAN,
            nas: hex("7e004179000d0199f907000000000001"),
            location: location(Some([0x12, 0x34, 0x56, 0x78])),
        };
        assert_eq!(decode_uplink_nas_transport(&fixture).unwrap(), expected);
        assert_eq!(encode_uplink_nas_transport(&expected).unwrap(), fixture);
        assert!(decode_downlink_nas_transport(&fixture).is_err());
    }
    #[test]
    fn independent_downlink() {
        let fixture = hex(include_str!("../fixtures/downlink-nas.hex"));
        let expected = DownlinkNasTransport {
            amf_ue_id: AMF,
            ran_ue_id: RAN,
            nas: vec![0x7e, 0, 0x56],
        };
        assert_eq!(decode_downlink_nas_transport(&fixture).unwrap(), expected);
        assert_eq!(encode_downlink_nas_transport(&expected).unwrap(), fixture);
    }
    #[test]
    fn id_bounds_and_canonical() {
        for (value, width) in [
            (0, 4),
            (255, 4),
            (256, 4),
            (u32::MAX as u64, 4),
            (MAX_AMF_UE_ID, 5),
        ] {
            assert_eq!(
                decode_id(&encode_id(value, width).unwrap(), width),
                Ok(value)
            );
        }
        assert!(encode_id(MAX_AMF_UE_ID + 1, 5).is_err());
        assert!(decode_id(&[0x40, 0, 1], 4).is_err());
        assert!(decode_id(&[0x01, 1], 4).is_err());
    }
    #[test]
    fn ie_validation_and_bad_location() {
        let fixture = hex(include_str!("../fixtures/initial-ue.hex"));
        let ies = decode_ies(&fixture, INITIAL_UE_MESSAGE, INITIAL_REQUIRED).unwrap();
        let mut duplicate = ies.clone();
        duplicate.push(ies[0].clone());
        assert_eq!(
            encode_ies(INITIAL_UE_MESSAGE, duplicate, INITIAL_REQUIRED),
            Err(Error::Duplicate(RAN_ID))
        );
        let mut missing = ies.clone();
        missing.remove(0);
        assert_eq!(
            encode_ies(INITIAL_UE_MESSAGE, missing, INITIAL_REQUIRED),
            Err(Error::Missing(RAN_ID))
        );
        let mut unknown = ies.clone();
        unknown.push(ie(999, Criticality::Reject, vec![0]));
        assert_eq!(
            encode_ies(INITIAL_UE_MESSAGE, unknown, INITIAL_REQUIRED),
            Err(Error::Unsupported)
        );
        let mut bad = ies.clone();
        bad.iter_mut().find(|ie| ie.id == LOCATION).unwrap().value = vec![0x00].into();
        let packet = encode_ies(INITIAL_UE_MESSAGE, bad, INITIAL_REQUIRED).unwrap();
        assert!(decode_initial_ue_message(&packet).is_err());
        let mut wrong = ies;
        wrong[0].criticality = Criticality::Ignore;
        assert_eq!(
            encode_ies(INITIAL_UE_MESSAGE, wrong, INITIAL_REQUIRED),
            Err(Error::Criticality(RAN_ID))
        );
    }
}
