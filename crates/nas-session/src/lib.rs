#![forbid(unsafe_code)]
//! Strict, standalone 5GSM message codec for one IPv4/SSC1 lab profile.
//! Not a NAS security context, UE implementation, SMF or network attachment.
use icell_nas_header::Header;
pub mod pco;

pub const MAX_PACKET_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Header(icell_nas_header::Error),
    WrongDiscriminator,
    TooLong,
    Truncated,
    InvalidSessionId,
    InvalidTransactionId,
    UnsupportedMessage(u8),
    InvalidProfile,
    IncorrectLength,
    DuplicateIe(u8),
    UnsupportedIe(u8),
    InvalidCause,
    InvalidRule,
    InvalidAmbr,
    InvalidDnn,
    InvalidSnssai,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityRate {
    Kbps64,
    Full,
}
impl IntegrityRate {
    fn wire(self) -> u8 {
        match self {
            Self::Kbps64 => 0,
            Self::Full => 255,
        }
    }
    fn decode(b: u8) -> Result<Self, Error> {
        match b {
            0 => Ok(Self::Kbps64),
            255 => Ok(Self::Full),
            _ => Err(Error::InvalidProfile),
        }
    }
}

/// TS 24.501 session-AMBR wire unit and value (not throughput enforcement).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ambr {
    pub unit: u8,
    pub value: u16,
}
impl Ambr {
    fn validate(self) -> Result<(), Error> {
        if !(1..=25).contains(&self.unit) || self.value == 0 {
            Err(Error::InvalidAmbr)
        } else {
            Ok(())
        }
    }
    fn encode(self, output: &mut Vec<u8>) -> Result<(), Error> {
        self.validate()?;
        output.push(self.unit);
        output.extend(self.value.to_be_bytes());
        Ok(())
    }
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let result = Self {
            unit: bytes[0],
            value: u16::from_be_bytes([bytes[1], bytes[2]]),
        };
        result.validate()?;
        Ok(result)
    }
}

/// Local slice only; roaming/mapped HPLMN variants not implemented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snssai {
    pub sst: u8,
    pub sd: Option<[u8; 3]>,
}
impl Snssai {
    fn validate(self) -> Result<(), Error> {
        if self.sst == 0 || self.sd == Some([255; 3]) {
            Err(Error::InvalidSnssai)
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accept {
    pub ipv4: [u8; 4],
    pub rule_id: u8,
    pub qfi: u8,
    pub downlink: Ambr,
    pub uplink: Ambr,
    pub dnn: Option<String>,
    pub snssai: Option<Snssai>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    EstablishmentRequest {
        integrity_uplink: IntegrityRate,
        integrity_downlink: IntegrityRate,
    },
    EstablishmentAccept(Accept),
    EstablishmentReject {
        cause: u8,
    },
    ReleaseRequest {
        cause: Option<u8>,
    },
    ReleaseReject {
        cause: u8,
    },
    ReleaseCommand {
        cause: u8,
    },
    ReleaseComplete {
        cause: Option<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMessage {
    pub session_id: u8,
    pub transaction_id: u8,
    pub body: Body,
}

fn validate_ids(session: u8, transaction: u8, message: u8) -> Result<(), Error> {
    if !(1..=15).contains(&session) {
        return Err(Error::InvalidSessionId);
    }
    if transaction == 255 || (transaction == 0 && !matches!(message, 0xd3 | 0xd4)) {
        return Err(Error::InvalidTransactionId);
    }
    Ok(())
}

fn cause(value: u8) -> Result<u8, Error> {
    // Defined 5GSM cause values in TS 24.501 v15.3.0 table 9.11.4.2.1.
    match value {
        26..=29
        | 31
        | 34..=36
        | 39
        | 43..=47
        | 50
        | 51
        | 54
        | 67..=70
        | 81..=85
        | 95..=100
        | 101
        | 111 => Ok(value),
        _ => Err(Error::InvalidCause),
    }
}

struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.0.len() {
            return Err(Error::Truncated);
        }
        let (v, left) = self.0.split_at(n);
        self.0 = left;
        Ok(v)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn lv(&mut self) -> Result<&'a [u8], Error> {
        let n = self.byte()? as usize;
        self.take(n)
    }
    fn lve(&mut self) -> Result<&'a [u8], Error> {
        let n = self.take(2)?;
        self.take(u16::from_be_bytes([n[0], n[1]]) as usize)
    }
    fn done(&self) -> Result<(), Error> {
        match self.0.first() {
            None => Ok(()),
            Some(x) => Err(Error::UnsupportedIe(*x)),
        }
    }
}

fn label_valid(label: &[u8]) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label[0].is_ascii_alphanumeric()
        && label[label.len() - 1].is_ascii_alphanumeric()
        && label
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-')
}
fn validate_dnn(name: &str) -> Result<(), Error> {
    // Restricted APN-NI-form only: no operator identifier syntax, no wildcard.
    let lower = name.to_ascii_lowercase();
    if ["rac", "lac", "sgsn", "rnc"]
        .iter()
        .any(|s| lower.starts_with(s))
        || lower.split('.').next_back() == Some("gprs")
        || name.is_empty()
        || name.len() >= 63
        || !name.split('.').all(|label| label_valid(label.as_bytes()))
    {
        return Err(Error::InvalidDnn);
    }
    Ok(())
}
fn encode_dnn(name: &str) -> Result<Vec<u8>, Error> {
    validate_dnn(name)?;
    let mut bytes = Vec::with_capacity(name.len() + 1);
    for label in name.split('.') {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    Ok(bytes)
}
fn decode_dnn(bytes: &[u8]) -> Result<String, Error> {
    if bytes.len() > 63 {
        return Err(Error::InvalidDnn);
    }
    let mut cursor = Cursor(bytes);
    let mut labels = Vec::new();
    while !cursor.0.is_empty() {
        let label = cursor.lv()?;
        if !label_valid(label) {
            return Err(Error::InvalidDnn);
        }
        labels.push(std::str::from_utf8(label).map_err(|_| Error::InvalidDnn)?);
    }
    let name = labels.join(".");
    validate_dnn(&name)?;
    Ok(name)
}

fn decode_accept(c: &mut Cursor<'_>, options: &mut Option<pco::Options>) -> Result<Accept, Error> {
    if c.byte()? != 0x11 {
        return Err(Error::InvalidProfile);
    }
    let rule = c.lve()?;
    // QRI, length (6), create/default/count=1, bidirectional filter id 0,
    // component length 1, match-all, precedence 255, QFI.
    if rule.len() != 9
        || rule[0] == 0
        || rule[1..8] != [0, 6, 0x31, 0x30, 1, 1, 255]
        || !(1..=63).contains(&rule[8])
    {
        return Err(Error::InvalidRule);
    }
    let ambr = c.lv()?;
    if ambr.len() != 6 {
        return Err(Error::IncorrectLength);
    }
    let downlink = Ambr::decode(&ambr[..3])?;
    let uplink = Ambr::decode(&ambr[3..])?;
    let mut ipv4 = None;
    let mut dnn = None;
    let mut snssai = None;
    while !c.0.is_empty() {
        let ie = c.byte()?;
        match ie {
            0x29 => {
                if ipv4.is_some() {
                    return Err(Error::DuplicateIe(ie));
                }
                let v = c.lv()?;
                if v.len() != 5 || v[0] != 1 {
                    return Err(Error::InvalidProfile);
                }
                ipv4 = Some([v[1], v[2], v[3], v[4]]);
            }
            0x22 => {
                if snssai.is_some() {
                    return Err(Error::DuplicateIe(ie));
                }
                let v = c.lv()?;
                let slice = match v {
                    [sst] => Snssai {
                        sst: *sst,
                        sd: None,
                    },
                    [sst, a, b, c] => Snssai {
                        sst: *sst,
                        sd: Some([*a, *b, *c]),
                    },
                    _ => return Err(Error::InvalidSnssai),
                };
                slice.validate()?;
                snssai = Some(slice);
            }
            0x7b => {
                if options.is_some() {
                    return Err(Error::DuplicateIe(ie));
                }
                *options = Some(pco::Options::Response(pco::Response::decode_value(
                    c.lve()?,
                )?));
            }
            0x25 => {
                if dnn.is_some() {
                    return Err(Error::DuplicateIe(ie));
                }
                dnn = Some(decode_dnn(c.lv()?)?);
            }
            _ => return Err(Error::UnsupportedIe(ie)),
        }
    }
    Ok(Accept {
        ipv4: ipv4.ok_or(Error::InvalidProfile)?,
        rule_id: rule[0],
        qfi: rule[8],
        downlink,
        uplink,
        dnn,
        snssai,
    })
}

fn encode_accept(a: &Accept, v: &mut Vec<u8>) -> Result<(), Error> {
    if a.rule_id == 0 || !(1..=63).contains(&a.qfi) {
        return Err(Error::InvalidRule);
    }
    v.extend([0x11, 0, 9, a.rule_id, 0, 6, 0x31, 0x30, 1, 1, 255, a.qfi, 6]);
    a.downlink.encode(v)?;
    a.uplink.encode(v)?;
    v.extend([0x29, 5, 1]);
    v.extend(a.ipv4);
    if let Some(slice) = a.snssai {
        slice.validate()?;
        v.extend([0x22, if slice.sd.is_some() { 4 } else { 1 }, slice.sst]);
        if let Some(sd) = slice.sd {
            v.extend(sd);
        }
    }
    if let Some(name) = &a.dnn {
        let bytes = encode_dnn(name)?;
        v.extend([0x25, bytes.len() as u8]);
        v.extend(bytes);
    }
    Ok(())
}

fn decode_optional_cause(c: &mut Cursor<'_>) -> Result<Option<u8>, Error> {
    if c.0.is_empty() {
        return Ok(None);
    }
    let ie = c.byte()?;
    if ie != 0x59 {
        return Err(Error::UnsupportedIe(ie));
    }
    let value = cause(c.byte()?)?;
    c.done()?;
    Ok(Some(value))
}

/// 5GSM capability (TS 24.501 v15.3.0 §9.11.4.1): these are UE
/// advertisements, not requests to activate reflective QoS or IPv6.
/// Validate the supported root bits and all spare octets. The minimal lab
/// profile does not negotiate either optional feature.
fn validate_5gsm_capability(data: &[u8]) -> Result<(), Error> {
    if !(1..=13).contains(&data.len()) {
        return Err(Error::IncorrectLength);
    }
    if data[0] & !0x03 != 0 || data[1..].iter().any(|b| *b != 0) {
        return Err(Error::InvalidProfile);
    }
    Ok(())
}

impl SessionMessage {
    pub fn decode(packet: &[u8]) -> Result<Self, Error> {
        Self::decode_with_epco(packet).map(|x| x.0)
    }
    /// Parse the optional ePCO without destroying information needed by SMF.
    pub fn decode_with_epco(packet: &[u8]) -> Result<(Self, Option<pco::Options>), Error> {
        if packet.len() > MAX_PACKET_LEN {
            return Err(Error::TooLong);
        }
        let (header, raw) = Header::decode(packet).map_err(Error::Header)?;
        let Header::Session {
            pdu_session_id: session_id,
            transaction_id,
            message_type,
        } = header
        else {
            return Err(Error::WrongDiscriminator);
        };
        validate_ids(session_id, transaction_id, message_type)?;
        let mut c = Cursor(raw);
        let mut options = None;
        let body = match message_type {
            0xc1 => {
                let integrity_uplink = IntegrityRate::decode(c.byte()?)?;
                let integrity_downlink = IntegrityRate::decode(c.byte()?)?;
                // Explicit IPv4, SSC1 required by this profile; IE order immaterial.
                let mut ipv4 = false;
                let mut ssc = false;
                let mut capability = false;
                let mut epco = false;
                while !c.0.is_empty() {
                    let ie = c.byte()?;
                    match ie {
                        0x91 if !ipv4 => ipv4 = true,
                        0xa1 if !ssc => ssc = true,
                        0x28 if !capability => {
                            validate_5gsm_capability(c.lv()?)?;
                            capability = true;
                        }
                        0x7b if !epco => {
                            options =
                                Some(pco::Options::Request(pco::Request::decode_value(c.lve()?)?));
                            epco = true;
                        }
                        0x91 | 0xa1 | 0x28 | 0x7b => return Err(Error::DuplicateIe(ie)),
                        _ => return Err(Error::UnsupportedIe(ie)),
                    }
                }
                if !ipv4 || !ssc {
                    return Err(Error::InvalidProfile);
                }
                Body::EstablishmentRequest {
                    integrity_uplink,
                    integrity_downlink,
                }
            }
            0xc2 => Body::EstablishmentAccept(decode_accept(&mut c, &mut options)?),
            0xc3 => Body::EstablishmentReject {
                cause: cause(c.byte()?)?,
            },
            0xd1 => Body::ReleaseRequest {
                cause: decode_optional_cause(&mut c)?,
            },
            0xd2 => Body::ReleaseReject {
                cause: cause(c.byte()?)?,
            },
            0xd3 => Body::ReleaseCommand {
                cause: cause(c.byte()?)?,
            },
            0xd4 => Body::ReleaseComplete {
                cause: decode_optional_cause(&mut c)?,
            },
            other => return Err(Error::UnsupportedMessage(other)),
        };
        c.done()?;
        Ok((
            Self {
                session_id,
                transaction_id,
                body,
            },
            options,
        ))
    }
    /// Append one explicit ePCO TLV-E IE, consistent with request/accept type.
    pub fn encode_with_epco(&self, options: Option<pco::Options>) -> Result<Vec<u8>, Error> {
        let mut packet = self.encode()?;
        if let Some(options) = options {
            let value = match (&self.body, options) {
                (Body::EstablishmentRequest { .. }, pco::Options::Request(r)) => {
                    r.encode_value()?
                }
                (Body::EstablishmentAccept(_), pco::Options::Response(r)) => r.encode_value()?,
                _ => return Err(Error::InvalidProfile),
            };
            packet.push(0x7b);
            packet.extend((value.len() as u16).to_be_bytes());
            packet.extend(value);
        }
        if packet.len() > MAX_PACKET_LEN {
            return Err(Error::TooLong);
        }
        Ok(packet)
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut v = Vec::new();
        let message_type = match &self.body {
            Body::EstablishmentRequest {
                integrity_uplink,
                integrity_downlink,
            } => {
                v.extend([
                    integrity_uplink.wire(),
                    integrity_downlink.wire(),
                    0x91,
                    0xa1,
                ]);
                0xc1
            }
            Body::EstablishmentAccept(a) => {
                encode_accept(a, &mut v)?;
                0xc2
            }
            Body::EstablishmentReject { cause: val } => {
                v.push(cause(*val)?);
                0xc3
            }
            Body::ReleaseRequest { cause: val } | Body::ReleaseComplete { cause: val } => {
                if let Some(val) = val {
                    v.extend([0x59, cause(*val)?]);
                }
                if matches!(&self.body, Body::ReleaseRequest { .. }) {
                    0xd1
                } else {
                    0xd4
                }
            }
            Body::ReleaseReject { cause: val } => {
                v.push(cause(*val)?);
                0xd2
            }
            Body::ReleaseCommand { cause: val } => {
                v.push(cause(*val)?);
                0xd3
            }
        };
        validate_ids(self.session_id, self.transaction_id, message_type)?;
        let packet = Header::Session {
            pdu_session_id: self.session_id,
            transaction_id: self.transaction_id,
            message_type,
        }
        .encode(&v);
        if packet.len() > MAX_PACKET_LEN {
            return Err(Error::TooLong);
        }
        Ok(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const REQUEST: &[u8] = &[0x2e, 5, 1, 0xc1, 0xff, 0, 0x91, 0xa1];
    const ACCEPT: &[u8] = &[
        0x2e, 5, 1, 0xc2, 0x11, 0, 9, 1, 0, 6, 0x31, 0x30, 1, 1, 255, 9, 6, 6, 0, 100, 6, 0, 50,
        0x29, 5, 1, 192, 0, 2, 10, 0x22, 4, 1, 0, 0, 1, 0x25, 9, 8, b'i', b'n', b't', b'e', b'r',
        b'n', b'e', b't',
    ];
    #[test]
    fn request_exact_wire() {
        let msg = SessionMessage {
            session_id: 5,
            transaction_id: 1,
            body: Body::EstablishmentRequest {
                integrity_uplink: IntegrityRate::Full,
                integrity_downlink: IntegrityRate::Kbps64,
            },
        };
        assert_eq!(msg.encode().unwrap(), REQUEST);
        assert_eq!(SessionMessage::decode(REQUEST).unwrap(), msg);
    }
    #[test]
    fn independent_ueransim_establishment_request_optional_ies() {
        // Actual synthetic UERANSIM wire trace: capability and ePCO NAS IPv4
        // address allocation + IPv4 DNS request. Decode into minimal supported
        // semantic profile, encoder intentionally emits canonical minimal IEs.
        const CAPTURE: &[u8] = &[
            0x2e, 0x01, 0x01, 0xc1, 0xff, 0xff, 0x91, 0xa1, 0x28, 0x01, 0x00, 0x7b, 0x00, 0x07,
            0x80, 0x00, 0x0a, 0x00, 0x00, 0x0d, 0x00,
        ];
        let decoded = SessionMessage::decode(CAPTURE).unwrap();
        assert_eq!(
            decoded,
            SessionMessage {
                session_id: 1,
                transaction_id: 1,
                body: Body::EstablishmentRequest {
                    integrity_uplink: IntegrityRate::Full,
                    integrity_downlink: IntegrityRate::Full
                }
            }
        );
        for n in 0..CAPTURE.len() {
            // Optional IEs can be entirely absent at these boundaries only.
            if n != 8 && n != 11 {
                assert!(
                    SessionMessage::decode(&CAPTURE[..n]).is_err(),
                    "unexpected prefix {n}"
                );
            }
        }
        for (index, value) in [
            (9, 0),
            (10, 0x80),
            (13, 6),
            (14, 0),
            (16, 0xff),
            (17, 2),
            (19, 0xff),
            (20, 1),
        ] {
            let mut invalid = CAPTURE.to_vec();
            invalid[index] = value;
            assert!(
                SessionMessage::decode(&invalid).is_err(),
                "invalid byte {index}"
            );
        }
        let mut duplicate = CAPTURE.to_vec();
        duplicate.extend(&CAPTURE[8..11]);
        assert_eq!(
            SessionMessage::decode(&duplicate),
            Err(Error::DuplicateIe(0x28))
        );
        duplicate = CAPTURE.to_vec();
        duplicate.extend(&CAPTURE[11..]);
        assert_eq!(
            SessionMessage::decode(&duplicate),
            Err(Error::DuplicateIe(0x7b))
        );
        let mut duplicate_container = CAPTURE.to_vec();
        duplicate_container[19] = 0x0a;
        assert_eq!(
            SessionMessage::decode(&duplicate_container),
            Err(Error::DuplicateIe(0x7b))
        );
        let mut unknown = CAPTURE.to_vec();
        unknown.push(0x29);
        assert_eq!(
            SessionMessage::decode(&unknown),
            Err(Error::UnsupportedIe(0x29))
        );
    }
    #[test]
    fn accept_exact_wire() {
        let msg = SessionMessage {
            session_id: 5,
            transaction_id: 1,
            body: Body::EstablishmentAccept(Accept {
                ipv4: [192, 0, 2, 10],
                rule_id: 1,
                qfi: 9,
                downlink: Ambr {
                    unit: 6,
                    value: 100,
                },
                uplink: Ambr { unit: 6, value: 50 },
                dnn: Some("internet".into()),
                snssai: Some(Snssai {
                    sst: 1,
                    sd: Some([0, 0, 1]),
                }),
            }),
        };
        assert_eq!(msg.encode().unwrap(), ACCEPT);
        assert_eq!(SessionMessage::decode(ACCEPT).unwrap(), msg);
    }
    #[test]
    fn release_and_reject_exact_wire() {
        for (wire, body) in [
            (
                &[0x2e, 5, 1, 0xc3, 26][..],
                Body::EstablishmentReject { cause: 26 },
            ),
            (
                &[0x2e, 5, 1, 0xd1][..],
                Body::ReleaseRequest { cause: None },
            ),
            (
                &[0x2e, 5, 1, 0xd2, 31][..],
                Body::ReleaseReject { cause: 31 },
            ),
            (
                &[0x2e, 5, 1, 0xd3, 36][..],
                Body::ReleaseCommand { cause: 36 },
            ),
            (
                &[0x2e, 5, 1, 0xd4, 0x59, 96][..],
                Body::ReleaseComplete { cause: Some(96) },
            ),
            (
                &[0x2e, 5, 1, 0xd4][..],
                Body::ReleaseComplete { cause: None },
            ),
        ] {
            let msg = SessionMessage {
                session_id: 5,
                transaction_id: 1,
                body,
            };
            assert_eq!(msg.encode().unwrap(), wire);
            assert_eq!(SessionMessage::decode(wire).unwrap(), msg);
        }
    }
    #[test]
    fn bounds_and_ids() {
        for i in 0..REQUEST.len() {
            assert!(SessionMessage::decode(&REQUEST[..i]).is_err());
        }
        for i in 0..29 {
            assert!(SessionMessage::decode(&ACCEPT[..i]).is_err());
        }
        assert_eq!(SessionMessage::decode(&[0; 257]), Err(Error::TooLong));
        assert_eq!(
            SessionMessage::decode(&[0x2e, 0, 1, 0xd1]),
            Err(Error::InvalidSessionId)
        );
        assert_eq!(
            SessionMessage::decode(&[0x2e, 16, 1, 0xd1]),
            Err(Error::InvalidSessionId)
        );
        assert_eq!(
            SessionMessage::decode(&[0x2e, 1, 0, 0xd1]),
            Err(Error::InvalidTransactionId)
        );
        assert!(SessionMessage::decode(&[0x2e, 1, 0, 0xd3, 36]).is_ok());
        assert_eq!(
            SessionMessage::decode(&[0x2e, 1, 255, 0xd3, 36]),
            Err(Error::InvalidTransactionId)
        );
        assert_eq!(
            SessionMessage::decode(&[0x7e, 0, 0x41]),
            Err(Error::WrongDiscriminator)
        );
    }
    #[test]
    fn bad_rule_lengths_and_qfi() {
        for (i, value) in [
            (5, 0xff),
            (6, 8),
            (7, 0),
            (9, 5),
            (10, 0x30),
            (11, 0x10),
            (12, 0),
            (13, 2),
            (14, 80),
            (15, 0),
            (15, 64),
        ] {
            let mut wire = ACCEPT.to_vec();
            wire[i] = value;
            assert!(SessionMessage::decode(&wire).is_err(), "index {i}");
        }
        for (i, value) in [
            (16, 5),
            (17, 0),
            (17, 26),
            (18, 0),
            (23, 0x28),
            (24, 4),
            (25, 2),
        ] {
            let mut wire = ACCEPT.to_vec();
            wire[i] = value;
            // For AMBR 18 originally zero; changing only that byte is not invalid.
            if i != 18 {
                assert!(SessionMessage::decode(&wire).is_err(), "index {i}");
            }
        }
    }
    #[test]
    fn optional_ie_and_profile_refusals() {
        let mut wire = REQUEST.to_vec();
        wire.push(0x91);
        assert_eq!(SessionMessage::decode(&wire), Err(Error::DuplicateIe(0x91)));
        let mut wire = REQUEST.to_vec();
        wire.push(0x7b);
        assert_eq!(SessionMessage::decode(&wire), Err(Error::Truncated));
        let mut wire = ACCEPT.to_vec();
        wire.extend([0x29, 5, 1, 192, 0, 2, 10]);
        assert_eq!(SessionMessage::decode(&wire), Err(Error::DuplicateIe(0x29)));
        let mut wire = ACCEPT.to_vec();
        wire.extend([0x7b, 0, 1, 0]);
        assert_eq!(SessionMessage::decode(&wire), Err(Error::InvalidProfile));
        assert_eq!(
            SessionMessage::decode(&[0x2e, 1, 1, 0xc3, 0]),
            Err(Error::InvalidCause)
        );
    }
    #[test]
    fn dnn_and_slice_validation() {
        for name in [
            "",
            "foo..bar",
            "-foo",
            "bad_thing",
            "test.",
            "racx",
            "foo.gprs",
        ] {
            assert!(encode_dnn(name).is_err());
        }
        assert_eq!(
            encode_dnn("data.lab").unwrap(),
            [4, b'd', b'a', b't', b'a', 3, b'l', b'a', b'b']
        );
        assert_eq!(
            decode_dnn(&[4, b'd', b'a', b't']).unwrap_err(),
            Error::Truncated
        );
        assert!(Snssai { sst: 0, sd: None }.validate().is_err());
        assert!(Snssai {
            sst: 1,
            sd: Some([255; 3])
        }
        .validate()
        .is_err());
    }
    #[test]
    fn bounded_arbitrary_input_never_panics() {
        let mut state = 0x3e67_a29bu32;
        for len in 0..=257 {
            let mut packet = Vec::with_capacity(len);
            for _ in 0..len {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                packet.push((state >> 24) as u8);
            }
            if len >= 4 {
                packet[..4].copy_from_slice(&[0x2e, 5, 1, 0xc2]);
            }
            let _ = SessionMessage::decode(&packet);
        }
    }
    #[test]
    fn pcscf_ipv4_epco_exact_wire_and_directional_checks() {
        use pco::{Options, Request, Response};
        use std::net::Ipv4Addr;
        let request = SessionMessage::decode(REQUEST).unwrap();
        let w = request
            .encode_with_epco(Some(Options::Request(Request {
                pcscf_ipv4: true,
                dns_ipv4: true,
                ims_signaling: true,
                nas_ipv4: false,
            })))
            .unwrap();
        assert_eq!(
            &w[REQUEST.len()..],
            &[0x7b, 0, 10, 0x80, 0, 2, 0, 0, 0x0c, 0, 0, 0x0d, 0]
        );
        let (_, opt) = SessionMessage::decode_with_epco(&w).unwrap();
        assert!(
            matches!(opt,Some(Options::Request(r)) if r.pcscf_ipv4&&r.dns_ipv4&&r.ims_signaling)
        );
        let accept = SessionMessage::decode(ACCEPT).unwrap();
        let response = Response::new(Ipv4Addr::new(10, 45, 0, 5)).unwrap();
        let w = accept
            .encode_with_epco(Some(Options::Response(response)))
            .unwrap();
        assert_eq!(
            &w[ACCEPT.len()..],
            &[0x7b, 0, 8, 0x80, 0, 0x0c, 4, 10, 45, 0, 5]
        );
        assert_eq!(
            SessionMessage::decode_with_epco(&w).unwrap().1,
            Some(Options::Response(response))
        );
        assert!(request
            .encode_with_epco(Some(Options::Response(response)))
            .is_err());
        assert!(Response::new(Ipv4Addr::LOCALHOST).is_err());
        assert!(Request::decode_value(&[0x80, 0, 0x0c, 4, 10, 45, 0, 5]).is_err());
        assert!(Response::decode_value(&[0x80, 0, 0x0c, 0]).is_err());
        assert!(Request::decode_value(&[0x80, 0, 0x0c, 0, 0, 0x0c, 0]).is_err());
        let r = Request {
            pcscf_ipv4: true,
            ..Request::default()
        };
        let ip = Some(response.pcscf_ipv4);
        assert_eq!(pco::negotiate(r, "ims", true, ip).unwrap(), Some(response));
        assert_eq!(pco::negotiate(r, "internet", true, ip).unwrap(), None);
        assert_eq!(pco::negotiate(r, "ims", false, ip).unwrap(), None);
        assert_eq!(
            pco::negotiate(Request::default(), "ims", true, ip).unwrap(),
            None
        );
    }
}
