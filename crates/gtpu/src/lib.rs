#![forbid(unsafe_code)]
//! Bounded GTPv1-U codec for laboratory fixtures only. No tunnel or peer state.
//! TS 29.281 v18.4.0 §§5, 7, 8; TS 38.415 v17.1.0 §5.5.2.

pub const MAX_PACKET: usize = 65535;
pub const MAX_EXTENSIONS: usize = 16;
pub const PDU_SESSION_CONTAINER: u8 = 0x85;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    EchoRequest,
    EchoResponse,
    GPdu,
}
impl Kind {
    fn value(self) -> u8 {
        match self {
            Self::EchoRequest => 1,
            Self::EchoResponse => 2,
            Self::GPdu => 255,
        }
    }
    fn decode(v: u8) -> Result<Self, Error> {
        match v {
            1 => Ok(Self::EchoRequest),
            2 => Ok(Self::EchoResponse),
            255 => Ok(Self::GPdu),
            _ => Err(Error::UnsupportedMessage(v)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    TooLong,
    Truncated,
    LengthMismatch,
    BadVersionOrProtocol,
    UnsupportedMessage(u8),
    BadExtensionChain,
    TooManyExtensions,
    UnsupportedExtension(u8),
    UnsupportedContainer,
    DuplicateContainer,
    InvalidEcho,
    MissingPayload,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Downlink,
    Uplink,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    pub direction: Direction,
    pub qfi: u8,
    pub reflective_qos: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Extension<'a> {
    pub kind: u8,
    pub content: &'a [u8],
}

impl Extension<'_> {
    /// Only minimal two-octet (no optional timing, PPP, sequence etc.) 38.415 content.
    pub fn session_info(&self) -> Result<Option<SessionInfo>, Error> {
        if self.kind != PDU_SESSION_CONTAINER {
            return Ok(None);
        }
        if self.content.len() != 2 {
            return Err(Error::UnsupportedContainer);
        }
        let (a, b) = (self.content[0], self.content[1]);
        let direction = match a {
            0 if b & 0x80 == 0 => Direction::Downlink,
            0x10 if b & 0xc0 == 0 => Direction::Uplink,
            _ => return Err(Error::UnsupportedContainer),
        };
        Ok(Some(SessionInfo {
            direction,
            qfi: b & 0x3f,
            reflective_qos: direction == Direction::Downlink && b & 0x40 != 0,
        }))
    }
}

/// Payload and opaque extension bytes are intentionally not Debug-formatted.
pub struct Packet<'a> {
    pub kind: Kind,
    pub teid: u32,
    pub sequence: Option<u16>,
    pub n_pdu: Option<u8>,
    pub extensions: Vec<Extension<'a>>,
    pub payload: &'a [u8],
}

fn validate_extension(ext: Extension<'_>) -> Result<(), Error> {
    let n = ext.content.len();
    if !(2..=1018).contains(&n) || (n + 2) % 4 != 0 || ext.kind == 0 {
        return Err(Error::BadExtensionChain);
    }
    if ext.kind == PDU_SESSION_CONTAINER {
        ext.session_info()?;
    } else if ext.kind & 0x80 != 0 || matches!(ext.kind, 1 | 2) {
        // Conservative lab endpoint restriction: no unsupported comprehension-required
        // type or reserved control-plane-only type. Notification generation is out of scope.
        return Err(Error::UnsupportedExtension(ext.kind));
    }
    Ok(())
}

impl<'a> Packet<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_PACKET {
            return Err(Error::TooLong);
        }
        if bytes.len() < 8 {
            return Err(Error::Truncated);
        }
        let flags = bytes[0];
        if flags & 0xf0 != 0x30 {
            return Err(Error::BadVersionOrProtocol);
        }
        let kind = Kind::decode(bytes[1])?;
        let length = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        if bytes.len() != 8 + length {
            return Err(Error::LengthMismatch);
        }
        let teid = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let (e, s, pn) = (flags & 4 != 0, flags & 2 != 0, flags & 1 != 0);
        let mut offset = 8;
        let (mut next, sequence, n_pdu) = if e || s || pn {
            let fields = bytes.get(offset..offset + 4).ok_or(Error::Truncated)?;
            offset += 4;
            // Unused optional values not interpreted as per TS 29.281.
            (
                if e { fields[3] } else { 0 },
                s.then_some(u16::from_be_bytes([fields[0], fields[1]])),
                pn.then_some(fields[2]),
            )
        } else {
            (0, None, None)
        };
        if e && next == 0 {
            return Err(Error::BadExtensionChain);
        }
        let mut extensions = Vec::new();
        let mut container_seen = false;
        while next != 0 {
            if extensions.len() >= MAX_EXTENSIONS {
                return Err(Error::TooManyExtensions);
            }
            let units = *bytes.get(offset).ok_or(Error::Truncated)? as usize;
            if units == 0 {
                return Err(Error::BadExtensionChain);
            }
            let end = offset + units * 4;
            let field = bytes.get(offset..end).ok_or(Error::Truncated)?;
            let ext = Extension {
                kind: next,
                content: &field[1..field.len() - 1],
            };
            validate_extension(ext)?;
            if next == PDU_SESSION_CONTAINER {
                if container_seen {
                    return Err(Error::DuplicateContainer);
                }
                container_seen = true;
            }
            next = field[field.len() - 1];
            offset = end;
            extensions.push(ext);
        }
        let result = Self {
            kind,
            teid,
            sequence,
            n_pdu,
            extensions,
            payload: &bytes[offset..],
        };
        result.validate()?;
        Ok(result)
    }

    fn validate(&self) -> Result<(), Error> {
        if self.extensions.len() > MAX_EXTENSIONS {
            return Err(Error::TooManyExtensions);
        }
        let mut container_seen = false;
        for &ext in &self.extensions {
            validate_extension(ext)?;
            if ext.kind == PDU_SESSION_CONTAINER {
                if container_seen {
                    return Err(Error::DuplicateContainer);
                }
                container_seen = true;
            }
        }
        match self.kind {
            Kind::GPdu if self.payload.is_empty() => Err(Error::MissingPayload),
            Kind::GPdu => Ok(()),
            _ => {
                if self.teid != 0
                    || self.sequence.is_none()
                    || self.n_pdu.is_some()
                    || !self.extensions.is_empty()
                {
                    return Err(Error::InvalidEcho);
                }
                match self.kind {
                    Kind::EchoRequest if self.payload.is_empty() => Ok(()),
                    // Receiver ignores obsolete counter; sender canonicalizes to zero.
                    Kind::EchoResponse if self.payload.len() == 2 && self.payload[0] == 14 => {
                        Ok(())
                    }
                    _ => Err(Error::InvalidEcho),
                }
            }
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let e = !self.extensions.is_empty();
        let s = self.sequence.is_some();
        let pn = self.n_pdu.is_some();
        let optional: usize = if e || s || pn { 4 } else { 0 };
        let ext_len: usize = self.extensions.iter().map(|x| x.content.len() + 2).sum();
        let length = optional
            .checked_add(ext_len)
            .and_then(|x| x.checked_add(self.payload.len()))
            .ok_or(Error::TooLong)?;
        if length > MAX_PACKET - 8 {
            return Err(Error::TooLong);
        }
        let mut bytes = Vec::with_capacity(8 + length);
        bytes.extend_from_slice(&[
            0x30 | ((e as u8) << 2) | ((s as u8) << 1) | pn as u8,
            self.kind.value(),
        ]);
        bytes.extend_from_slice(&(length as u16).to_be_bytes());
        bytes.extend_from_slice(&self.teid.to_be_bytes());
        if optional != 0 {
            bytes.extend_from_slice(&self.sequence.unwrap_or(0).to_be_bytes());
            bytes.push(self.n_pdu.unwrap_or(0));
            bytes.push(self.extensions.first().map_or(0, |x| x.kind));
        }
        for (i, ext) in self.extensions.iter().enumerate() {
            bytes.push(((ext.content.len() + 2) / 4) as u8);
            bytes.extend_from_slice(ext.content);
            bytes.push(self.extensions.get(i + 1).map_or(0, |x| x.kind));
        }
        if self.kind == Kind::EchoResponse {
            bytes.extend_from_slice(&[14, 0]);
        } else {
            bytes.extend_from_slice(self.payload);
        }
        Ok(bytes)
    }

    pub fn echo_request(sequence: u16) -> Packet<'static> {
        Packet {
            kind: Kind::EchoRequest,
            teid: 0,
            sequence: Some(sequence),
            n_pdu: None,
            extensions: Vec::new(),
            payload: &[],
        }
    }

    pub fn echo_response(sequence: u16) -> Packet<'static> {
        Packet {
            kind: Kind::EchoResponse,
            teid: 0,
            sequence: Some(sequence),
            n_pdu: None,
            extensions: Vec::new(),
            payload: &[14, 0],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const GPDU: &[u8] = &[0x30, 0xff, 0, 2, 0, 0, 0, 1, 0xaa, 0xbb];
    const QFI: &[u8] = &[
        0x34, 0xff, 0, 9, 0, 0, 0, 1, 0, 0, 0, 0x85, 1, 0x10, 9, 0, 0xaa,
    ];

    #[test]
    fn bare_gpdu_roundtrip() {
        let p = Packet::decode(GPDU).unwrap();
        assert_eq!((p.kind, p.teid, p.sequence), (Kind::GPdu, 1, None));
        assert_eq!(p.payload, &[0xaa, 0xbb]);
        assert_eq!(p.encode().unwrap(), GPDU);
    }
    #[test]
    fn minimal_uplink_container() {
        let p = Packet::decode(QFI).unwrap();
        assert_eq!(
            p.extensions[0].session_info().unwrap(),
            Some(SessionInfo {
                direction: Direction::Uplink,
                qfi: 9,
                reflective_qos: false
            })
        );
        assert_eq!(p.encode().unwrap(), QFI);
    }
    #[test]
    fn downlink_reflective_qos_and_extension_chain() {
        let p = Packet {
            kind: Kind::GPdu,
            teid: 42,
            sequence: Some(123),
            n_pdu: Some(7),
            extensions: vec![
                Extension {
                    kind: 0x85,
                    content: &[0, 0x45],
                },
                Extension {
                    kind: 0x40,
                    content: &[0, 1],
                },
            ],
            payload: &[0xde, 0xad],
        };
        let bytes = p.encode().unwrap();
        let decoded = Packet::decode(&bytes).unwrap();
        assert_eq!(decoded.sequence, Some(123));
        assert_eq!(decoded.n_pdu, Some(7));
        assert_eq!(decoded.extensions.len(), 2);
        assert_eq!(
            decoded.extensions[0].session_info().unwrap(),
            Some(SessionInfo {
                direction: Direction::Downlink,
                qfi: 5,
                reflective_qos: true
            })
        );
        assert_eq!(decoded.encode().unwrap(), bytes);
    }
    #[test]
    fn echo_vectors_and_obsolete_counter() {
        let req = [0x32, 1, 0, 4, 0, 0, 0, 0, 0, 42, 0, 0];
        let resp = [0x32, 2, 0, 6, 0, 0, 0, 0, 0, 42, 0, 0, 14, 0];
        assert_eq!(Packet::echo_request(42).encode().unwrap(), req);
        assert_eq!(Packet::echo_response(42).encode().unwrap(), resp);
        assert_eq!(Packet::decode(&req).unwrap().sequence, Some(42));
        let mut old = resp;
        old[13] = 17;
        assert_eq!(Packet::decode(&old).unwrap().encode().unwrap(), resp);
    }
    #[test]
    fn every_truncation_rejected() {
        for bytes in [GPDU, QFI] {
            for n in 0..bytes.len() {
                assert!(Packet::decode(&bytes[..n]).is_err());
            }
        }
    }
    #[test]
    fn bad_extension_and_header_rejected() {
        for (offset, value) in [
            (0, 0x54),
            (11, 0),
            (11, 0x84),
            (12, 0),
            (13, 0x11),
            (15, 0x85),
        ] {
            let mut p = QFI.to_vec();
            p[offset] = value;
            assert!(Packet::decode(&p).is_err());
        }
        let mut p = QFI.to_vec();
        p.push(0);
        assert_eq!(Packet::decode(&p).err(), Some(Error::LengthMismatch));
    }
    #[test]
    fn bad_echo_rejected() {
        let mut p = Packet::echo_request(1).encode().unwrap();
        p[7] = 1;
        assert_eq!(Packet::decode(&p).err(), Some(Error::InvalidEcho));
        let mut p = Packet::echo_response(1).encode().unwrap();
        p[12] = 15;
        assert_eq!(Packet::decode(&p).err(), Some(Error::InvalidEcho));
    }
    #[test]
    fn bounds_on_encoder() {
        let mut p = Packet {
            kind: Kind::GPdu,
            teid: 1,
            sequence: None,
            n_pdu: None,
            extensions: vec![
                Extension {
                    kind: 0x40,
                    content: &[0, 0]
                };
                17
            ],
            payload: &[1],
        };
        assert_eq!(p.encode().err(), Some(Error::TooManyExtensions));
        p.extensions.clear();
        let huge = vec![0; MAX_PACKET];
        p.payload = &huge;
        assert_eq!(p.encode().err(), Some(Error::TooLong));
    }
}
