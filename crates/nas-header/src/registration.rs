//! Plain 5GS Registration Request framing, TS 24.501 v18.11.1 §8.2.6,
//! §9.11.3.4, §9.11.3.7 and §9.11.3.32.
//! No subscriber authentication or identity semantics are inferred from successful parsing.

use crate::Header;
use std::fmt;

pub const MESSAGE_TYPE: u8 = 0x41;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationKind {
    Initial,
    MobilityUpdate,
    PeriodicUpdate,
    Emergency,
    SnpnOnboarding,
    DisasterMobilityUpdate,
    DisasterInitial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrationType(u8);

impl RegistrationType {
    pub fn new(kind: RegistrationKind, follow_on: bool) -> Self {
        let ty = match kind {
            RegistrationKind::Initial => 1,
            RegistrationKind::MobilityUpdate => 2,
            RegistrationKind::PeriodicUpdate => 3,
            RegistrationKind::Emergency => 4,
            RegistrationKind::SnpnOnboarding => 5,
            RegistrationKind::DisasterMobilityUpdate => 6,
            RegistrationKind::DisasterInitial => 7,
        };
        Self(ty | (u8::from(follow_on) << 3))
    }

    /// The unassigned value 0 is interpreted as initial registration at the network.
    pub fn kind(self) -> RegistrationKind {
        match self.0 & 7 {
            0 | 1 => RegistrationKind::Initial,
            2 => RegistrationKind::MobilityUpdate,
            3 => RegistrationKind::PeriodicUpdate,
            4 => RegistrationKind::Emergency,
            5 => RegistrationKind::SnpnOnboarding,
            6 => RegistrationKind::DisasterMobilityUpdate,
            _ => RegistrationKind::DisasterInitial,
        }
    }

    pub fn follow_on_pending(self) -> bool {
        self.0 & 8 != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySetId(u8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextKind {
    Native,
    Mapped,
}

impl KeySetId {
    pub const NO_KEY: Self = Self(7);

    pub fn new(id: u8, context: ContextKind) -> Result<Self, Error> {
        if id > 6 {
            return Err(Error::InvalidKeySetId);
        }
        Ok(Self(
            id | if context == ContextKind::Mapped { 8 } else { 0 },
        ))
    }

    pub fn identifier(self) -> Option<u8> {
        let id = self.0 & 7;
        (id != 7).then_some(id)
    }

    pub fn context(self) -> Option<ContextKind> {
        self.identifier().map(|_| {
            if self.0 & 8 == 0 {
                ContextKind::Native
            } else {
                ContextKind::Mapped
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Header(crate::Error),
    NotRegistrationRequest,
    TruncatedMandatoryFields,
    InvalidKeySetId,
    InvalidIdentityLength,
    TruncatedIdentity,
    TruncatedOptionalIe { offset: usize },
    UnsupportedOptionalIe { iei: u8, offset: usize },
    InvalidOptionalLength { iei: u8, offset: usize },
}

/// Decoded wire envelope. The mobile identity is deliberately opaque until the
/// identity codec is implemented. Optional IEs are checked for framing only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RegistrationRequest<'a> {
    pub registration_type: RegistrationType,
    pub key_set: KeySetId,
    identity: &'a [u8],
    optional: &'a [u8],
}

// Avoid accidental disclosure of identity bytes in errors and routine diagnostics.
impl fmt::Debug for RegistrationRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationRequest")
            .field("registration_type", &self.registration_type)
            .field("key_set", &self.key_set)
            .field("identity_length", &self.identity.len())
            .field("optional_length", &self.optional.len())
            .finish()
    }
}

impl<'a> RegistrationRequest<'a> {
    pub fn new(
        registration_type: RegistrationType,
        key_set: KeySetId,
        identity: &'a [u8],
        optional: &'a [u8],
    ) -> Result<Self, Error> {
        // Mandatory LV-E (two-octet length, at least four value octets in this message).
        if !(4..=u16::MAX as usize).contains(&identity.len()) {
            return Err(Error::InvalidIdentityLength);
        }
        for ie in OptionalIes::new(optional) {
            ie?;
        }
        Ok(Self {
            registration_type,
            key_set,
            identity,
            optional,
        })
    }

    pub fn decode(packet: &'a [u8]) -> Result<Self, Error> {
        let (header, payload) = Header::decode(packet).map_err(Error::Header)?;
        if header
            != (Header::Mobility {
                message_type: MESSAGE_TYPE,
            })
        {
            return Err(Error::NotRegistrationRequest);
        }
        let [flags, hi, lo, tail @ ..] = payload else {
            return Err(Error::TruncatedMandatoryFields);
        };
        let length = u16::from_be_bytes([*hi, *lo]) as usize;
        if length < 4 {
            return Err(Error::InvalidIdentityLength);
        }
        let (identity, optional) = tail
            .split_at_checked(length)
            .ok_or(Error::TruncatedIdentity)?;
        Self::new(
            RegistrationType(flags & 0x0f),
            KeySetId(flags >> 4),
            identity,
            optional,
        )
    }

    pub fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(3 + self.identity.len() + self.optional.len());
        bytes.push((self.key_set.0 << 4) | self.registration_type.0);
        bytes.extend_from_slice(&(self.identity.len() as u16).to_be_bytes());
        bytes.extend_from_slice(self.identity);
        bytes.extend_from_slice(self.optional);
        Header::Mobility {
            message_type: MESSAGE_TYPE,
        }
        .encode(&bytes)
    }

    /// Raw value for future identity decoding; do not log this data.
    pub fn mobile_identity(self) -> &'a [u8] {
        self.identity
    }

    pub fn optional_ies(self) -> OptionalIes<'a> {
        OptionalIes::new(self.optional)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    HalfTv,
    Fixed(usize),
    Tlv { min: usize, max: usize },
    TlvE { min: usize, max: usize },
}

fn format(iei: u8) -> Option<Format> {
    use Format::*;
    // Supported subset from table 8.2.6.1.1; values are framing-level limits,
    // not semantic claims. Unknown formats are rejected rather than guessed.
    if matches!(iei & 0xf0, 0x80 | 0x90 | 0xa0 | 0xb0 | 0xc0) {
        return Some(HalfTv);
    }
    Some(match iei {
        0x10 => Tlv { min: 1, max: 13 }, // 5GMM capability
        0x2e => Tlv { min: 2, max: 8 },  // UE security capability
        0x2f => Tlv { min: 2, max: 72 }, // requested NSSAI
        0x52 => Fixed(6),                // last visited TAI
        0x17 => Tlv { min: 2, max: 13 }, // S1 UE network capability
        0x40 | 0x50 | 0x25 => Tlv { min: 2, max: 32 },
        0x2b | 0x18 | 0x51 | 0x53 => Tlv { min: 1, max: 1 },
        0x77 => TlvE { min: 11, max: 11 }, // additional GUTI
        0x70 | 0x71 | 0x7b => TlvE {
            min: 1,
            max: u16::MAX as usize,
        },
        0x74 => TlvE { min: 0, max: 808 },
        _ => return None,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OptionalIe<'a> {
    /// Half-octet IEIs use the upper nibble with a zero lower nibble.
    pub iei: u8,
    pub value: &'a [u8],
    pub half_value: Option<u8>,
}

impl fmt::Debug for OptionalIe<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OptionalIe")
            .field("iei", &self.iei)
            .field("value_length", &self.value.len())
            .field("half_value", &self.half_value)
            .finish()
    }
}

pub struct OptionalIes<'a> {
    rest: &'a [u8],
    offset: usize,
}

impl<'a> OptionalIes<'a> {
    fn new(rest: &'a [u8]) -> Self {
        Self { rest, offset: 0 }
    }

    fn take_next(&mut self) -> Result<OptionalIe<'a>, Error> {
        let (&iei, tail) = self.rest.split_first().expect("iterator checked nonempty");
        let offset = self.offset;
        let truncated = || Error::TruncatedOptionalIe { offset };
        let frame = format(iei).ok_or(Error::UnsupportedOptionalIe { iei, offset })?;
        if frame == Format::HalfTv {
            self.rest = tail;
            self.offset += 1;
            return Ok(OptionalIe {
                iei: iei & 0xf0,
                value: &[],
                half_value: Some(iei & 0x0f),
            });
        }
        let (length, prefix, data, min, max) = match frame {
            Format::Fixed(n) => (n, 1, tail, n, n),
            Format::Tlv { min, max } => {
                let (&len, after) = tail.split_first().ok_or_else(truncated)?;
                (usize::from(len), 2, after, min, max)
            }
            Format::TlvE { min, max } => {
                let [hi, lo, after @ ..] = tail else {
                    return Err(truncated());
                };
                (
                    usize::from(u16::from_be_bytes([*hi, *lo])),
                    3,
                    after,
                    min,
                    max,
                )
            }
            Format::HalfTv => unreachable!(),
        };
        if length < min || length > max {
            return Err(Error::InvalidOptionalLength { iei, offset });
        }
        let (value, after) = data.split_at_checked(length).ok_or_else(truncated)?;
        self.rest = after;
        self.offset += prefix + length;
        Ok(OptionalIe {
            iei,
            value,
            half_value: None,
        })
    }
}

impl<'a> Iterator for OptionalIes<'a> {
    type Item = Result<OptionalIe<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let result = self.take_next();
        if result.is_err() {
            self.rest = &[];
        }
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Artificial opaque identity bytes; not a valid subscriber identity.
    const FRAME: &[u8] = &[
        0x7e, 0, 0x41, 0x79, 0, 4, 1, 2, 3, 4, 0x10, 1, 0, 0x2e, 2, 0x80, 0x20, 0xb1, 0x71, 0, 1,
        0x55,
    ];

    #[test]
    fn registration_roundtrips_common_optional_ies() {
        let req = RegistrationRequest::decode(FRAME).unwrap();
        assert_eq!(req.registration_type.kind(), RegistrationKind::Initial);
        assert!(req.registration_type.follow_on_pending());
        assert_eq!(req.key_set.identifier(), None);
        assert_eq!(req.key_set.context(), None);
        assert_eq!(req.mobile_identity(), &[1, 2, 3, 4]);
        let ies: Vec<_> = req.optional_ies().collect::<Result<_, _>>().unwrap();
        assert_eq!(ies.len(), 4);
        assert_eq!(ies[1].iei, 0x2e);
        assert_eq!(ies[1].value, &[0x80, 0x20]);
        assert_eq!(ies[2].half_value, Some(1));
        assert_eq!(ies[3].value, &[0x55]);
        assert_eq!(req.encode(), FRAME);
    }

    #[test]
    fn no_key_context_and_reserved_registration_value_roundtrip() {
        let frame = [0x7e, 0, 0x41, 0xf0, 0, 4, 1, 2, 3, 4];
        let req = RegistrationRequest::decode(&frame).unwrap();
        assert_eq!(req.registration_type.kind(), RegistrationKind::Initial);
        assert_eq!(req.key_set.context(), None);
        assert_eq!(req.encode(), frame);
    }

    #[test]
    fn constructor_and_key_set_limits() {
        let key = KeySetId::new(6, ContextKind::Mapped).unwrap();
        assert_eq!(key.identifier(), Some(6));
        assert_eq!(key.context(), Some(ContextKind::Mapped));
        assert_eq!(
            KeySetId::new(7, ContextKind::Native),
            Err(Error::InvalidKeySetId)
        );
        let frame = RegistrationRequest::new(
            RegistrationType::new(RegistrationKind::PeriodicUpdate, false),
            key,
            &[1, 2, 3, 4],
            &[],
        )
        .unwrap()
        .encode();
        assert_eq!(frame, [0x7e, 0, 0x41, 0xe3, 0, 4, 1, 2, 3, 4]);
    }

    #[test]
    fn malformed_mandatory_and_wrong_message() {
        assert_eq!(
            RegistrationRequest::decode(&[0x7e, 0, 0x42]),
            Err(Error::NotRegistrationRequest)
        );
        assert_eq!(
            RegistrationRequest::decode(&[0x7e, 2, 0x41]),
            Err(Error::Header(crate::Error::UnsupportedSecurityHeader(2)))
        );
        assert_eq!(
            RegistrationRequest::decode(&FRAME[..5]),
            Err(Error::TruncatedMandatoryFields)
        );
        assert_eq!(
            RegistrationRequest::decode(&FRAME[..9]),
            Err(Error::TruncatedIdentity)
        );
        assert_eq!(
            RegistrationRequest::decode(&[0x7e, 0, 0x41, 0x71, 0, 0]),
            Err(Error::InvalidIdentityLength)
        );
    }

    #[test]
    fn rejects_unknown_and_truncated_optional_ie() {
        let prefix = &FRAME[..10];
        for (tail, expected) in [
            (&[0x10][..], Error::TruncatedOptionalIe { offset: 0 }),
            (
                &[0x71, 0, 2, 1][..],
                Error::TruncatedOptionalIe { offset: 0 },
            ),
            (&[0x52, 1, 2][..], Error::TruncatedOptionalIe { offset: 0 }),
            (
                &[0x04, 0][..],
                Error::UnsupportedOptionalIe { iei: 4, offset: 0 },
            ),
            (
                &[0x2e, 1, 0][..],
                Error::InvalidOptionalLength {
                    iei: 0x2e,
                    offset: 0,
                },
            ),
            (&[0xb1, 0x10][..], Error::TruncatedOptionalIe { offset: 1 }),
        ] {
            let frame = [prefix, tail].concat();
            assert_eq!(RegistrationRequest::decode(&frame), Err(expected));
        }
    }

    #[test]
    fn every_prefix_decodes_only_at_valid_boundaries() {
        for i in 0..=FRAME.len() {
            let valid = matches!(i, 10 | 13 | 17 | 18 | 22);
            assert_eq!(
                RegistrationRequest::decode(&FRAME[..i]).is_ok(),
                valid,
                "prefix {i}"
            );
        }
    }

    #[test]
    fn debug_contains_lengths_not_identity() {
        let req = RegistrationRequest::decode(FRAME).unwrap();
        let output = format!("{req:?}");
        assert!(output.contains("identity_length: 4"));
        assert!(!output.contains("[1, 2, 3, 4]"));
    }
}
