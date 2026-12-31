#![forbid(unsafe_code)]
//! Narrow plain 5GS NAS header codec; it does not decode or authenticate payloads.
//! Source of wire layout: 3GPP TS 24.007 and TS 24.501.

pub mod registration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Header {
    Mobility {
        message_type: u8,
    },
    Session {
        pdu_session_id: u8,
        transaction_id: u8,
        message_type: u8,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Truncated,
    UnsupportedDiscriminator(u8),
    UnsupportedSecurityHeader(u8),
    NonzeroSpareBits,
}

impl Header {
    /// Decode header only. Remaining bytes are opaque, not validated.
    pub fn decode(packet: &[u8]) -> Result<(Self, &[u8]), Error> {
        match packet.first().copied().ok_or(Error::Truncated)? {
            0x7e => {
                if packet.len() < 3 {
                    return Err(Error::Truncated);
                }
                // The lab supports only unprotected 5GMM. No cryptography is claimed.
                if packet[1] & 0xf0 != 0 {
                    return Err(Error::NonzeroSpareBits);
                }
                if packet[1] & 0x0f != 0 {
                    return Err(Error::UnsupportedSecurityHeader(packet[1] & 0x0f));
                }
                Ok((
                    Self::Mobility {
                        message_type: packet[2],
                    },
                    &packet[3..],
                ))
            }
            0x2e => {
                if packet.len() < 4 {
                    return Err(Error::Truncated);
                }
                Ok((
                    Self::Session {
                        pdu_session_id: packet[1],
                        transaction_id: packet[2],
                        message_type: packet[3],
                    },
                    &packet[4..],
                ))
            }
            value => Err(Error::UnsupportedDiscriminator(value)),
        }
    }

    pub fn encode(self, payload: &[u8]) -> Vec<u8> {
        let mut packet = match self {
            Self::Mobility { message_type } => vec![0x7e, 0, message_type],
            Self::Session {
                pdu_session_id,
                transaction_id,
                message_type,
            } => vec![0x2e, pdu_session_id, transaction_id, message_type],
        };
        packet.extend_from_slice(payload);
        packet
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobility_roundtrip() {
        let wire = [0x7e, 0, 0x41, 0xaa, 0xbb];
        let (header, rest) = Header::decode(&wire).unwrap();
        assert_eq!(header, Header::Mobility { message_type: 0x41 });
        assert_eq!(rest, [0xaa, 0xbb]);
        assert_eq!(header.encode(rest), wire);
    }

    #[test]
    fn session_roundtrip() {
        let wire = [0x2e, 1, 9, 0xc1, 0xff];
        let (header, rest) = Header::decode(&wire).unwrap();
        assert_eq!(
            header,
            Header::Session {
                pdu_session_id: 1,
                transaction_id: 9,
                message_type: 0xc1,
            }
        );
        assert_eq!(header.encode(rest), wire);
    }

    #[test]
    fn reject_truncated_headers() {
        for bytes in [
            &[][..],
            &[0x7e],
            &[0x7e, 0],
            &[0x2e],
            &[0x2e, 1],
            &[0x2e, 1, 2],
        ] {
            assert_eq!(Header::decode(bytes), Err(Error::Truncated));
        }
    }

    #[test]
    fn reject_unknown_discriminator() {
        assert_eq!(
            Header::decode(&[0xff, 0, 0]),
            Err(Error::UnsupportedDiscriminator(0xff))
        );
    }

    #[test]
    fn reject_protected_message() {
        assert_eq!(
            Header::decode(&[0x7e, 2, 0x41, 0, 0, 0, 0, 0]),
            Err(Error::UnsupportedSecurityHeader(2))
        );
    }

    #[test]
    fn reject_nonzero_spare_bits_in_strict_lab_profile() {
        assert_eq!(
            Header::decode(&[0x7e, 0x10, 0x41]),
            Err(Error::NonzeroSpareBits)
        );
    }

    #[test]
    fn exhaustive_message_type_roundtrip() {
        for message_type in 0..=255 {
            for header in [
                Header::Mobility { message_type },
                Header::Session {
                    pdu_session_id: 1,
                    transaction_id: 2,
                    message_type,
                },
            ] {
                let bytes = header.encode(&[]);
                assert_eq!(Header::decode(&bytes), Ok((header, &[][..])));
            }
        }
    }
}
