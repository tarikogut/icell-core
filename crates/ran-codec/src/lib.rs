//! Subset of APER NGAP/S1AP common envelope and setup IE containers.
use rasn::prelude::*;
use std::collections::BTreeSet;

pub const MAX_PDU: usize = 16383;
pub const NG_SETUP: u8 = 21;
pub const S1_SETUP: u8 = 17;

#[derive(AsnType, Encode, Decode, Debug, Copy, Clone, PartialEq, Eq)]
#[rasn(enumerated)]
pub enum Criticality {
    Reject,
    Ignore,
    Notify,
}

#[derive(AsnType, Encode, Decode, Debug, Clone, PartialEq, Eq)]
#[rasn(automatic_tags)]
pub struct Message {
    pub procedure: u8,
    pub criticality: Criticality,
    /// APER-encoded open type content. No size information inside the contents.
    pub value: OctetString,
}

#[derive(AsnType, Encode, Decode, Debug, Clone, PartialEq, Eq)]
#[rasn(choice, automatic_tags)]
#[non_exhaustive]
pub enum Pdu {
    Initiating(Message),
    Successful(Message),
    Unsuccessful(Message),
}

#[derive(AsnType, Encode, Decode, Debug, Clone, PartialEq, Eq)]
#[rasn(automatic_tags)]
pub struct Ie {
    pub id: u16,
    pub criticality: Criticality,
    pub value: OctetString,
}

#[derive(AsnType, Encode, Decode, Debug, Clone, PartialEq, Eq)]
#[rasn(automatic_tags)]
struct Body {
    #[rasn(size("0..65535"))]
    ies: Vec<Ie>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Limit,
    InvalidAper,
    Unsupported,
    Duplicate(u16),
    Missing(u16),
    Criticality(u16),
}

fn decode_exact<T: Decode + Encode>(data: &[u8]) -> Result<T, Error> {
    if data.is_empty() || data.len() > MAX_PDU {
        return Err(Error::Limit);
    }
    let value: T = rasn::aper::decode(data).map_err(|_| Error::InvalidAper)?;
    // A canonical re-encoding also rejects silently ignored extensions/trailing bytes.
    if rasn::aper::encode(&value).map_err(|_| Error::InvalidAper)? != data {
        return Err(Error::InvalidAper);
    }
    Ok(value)
}

pub fn decode_pdu(data: &[u8]) -> Result<Pdu, Error> {
    decode_exact(data)
}

pub fn encode_pdu(pdu: &Pdu) -> Result<Vec<u8>, Error> {
    let bytes = rasn::aper::encode(pdu).map_err(|_| Error::InvalidAper)?;
    if bytes.len() > MAX_PDU {
        return Err(Error::Limit);
    }
    Ok(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupProtocol {
    Ngap,
    S1ap,
}

impl SetupProtocol {
    fn procedure(self) -> u8 {
        match self {
            Self::Ngap => NG_SETUP,
            Self::S1ap => S1_SETUP,
        }
    }
    fn required_request(self) -> &'static [(u16, Criticality)] {
        match self {
            Self::Ngap => &[
                (27, Criticality::Reject),
                (102, Criticality::Reject),
                (21, Criticality::Ignore),
            ],
            Self::S1ap => &[
                (59, Criticality::Reject),
                (64, Criticality::Reject),
                (137, Criticality::Ignore),
            ],
        }
    }
    fn required_response(self) -> &'static [(u16, Criticality)] {
        match self {
            Self::Ngap => &[
                (1, Criticality::Reject),
                (96, Criticality::Reject),
                (86, Criticality::Ignore),
                (80, Criticality::Reject),
            ],
            Self::S1ap => &[(105, Criticality::Reject), (87, Criticality::Ignore)],
        }
    }
}

fn validate_ies(ies: &[Ie], required: &[(u16, Criticality)]) -> Result<(), Error> {
    if ies.len() > 32
        || ies
            .iter()
            .any(|ie| ie.value.is_empty() || ie.value.len() > 4096)
    {
        return Err(Error::Limit);
    }
    let mut seen = BTreeSet::new();
    for ie in ies {
        if !seen.insert(ie.id) {
            return Err(Error::Duplicate(ie.id));
        }
        if let Some((_, criticality)) = required.iter().find(|(id, _)| *id == ie.id) {
            if *criticality != ie.criticality {
                return Err(Error::Criticality(ie.id));
            }
        } else if ie.criticality != Criticality::Ignore {
            return Err(Error::Unsupported);
        }
    }
    for (id, _) in required {
        if !seen.contains(id) {
            return Err(Error::Missing(*id));
        }
    }
    Ok(())
}

/// Parses the real setup envelope but returns open IE content, not semantic setup acceptance.
pub fn decode_setup_request(protocol: SetupProtocol, bytes: &[u8]) -> Result<Vec<Ie>, Error> {
    let Pdu::Initiating(message) = decode_pdu(bytes)? else {
        return Err(Error::Unsupported);
    };
    if message.procedure != protocol.procedure() || message.criticality != Criticality::Reject {
        return Err(Error::Unsupported);
    }
    // The root SEQUENCE extension bit is zero. X.691 aligns the following
    // 16-bit constrained sequence-of length to the next octet. Handle that
    // boundary explicitly because rasn 0.28.15 places the length one bit early.
    let value = &message.value;
    if value.len() < 3 || value[0] != 0 {
        return Err(Error::Unsupported);
    }
    if u16::from_be_bytes([value[1], value[2]]) > 32 {
        return Err(Error::Limit);
    }
    let body: Body = decode_exact(&value[1..])?;
    validate_ies(&body.ies, protocol.required_request())?;
    Ok(body.ies)
}

/// Serializes supplied APER open IE values into the real response envelope.
/// Caller is responsible for semantic validation; this does not authorize a network setup.
pub fn encode_setup_response(protocol: SetupProtocol, ies: Vec<Ie>) -> Result<Vec<u8>, Error> {
    validate_ies(&ies, protocol.required_response())?;
    let mut value = vec![0u8];
    value.extend(rasn::aper::encode(&Body { ies }).map_err(|_| Error::InvalidAper)?);
    encode_pdu(&Pdu::Successful(Message {
        procedure: protocol.procedure(),
        criticality: Criticality::Reject,
        value: value.into(),
    }))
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
    #[test]
    fn independent_ng_request_fixture() {
        let request = hex(include_str!("../fixtures/ng-request.hex"));
        let ies = decode_setup_request(SetupProtocol::Ngap, &request).unwrap();
        assert_eq!(
            ies.iter().map(|ie| ie.id).collect::<Vec<_>>(),
            vec![27, 102, 21]
        );
        let mut trailing = request.clone();
        trailing.push(0);
        assert!(decode_setup_request(SetupProtocol::Ngap, &trailing).is_err());
        assert!(decode_setup_request(SetupProtocol::S1ap, &request).is_err());
        for len in 0..request.len() {
            assert!(decode_setup_request(SetupProtocol::Ngap, &request[..len]).is_err());
        }
    }
    #[test]
    fn independent_ng_response_fixture() {
        let ies = vec![
            Ie {
                id: 1,
                criticality: Criticality::Reject,
                value: hex(include_str!("../fixtures/ng-ie-1.hex")).into(),
            },
            Ie {
                id: 96,
                criticality: Criticality::Reject,
                value: hex(include_str!("../fixtures/ng-ie-96.hex")).into(),
            },
            Ie {
                id: 86,
                criticality: Criticality::Ignore,
                value: hex(include_str!("../fixtures/ng-ie-86.hex")).into(),
            },
            Ie {
                id: 80,
                criticality: Criticality::Reject,
                value: hex(include_str!("../fixtures/ng-ie-80.hex")).into(),
            },
        ];
        assert_eq!(
            encode_setup_response(SetupProtocol::Ngap, ies.clone()).unwrap(),
            hex(include_str!("../fixtures/ng-response.hex"))
        );
        let mut duplicate = ies.clone();
        duplicate.push(ies[0].clone());
        assert_eq!(
            encode_setup_response(SetupProtocol::Ngap, duplicate).unwrap_err(),
            Error::Duplicate(1)
        );
        let mut missing = ies.clone();
        missing.pop();
        assert_eq!(
            encode_setup_response(SetupProtocol::Ngap, missing).unwrap_err(),
            Error::Missing(80)
        );
    }
}

pub mod ng;

#[cfg(test)]
mod additional_tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> {
        s.trim()
            .as_bytes()
            .chunks_exact(2)
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect()
    }
    #[test]
    fn independent_lte_request_and_response() {
        let request = hex(include_str!("../fixtures/s1-request.hex"));
        let ies = decode_setup_request(SetupProtocol::S1ap, &request).unwrap();
        assert_eq!(
            ies.iter().map(|ie| ie.id).collect::<Vec<_>>(),
            vec![59, 64, 137]
        );
        let ies = vec![
            Ie {
                id: 105,
                criticality: Criticality::Reject,
                value: hex(include_str!("../fixtures/s1-ie-105.hex")).into(),
            },
            Ie {
                id: 87,
                criticality: Criticality::Ignore,
                value: hex(include_str!("../fixtures/s1-ie-87.hex")).into(),
            },
        ];
        assert_eq!(
            encode_setup_response(SetupProtocol::S1ap, ies).unwrap(),
            hex(include_str!("../fixtures/s1-response.hex"))
        );
    }
    #[test]
    fn independent_lab_profile_and_negative() {
        let request = hex(include_str!("../fixtures/lab-ng-request.hex"));
        let mut profile = ng::LabProfile {
            plmn: [0x99, 0xf9, 0x07],
            gnb_id: 1,
            gnb_id_bits: 32,
            tac: [0, 0, 1],
            sst: 1,
        };
        assert_eq!(ng::validate_ng_setup_request(&request, &profile), Ok(()));
        profile.sst = 2;
        assert!(ng::validate_ng_setup_request(&request, &profile).is_err());
        profile.sst = 1;
        profile.plmn = [0x00, 0xf1, 0x10];
        assert!(ng::validate_ng_setup_request(&request, &profile).is_err());
    }
}

pub mod nas;

pub mod context;

pub mod s1context;

pub mod mobility;
