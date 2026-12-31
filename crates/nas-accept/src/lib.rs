#![forbid(unsafe_code)]
//! Narrow plain inner Registration Accept for a 3GPP access lab.
//! TS 24.501 v18.11.1 Table 8.2.7.1.1, §§9.11.3.4/6/9/37,
//! and §9.11.2.5 (GPRS timer 3). NAS security is a separate layer.

use icell_identity::{Guti, Plmn};
use icell_nas_header::Header;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Header(icell_nas_header::Error),
    Identity(icell_identity::Error),
    WrongMessage,
    UnsupportedResult,
    InvalidTai,
    InvalidSlice,
    MalformedIe,
    MissingMandatoryLabIe,
    DuplicateIe(u8),
    UnsupportedIe(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slice {
    pub sst: u8,
    pub sd: Option<[u8; 3]>,
}
impl Slice {
    fn check(self) -> Result<Self, Error> {
        if self.sst == 0 || self.sd == Some([0xff; 3]) {
            return Err(Error::InvalidSlice);
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationAccept {
    pub guti: Guti,
    pub tai_plmn: Plmn,
    pub tac: [u8; 3],
    pub allowed_slice: Slice,
    pub timer_3512: u8,
}

impl RegistrationAccept {
    pub fn new(
        guti: Guti,
        tai_plmn: Plmn,
        tac: [u8; 3],
        allowed_slice: Slice,
        timer_3512: u8,
    ) -> Result<Self, Error> {
        if tac == [0; 3] || tac == [0xff, 0xff, 0xfe] || tai_plmn != guti.plmn {
            return Err(Error::InvalidTai);
        }
        allowed_slice.check()?;
        Ok(Self {
            guti,
            tai_plmn,
            tac,
            allowed_slice,
            timer_3512,
        })
    }

    /// A minimal 3GPP-access result (0x01), GUTI, single TAI, allowed NSSAI,
    /// feature support all zero (no IMS/VoPS claim), and T3512.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = vec![1, 1, 0x77, 0, 11];
        body.extend_from_slice(&self.guti.encode());
        // List type 00, one non-consecutive TAC, one PLMN.
        body.extend_from_slice(&[0x54, 7, 0]);
        body.extend_from_slice(&self.tai_plmn.encode());
        body.extend_from_slice(&self.tac);
        match self.allowed_slice.sd {
            Some(sd) => {
                body.extend_from_slice(&[0x15, 5, 4, self.allowed_slice.sst]);
                body.extend_from_slice(&sd);
            }
            None => body.extend_from_slice(&[0x15, 2, 1, self.allowed_slice.sst]),
        }
        body.extend_from_slice(&[0x21, 1, 0, 0x5e, 1, self.timer_3512]);
        Header::Mobility { message_type: 0x42 }.encode(&body)
    }

    /// Decoder agrees only with this narrow lab profile, not all optional IEs.
    pub fn decode(packet: &[u8]) -> Result<Self, Error> {
        let (header, body) = Header::decode(packet).map_err(Error::Header)?;
        if header != (Header::Mobility { message_type: 0x42 }) {
            return Err(Error::WrongMessage);
        }
        let [1, 1, rest @ ..] = body else {
            return Err(Error::UnsupportedResult);
        };
        let mut rest = rest;
        let (mut guti, mut tai, mut slice, mut timer, mut features) =
            (None, None, None, None, false);
        while !rest.is_empty() {
            let (&iei, tail) = rest.split_first().ok_or(Error::MalformedIe)?;
            let (length, data) = if iei == 0x77 {
                let [hi, lo, after @ ..] = tail else {
                    return Err(Error::MalformedIe);
                };
                (usize::from(u16::from_be_bytes([*hi, *lo])), after)
            } else {
                let (&len, after) = tail.split_first().ok_or(Error::MalformedIe)?;
                (usize::from(len), after)
            };
            let (value, after) = data.split_at_checked(length).ok_or(Error::MalformedIe)?;
            match iei {
                0x77 => {
                    if guti.is_some() {
                        return Err(Error::DuplicateIe(iei));
                    }
                    guti = Some(Guti::decode(value).map_err(Error::Identity)?);
                }
                0x54 => {
                    if tai.is_some() {
                        return Err(Error::DuplicateIe(iei));
                    }
                    let [0, a, b, c, t1, t2, t3] = value else {
                        return Err(Error::InvalidTai);
                    };
                    tai = Some((
                        Plmn::decode([*a, *b, *c]).map_err(Error::Identity)?,
                        [*t1, *t2, *t3],
                    ));
                }
                0x15 => {
                    if slice.is_some() {
                        return Err(Error::DuplicateIe(iei));
                    }
                    slice = Some(match value {
                        [1, sst] => Slice {
                            sst: *sst,
                            sd: None,
                        },
                        [4, sst, a, b, c] => Slice {
                            sst: *sst,
                            sd: Some([*a, *b, *c]),
                        },
                        _ => return Err(Error::InvalidSlice),
                    });
                }
                0x21 => {
                    if features {
                        return Err(Error::DuplicateIe(iei));
                    }
                    if value != [0] {
                        return Err(Error::MalformedIe);
                    }
                    features = true;
                }
                0x5e => {
                    if timer.is_some() {
                        return Err(Error::DuplicateIe(iei));
                    }
                    let [t] = value else {
                        return Err(Error::MalformedIe);
                    };
                    timer = Some(*t);
                }
                _ => return Err(Error::UnsupportedIe(iei)),
            }
            rest = after;
        }
        if !features {
            return Err(Error::MissingMandatoryLabIe);
        }
        let (plmn, tac) = tai.ok_or(Error::MissingMandatoryLabIe)?;
        Self::new(
            guti.ok_or(Error::MissingMandatoryLabIe)?,
            plmn,
            tac,
            slice.ok_or(Error::MissingMandatoryLabIe)?,
            timer.ok_or(Error::MissingMandatoryLabIe)?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(sd: Option<[u8; 3]>) -> RegistrationAccept {
        let p = Plmn::new("999", "70").unwrap();
        RegistrationAccept::new(
            Guti::new(p.clone(), 1, 1, 1, 0x01020304).unwrap(),
            p,
            [0, 0, 1],
            Slice { sst: 1, sd },
            1,
        )
        .unwrap()
    }

    #[test]
    fn exact_basic_wire() {
        let expected = [
            0x7e, 0, 0x42, 1, 1, 0x77, 0, 11, 0xf2, 0x99, 0xf9, 0x07, 1, 0, 0x41, 1, 2, 3, 4, 0x54,
            7, 0, 0x99, 0xf9, 7, 0, 0, 1, 0x15, 2, 1, 1, 0x21, 1, 0, 0x5e, 1, 1,
        ];
        assert_eq!(sample(None).encode(), expected);
        assert_eq!(RegistrationAccept::decode(&expected).unwrap(), sample(None));
    }
    #[test]
    fn roundtrip_with_sd_and_truncated_each_prefix() {
        let request = sample(Some([1, 2, 3]));
        let bytes = request.encode();
        assert_eq!(RegistrationAccept::decode(&bytes).unwrap(), request);
        for i in 0..bytes.len() {
            assert!(RegistrationAccept::decode(&bytes[..i]).is_err());
        }
    }
    #[test]
    fn rejects_unexpected_result_duplicate_and_claimed_features() {
        let mut bytes = sample(None).encode();
        bytes[4] = 2;
        assert_eq!(
            RegistrationAccept::decode(&bytes),
            Err(Error::UnsupportedResult)
        );
        let mut bytes = sample(None).encode();
        bytes.extend_from_slice(&[0x21, 1, 0]);
        assert_eq!(
            RegistrationAccept::decode(&bytes),
            Err(Error::DuplicateIe(0x21))
        );
        let mut bytes = sample(None).encode();
        let index = bytes.iter().position(|v| *v == 0x21).unwrap();
        bytes[index + 2] = 1;
        assert_eq!(RegistrationAccept::decode(&bytes), Err(Error::MalformedIe));
    }
}
