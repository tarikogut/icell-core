#![forbid(unsafe_code)]
//! Plain inner UL/DL NAS Transport, N1 SM only. TS 24.501 v18.11.1
//! §§8.2.10/8.2.11, 9.11.3.39/40/41/47 and 9.11.2.1B/8.
//! Must be protected and authenticated by the NAS security layer before use.
use icell_nas_header::Header;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Uplink,
    Downlink,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slice {
    pub sst: u8,
    pub sd: Option<[u8; 3]>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Header(icell_nas_header::Error),
    WrongMessage,
    WrongContainer,
    BadLength,
    BadPsi,
    WrongDirection,
    UnsupportedIe(u8),
    DuplicateIe(u8),
    InvalidDnn,
    InvalidSlice,
    InvalidRequestType,
}

fn label_ok(value: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value[0].is_ascii_alphanumeric()
        && value[value.len() - 1].is_ascii_alphanumeric()
        && value
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}
fn dnn_encode(name: &str) -> Result<Vec<u8>, Error> {
    let mut output = Vec::new();
    for label in name.split('.') {
        if !label_ok(label.as_bytes()) {
            return Err(Error::InvalidDnn);
        }
        output.push(label.len() as u8);
        output.extend_from_slice(label.as_bytes());
    }
    if output.len() > 100 {
        return Err(Error::InvalidDnn);
    }
    Ok(output)
}
fn dnn_decode(mut bytes: &[u8]) -> Result<String, Error> {
    if bytes.is_empty() || bytes.len() > 100 {
        return Err(Error::InvalidDnn);
    }
    let mut out = String::new();
    while !bytes.is_empty() {
        let (&len, tail) = bytes.split_first().ok_or(Error::InvalidDnn)?;
        let (label, rest) = tail
            .split_at_checked(usize::from(len))
            .ok_or(Error::InvalidDnn)?;
        if !label_ok(label) {
            return Err(Error::InvalidDnn);
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(std::str::from_utf8(label).map_err(|_| Error::InvalidDnn)?);
        bytes = rest;
    }
    Ok(out)
}

#[derive(Clone, PartialEq, Eq)]
pub struct Transport<'a> {
    pub direction: Direction,
    pub psi: u8,
    pub initial_request: bool,
    pub dnn: Option<String>,
    pub slice: Option<Slice>,
    pub sm: &'a [u8],
}
impl Transport<'_> {
    fn validate(&self) -> Result<(), Error> {
        if !(1..=15).contains(&self.psi) {
            return Err(Error::BadPsi);
        }
        if self.sm.len() > 4096 || self.sm.len() < 4 {
            return Err(Error::BadLength);
        }
        if !matches!(Header::decode(self.sm),Ok((Header::Session{pdu_session_id,..},_)) if pdu_session_id==self.psi)
        {
            return Err(Error::BadPsi);
        }
        if self.direction == Direction::Downlink
            && (self.initial_request || self.dnn.is_some() || self.slice.is_some())
        {
            return Err(Error::WrongDirection);
        }
        if let Some(slice) = self.slice {
            if slice.sst == 0 || slice.sd == Some([0xff; 3]) {
                return Err(Error::InvalidSlice);
            }
        }
        if let Some(dnn) = &self.dnn {
            dnn_encode(dnn)?;
        }
        if self.direction == Direction::Uplink && self.sm[3] == 0xc1 && !self.initial_request {
            return Err(Error::InvalidRequestType);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut body = vec![1];
        body.extend_from_slice(&(self.sm.len() as u16).to_be_bytes());
        body.extend_from_slice(self.sm);
        body.extend_from_slice(&[0x12, self.psi]);
        if self.initial_request {
            body.push(0x81);
        }
        if let Some(slice) = self.slice {
            match slice.sd {
                Some(sd) => {
                    body.extend_from_slice(&[0x22, 4, slice.sst]);
                    body.extend_from_slice(&sd);
                }
                None => body.extend_from_slice(&[0x22, 1, slice.sst]),
            }
        }
        if let Some(dnn) = &self.dnn {
            let labels = dnn_encode(dnn)?;
            body.extend_from_slice(&[0x25, labels.len() as u8]);
            body.extend_from_slice(&labels);
        }
        let message_type = if self.direction == Direction::Uplink {
            0x67
        } else {
            0x68
        };
        Ok(Header::Mobility { message_type }.encode(&body))
    }
}

impl<'a> Transport<'a> {
    pub fn decode(packet: &'a [u8]) -> Result<Self, Error> {
        let (header, body) = Header::decode(packet).map_err(Error::Header)?;
        let direction = match header {
            Header::Mobility { message_type: 0x67 } => Direction::Uplink,
            Header::Mobility { message_type: 0x68 } => Direction::Downlink,
            _ => return Err(Error::WrongMessage),
        };
        let [kind, hi, lo, tail @ ..] = body else {
            return Err(Error::BadLength);
        };
        if *kind != 1 {
            return Err(Error::WrongContainer);
        }
        let length = usize::from(u16::from_be_bytes([*hi, *lo]));
        let (sm, remaining) = tail.split_at_checked(length).ok_or(Error::BadLength)?;
        let mut rest = remaining;
        let (mut psi, mut request, mut dnn, mut slice) = (None, false, None, None);
        while !rest.is_empty() {
            let (&iei, tail) = rest.split_first().ok_or(Error::BadLength)?;
            let duplicate = |exists: bool| {
                if exists {
                    Err(Error::DuplicateIe(iei))
                } else {
                    Ok(())
                }
            };
            match iei {
                0x12 => {
                    duplicate(psi.is_some())?;
                    let (&id, after) = tail.split_first().ok_or(Error::BadLength)?;
                    psi = Some(id);
                    rest = after;
                }
                0x81 if direction == Direction::Uplink => {
                    duplicate(request)?;
                    request = true;
                    rest = tail;
                }
                0x22 | 0x25 if direction == Direction::Uplink => {
                    let (&len, tail) = tail.split_first().ok_or(Error::BadLength)?;
                    let (value, after) = tail
                        .split_at_checked(usize::from(len))
                        .ok_or(Error::BadLength)?;
                    if iei == 0x22 {
                        duplicate(slice.is_some())?;
                        slice = Some(match value {
                            [sst] => Slice {
                                sst: *sst,
                                sd: None,
                            },
                            [sst, a, b, c] => Slice {
                                sst: *sst,
                                sd: Some([*a, *b, *c]),
                            },
                            _ => return Err(Error::InvalidSlice),
                        });
                    } else {
                        duplicate(dnn.is_some())?;
                        dnn = Some(dnn_decode(value)?);
                    }
                    rest = after;
                }
                _ => return Err(Error::UnsupportedIe(iei)),
            }
        }
        let result = Self {
            direction,
            psi: psi.ok_or(Error::BadPsi)?,
            initial_request: request,
            dnn,
            slice,
            sm,
        };
        result.validate()?;
        Ok(result)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const SM: &[u8] = &[0x2e, 1, 1, 0xc1, 0xff, 0xff];
    #[test]
    fn explicit_uplink_vector() {
        let m = Transport {
            direction: Direction::Uplink,
            psi: 1,
            initial_request: true,
            dnn: Some("internet".into()),
            slice: Some(Slice { sst: 1, sd: None }),
            sm: SM,
        };
        let expected = [
            0x7e, 0, 0x67, 1, 0, 6, 0x2e, 1, 1, 0xc1, 0xff, 0xff, 0x12, 1, 0x81, 0x22, 1, 1, 0x25,
            9, 8, b'i', b'n', b't', b'e', b'r', b'n', b'e', b't',
        ];
        assert_eq!(m.encode().unwrap(), expected);
        assert!(Transport::decode(&expected).unwrap() == m);
    }
    #[test]
    fn downlink_psi_and_no_ul_fields() {
        let sm = [0x2e, 1, 1, 0xc3, 0x1a];
        let m = Transport {
            direction: Direction::Downlink,
            psi: 1,
            initial_request: false,
            dnn: None,
            slice: None,
            sm: &sm,
        };
        assert!(Transport::decode(&m.encode().unwrap()).unwrap() == m);
        let bad = Transport {
            psi: 2,
            ..m.clone()
        };
        assert_eq!(bad.encode(), Err(Error::BadPsi));
        let bad = Transport {
            initial_request: true,
            ..m
        };
        assert_eq!(bad.encode(), Err(Error::WrongDirection));
    }
    #[test]
    fn rejects_truncated_duplicate_and_missing_initial_type() {
        let base = [
            0x7e, 0, 0x67, 1, 0, 6, 0x2e, 1, 1, 0xc1, 0xff, 0xff, 0x12, 1, 0x81,
        ];
        for end in 0..base.len() {
            assert!(Transport::decode(&base[..end]).is_err());
        }
        let bytes = [&base[..], &[0x12, 1]].concat();
        assert!(matches!(
            Transport::decode(&bytes),
            Err(Error::DuplicateIe(0x12))
        ));
        let mut bad = base;
        bad[13] = 2;
        assert!(matches!(Transport::decode(&bad), Err(Error::BadPsi)));
    }
}
