//! Restricted TS24.301 initial IPv4 PDN connectivity and ESM information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unsupported,
    Truncated,
    Duplicate,
}
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdnRequest {
    pub pti: u8,
    pub apn: Option<String>,
    pub information_transfer: bool,
    pub pco: Option<Vec<u8>>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EsmInformation {
    pub pti: u8,
    pub apn: Option<String>,
    pub pco: Option<Vec<u8>>,
}
fn valid_pti(v: u8) -> bool {
    (1..=254).contains(&v)
}
fn apn(mut b: &[u8]) -> Result<String> {
    let mut labels = vec![];
    if b.is_empty() || b.len() > 100 {
        return Err(Error::Invalid);
    }
    while !b.is_empty() {
        let n = b[0] as usize;
        if n == 0 || n > 63 || b.len() < n + 1 {
            return Err(Error::Invalid);
        }
        let l = &b[1..n + 1];
        if !l[0].is_ascii_alphanumeric()
            || !l[n - 1].is_ascii_alphanumeric()
            || !l.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        {
            return Err(Error::Invalid);
        }
        labels.push(std::str::from_utf8(l).map_err(|_| Error::Invalid)?);
        b = &b[n + 1..];
    }
    Ok(labels.join(".").to_ascii_lowercase())
}
fn options(mut b: &[u8], is_request: bool) -> Result<(Option<String>, Option<Vec<u8>>, bool)> {
    let mut name = None;
    let mut pco = None;
    let mut flag = None;
    let mut device = false;
    while !b.is_empty() {
        let id = b[0];
        if is_request && matches!(id, 0xd0 | 0xd1) {
            if flag.is_some() {
                return Err(Error::Duplicate);
            }
            flag = Some(id == 0xd1);
            b = &b[1..];
            continue;
        }
        if is_request && matches!(id, 0xc0 | 0xc1) {
            if device {
                return Err(Error::Duplicate);
            }
            device = true;
            b = &b[1..];
            continue;
        }
        if !matches!(id, 0x27 | 0x28) {
            return Err(Error::Unsupported);
        }
        if b.len() < 2 {
            return Err(Error::Truncated);
        }
        let n = b[1] as usize;
        if n == 0 || b.len() < n + 2 {
            return Err(Error::Truncated);
        }
        let v = &b[2..2 + n];
        b = &b[n + 2..];
        if id == 0x27 {
            if pco.is_some() {
                return Err(Error::Duplicate);
            }
            if n > 251 {
                return Err(Error::Invalid);
            }
            pco = Some(v.to_vec());
        } else {
            if name.is_some() {
                return Err(Error::Duplicate);
            }
            name = Some(apn(v)?);
        }
    }
    Ok((name, pco, flag.unwrap_or(false)))
}
pub fn decode_request(b: &[u8]) -> Result<PdnRequest> {
    if b.len() < 4 || b[0] != 0x02 || !valid_pti(b[1]) || b[2] != 0xd0 || b[3] != 0x11 {
        return Err(Error::Invalid);
    }
    let (apn, pco, information_transfer) = options(&b[4..], true)?;
    Ok(PdnRequest {
        pti: b[1],
        apn,
        pco,
        information_transfer,
    })
}
pub fn encode_information_request(pti: u8) -> Result<[u8; 3]> {
    if !valid_pti(pti) {
        return Err(Error::Invalid);
    }
    Ok([0x02, pti, 0xd9])
}
pub fn decode_information_response(b: &[u8]) -> Result<EsmInformation> {
    if b.len() < 3 || b[0] != 0x02 || !valid_pti(b[1]) || b[2] != 0xda {
        return Err(Error::Invalid);
    }
    let (apn, pco, _) = options(&b[3..], false)?;
    Ok(EsmInformation {
        pti: b[1],
        apn,
        pco,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn real_esm_info_wire() {
        let r = decode_request(&[2, 1, 0xd0, 0x11, 0xd1, 0x27, 1, 0x80]).unwrap();
        assert!(r.information_transfer);
        assert_eq!(encode_information_request(1).unwrap(), [2, 1, 0xd9]);
        let a = decode_information_response(&[
            2, 1, 0xda, 0x28, 9, 8, b'i', b'n', b't', b'e', b'r', b'n', b'e', b't',
        ])
        .unwrap();
        assert_eq!(a.apn.as_deref(), Some("internet"));
        assert!(decode_request(&[2, 1, 0xd0, 0x11, 0xd1, 0xd0]).is_err());
    }
}
