#![forbid(unsafe_code)]
//! Initial native EPS plain EMM authentication and SMC codecs. Protected
//! envelopes must be handled by icell-eps-security, not by this module.
//! Borrowed decoded values avoid needless copies; no Debug on sensitive data.
pub const AUTH_REQUEST: u8 = 0x52;
pub const AUTH_RESPONSE: u8 = 0x53;
pub const AUTH_REJECT: u8 = 0x54;
pub const AUTH_FAILURE: u8 = 0x5c;
pub const SMC: u8 = 0x5d;
pub const SMC_COMPLETE: u8 = 0x5e;
pub const SMC_REJECT: u8 = 0x5f;
const PD: u8 = 7;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    WrongHeader,
    WrongMessageType,
    InvalidLength,
    InvalidKsi,
    UnsupportedAlgorithm,
    UnexpectedIe,
    InvalidCause,
    InvalidIdentity,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
fn body(packet: &[u8], kind: u8) -> Result<&[u8], Error> {
    if packet.len() < 2 {
        return Err(Error::InvalidLength);
    }
    if packet[0] != PD {
        return Err(Error::WrongHeader);
    }
    if packet[1] != kind {
        return Err(Error::WrongMessageType);
    }
    Ok(&packet[2..])
}
fn ksi(k: u8) -> Result<(), Error> {
    if k > 6 {
        return Err(Error::InvalidKsi);
    }
    Ok(())
}
/// Native eKSI and EPS challenge fields. AUTN includes concealed SQN, AMF, MAC.
pub struct AuthenticationRequest<'a> {
    pub eksi: u8,
    pub rand: &'a [u8; 16],
    pub autn: &'a [u8; 16],
}
pub fn encode_authentication_request(
    eksi: u8,
    rand: &[u8; 16],
    autn: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    ksi(eksi)?;
    let mut p = Vec::with_capacity(36);
    p.extend_from_slice(&[PD, AUTH_REQUEST, eksi]);
    p.extend_from_slice(rand);
    p.push(16);
    p.extend_from_slice(autn);
    Ok(p)
}
pub fn decode_authentication_request(packet: &[u8]) -> Result<AuthenticationRequest<'_>, Error> {
    let p = body(packet, AUTH_REQUEST)?;
    if p.len() != 34 || p[17] != 16 {
        return Err(Error::InvalidLength);
    }
    ksi(p[0])?;
    Ok(AuthenticationRequest {
        eksi: p[0],
        rand: p[1..17].try_into().expect("fixed slice"),
        autn: p[18..34].try_into().expect("fixed slice"),
    })
}
/// RES length 4–16 bytes per TS 24.301 9.9.3.4. Milenage yields 8 bytes.
pub fn encode_authentication_response(res: &[u8]) -> Result<Vec<u8>, Error> {
    if !(4..=16).contains(&res.len()) {
        return Err(Error::InvalidLength);
    }
    let mut p = vec![PD, AUTH_RESPONSE, res.len() as u8];
    p.extend_from_slice(res);
    Ok(p)
}
pub fn decode_authentication_response(packet: &[u8]) -> Result<&[u8], Error> {
    let p = body(packet, AUTH_RESPONSE)?;
    if p.is_empty() || !(4..=16).contains(&usize::from(p[0])) || p.len() != usize::from(p[0]) + 1 {
        return Err(Error::InvalidLength);
    }
    Ok(&p[1..])
}
pub struct AuthenticationFailure<'a> {
    pub cause: u8,
    pub auts: Option<&'a [u8; 14]>,
}
/// Failure cause 21 requires AUTS. Other causes may not carry it.
pub fn encode_authentication_failure(cause: u8, auts: Option<&[u8; 14]>) -> Result<Vec<u8>, Error> {
    if (cause == 21) != auts.is_some() {
        return Err(Error::InvalidCause);
    }
    let mut p = vec![PD, AUTH_FAILURE, cause];
    if let Some(a) = auts {
        p.extend_from_slice(&[0x30, 14]);
        p.extend_from_slice(a);
    }
    Ok(p)
}
pub fn decode_authentication_failure(packet: &[u8]) -> Result<AuthenticationFailure<'_>, Error> {
    let p = body(packet, AUTH_FAILURE)?;
    if p.is_empty() {
        return Err(Error::InvalidLength);
    }
    let auts = match p[0] {
        21 => {
            if p.len() != 17 {
                return Err(Error::InvalidLength);
            }
            if p[1] != 0x30 {
                return Err(Error::UnexpectedIe);
            }
            if p[2] != 14 {
                return Err(Error::InvalidLength);
            }
            Some(p[3..].try_into().expect("fixed slice"))
        }
        _ => {
            if p.len() != 1 {
                return Err(Error::UnexpectedIe);
            }
            None
        }
    };
    Ok(AuthenticationFailure { cause: p[0], auts })
}
pub fn encode_authentication_reject() -> [u8; 2] {
    [PD, AUTH_REJECT]
}
pub fn decode_authentication_reject(packet: &[u8]) -> Result<(), Error> {
    if !body(packet, AUTH_REJECT)?.is_empty() {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

/// Native Security Mode Command. Only 128-EEA2/EIA2; no mapped context or
/// nonce IEs. Capability value bytes include EPS EEA/EIA masks; caller must
/// construct and verify the correct replayed UE security capabilities.
pub struct SecurityModeCommand<'a> {
    pub eksi: u8,
    pub replayed_capabilities: &'a [u8],
    pub imeisv_requested: bool,
}
fn validate_capabilities(c: &[u8]) -> Result<(), Error> {
    if !(2..=5).contains(&c.len()) {
        return Err(Error::InvalidLength);
    }
    if c[0] & 0x20 == 0 || c[1] & 0x20 == 0 {
        return Err(Error::UnsupportedAlgorithm);
    }
    Ok(())
}
pub fn encode_security_mode_command(
    eksi: u8,
    replayed_capabilities: &[u8],
    imeisv_requested: bool,
) -> Result<Vec<u8>, Error> {
    ksi(eksi)?;
    validate_capabilities(replayed_capabilities)?;
    let mut p = vec![PD, SMC, 0x22, eksi, replayed_capabilities.len() as u8];
    p.extend_from_slice(replayed_capabilities);
    if imeisv_requested {
        p.push(0xc1);
    }
    Ok(p)
}
pub fn decode_security_mode_command(packet: &[u8]) -> Result<SecurityModeCommand<'_>, Error> {
    let p = body(packet, SMC)?;
    if p.len() < 3 {
        return Err(Error::InvalidLength);
    }
    if p[0] != 0x22 {
        return Err(Error::UnsupportedAlgorithm);
    }
    ksi(p[1])?;
    let n = usize::from(p[2]);
    if !(2..=5).contains(&n) || p.len() < n + 3 {
        return Err(Error::InvalidLength);
    }
    let caps = &p[3..3 + n];
    validate_capabilities(caps)?;
    let imeisv_requested = match &p[3 + n..] {
        [] | [0xc0] => false,
        [0xc1] => true,
        _ => return Err(Error::UnexpectedIe),
    };
    Ok(SecurityModeCommand {
        eksi: p[1],
        replayed_capabilities: caps,
        imeisv_requested,
    })
}
/// LTE IMEISV mobile identity value bytes (16 decimal digits; no subscriber
/// identity is returned as a string). Preserve the validated 9-octet form.
fn validate_imeisv(i: &[u8; 9]) -> Result<(), Error> {
    if i[0] & 0x0f != 3
        || i[0] >> 4 > 9
        || i[8] >> 4 != 15
        || i[8] & 15 > 9
        || i[1..8].iter().any(|b| (b & 15) > 9 || b >> 4 > 9)
    {
        return Err(Error::InvalidIdentity);
    }
    Ok(())
}
/// Optional IMEISV IE (0x23 TLV), valid for native SMC Complete; other optional
/// IEs (e.g. replayed NAS container or later release additions) unsupported.
pub fn encode_security_mode_complete(imeisv: Option<&[u8; 9]>) -> Result<Vec<u8>, Error> {
    let mut p = vec![PD, SMC_COMPLETE];
    if let Some(i) = imeisv {
        validate_imeisv(i)?;
        p.extend_from_slice(&[0x23, 9]);
        p.extend_from_slice(i);
    }
    Ok(p)
}
pub fn decode_security_mode_complete(packet: &[u8]) -> Result<Option<&[u8; 9]>, Error> {
    let p = body(packet, SMC_COMPLETE)?;
    if p.is_empty() {
        return Ok(None);
    }
    if p.len() != 11 || p[1] != 9 {
        return Err(Error::InvalidLength);
    }
    if p[0] != 0x23 {
        return Err(Error::UnexpectedIe);
    }
    let i = p[2..].try_into().expect("fixed slice");
    validate_imeisv(i)?;
    Ok(Some(i))
}
pub fn encode_security_mode_reject(cause: u8) -> [u8; 3] {
    [PD, SMC_REJECT, cause]
}
pub fn decode_security_mode_reject(packet: &[u8]) -> Result<u8, Error> {
    let p = body(packet, SMC_REJECT)?;
    if p.len() != 1 {
        return Err(Error::InvalidLength);
    }
    Ok(p[0])
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    #[test]
    fn synthetic_milenage_authentication_fixture() {
        // TS 35.208 test set 1/2 RAND, RES; AUTN constructed from the same public set.
        let r = hex("23553cbe9637a89d218ae64dae47bf35");
        let a = hex("55f328b43577b9b94a9ffac354dfafb3");
        let packet = encode_authentication_request(
            0,
            r.as_slice().try_into().unwrap(),
            a.as_slice().try_into().unwrap(),
        )
        .unwrap();
        assert_eq!(
            packet,
            hex("07520023553cbe9637a89d218ae64dae47bf351055f328b43577b9b94a9ffac354dfafb3")
        );
        let d = decode_authentication_request(&packet).unwrap();
        assert_eq!(d.eksi, 0);
        assert_eq!(d.rand.as_slice(), r);
        assert_eq!(d.autn.as_slice(), a);
        let res = hex("a54211d5e3ba50bf");
        let response = encode_authentication_response(&res).unwrap();
        assert_eq!(response, hex("075308a54211d5e3ba50bf"));
        assert_eq!(decode_authentication_response(&response).unwrap(), res);
    }
    #[test]
    fn auth_lengths_and_plain_header() {
        let mut p = encode_authentication_request(6, &[1; 16], &[2; 16]).unwrap();
        for n in 0..p.len() {
            assert!(decode_authentication_request(&p[..n]).is_err());
        }
        p[19] = 15;
        assert!(decode_authentication_request(&p).is_err());
        assert_eq!(
            encode_authentication_request(7, &[1; 16], &[2; 16]),
            Err(Error::InvalidKsi)
        );
        assert_eq!(
            encode_authentication_response(&[0; 3]),
            Err(Error::InvalidLength)
        );
        assert!(decode_authentication_response(&[0x27, 0x53, 4, 1, 2, 3, 4]).is_err());
        assert!(decode_authentication_response(&[7, 0x53, 4, 1, 2, 3, 4, 5]).is_err());
    }
    #[test]
    fn failure_and_reject() {
        let f = encode_authentication_failure(21, Some(&[0x6a; 14])).unwrap();
        assert_eq!(&f[..5], &[7, 0x5c, 21, 0x30, 14]);
        assert_eq!(
            decode_authentication_failure(&f).unwrap().auts.unwrap(),
            &[0x6a; 14]
        );
        assert_eq!(
            encode_authentication_failure(21, None),
            Err(Error::InvalidCause)
        );
        assert_eq!(
            encode_authentication_failure(20, Some(&[0; 14])),
            Err(Error::InvalidCause)
        );
        assert_eq!(
            decode_authentication_failure(&[7, 0x5c, 20]).unwrap().cause,
            20
        );
        assert!(decode_authentication_failure(&[7, 0x5c, 21]).is_err());
        assert_eq!(encode_authentication_reject(), [7, 0x54]);
        assert!(decode_authentication_reject(&[7, 0x54]).is_ok());
        assert_eq!(
            decode_security_mode_reject(&encode_security_mode_reject(24)).unwrap(),
            24
        );
    }
    #[test]
    fn security_mode_fixture() {
        let p = encode_security_mode_command(0, &[0x80 | 0x20, 0x20], true).unwrap();
        assert_eq!(p, [7, 0x5d, 0x22, 0, 2, 0xa0, 0x20, 0xc1]);
        let smc = decode_security_mode_command(&p).unwrap();
        assert_eq!(smc.eksi, 0);
        assert_eq!(smc.replayed_capabilities, &[0xa0, 0x20]);
        assert!(smc.imeisv_requested);
        let c = encode_security_mode_complete(None).unwrap();
        assert_eq!(c, [7, 0x5e]);
        assert_eq!(decode_security_mode_complete(&c).unwrap(), None);
        let i = [0x13, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xf6];
        let c = encode_security_mode_complete(Some(&i)).unwrap();
        assert_eq!(&c[..4], &[7, 0x5e, 0x23, 9]);
        assert_eq!(decode_security_mode_complete(&c).unwrap(), Some(&i));
    }
    #[test]
    fn security_mode_rejects_unknown_downgrade_and_malformed() {
        let p = encode_security_mode_command(0, &[0x20, 0x20], false).unwrap();
        for n in 0..p.len() {
            assert!(decode_security_mode_command(&p[..n]).is_err());
        }
        let mut bad = p.clone();
        bad[2] = 0x02;
        assert!(matches!(
            decode_security_mode_command(&bad),
            Err(Error::UnsupportedAlgorithm)
        ));
        let mut bad = p.clone();
        bad[3] = 0x80;
        assert!(matches!(
            decode_security_mode_command(&bad),
            Err(Error::InvalidKsi)
        ));
        let mut bad = p.clone();
        bad.extend_from_slice(&[0x55, 0, 0, 0, 0]);
        assert!(matches!(
            decode_security_mode_command(&bad),
            Err(Error::UnexpectedIe)
        ));
        assert!(encode_security_mode_command(0, &[0x80, 0x20], false).is_err());
        assert!(encode_security_mode_complete(Some(&[0; 9])).is_err());
        assert!(decode_security_mode_complete(&[7, 0x5e, 0x23, 9, 1]).is_err());
    }
}
