//! Strict, bounded codec for selected 5GMM inner NAS authentication messages.
//!
//! This codec does not verify NAS integrity or cipher security. Do not interpret
//! successful decoding as successful authentication or authorization.
#![forbid(unsafe_code)]

pub const MAX_MESSAGE_LEN: usize = 4096;
pub const AUTHENTICATION_REQUEST: u8 = 0x56;
pub const AUTHENTICATION_RESPONSE: u8 = 0x57;
pub const AUTHENTICATION_FAILURE: u8 = 0x59;
pub const SECURITY_MODE_COMMAND: u8 = 0x5d;
pub const SECURITY_MODE_COMPLETE: u8 = 0x5e;
pub const REGISTRATION_COMPLETE: u8 = 0x43;
pub const SYNCHRONIZATION_FAILURE: u8 = 21;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum Error {
    Truncated,
    TooLong,
    WrongDiscriminator,
    ProtectedEnvelope(u8),
    NonzeroSpare,
    UnsupportedMessage(u8),
    UnsupportedIe(u8),
    DuplicateIe(u8),
    MissingIe(u8),
    InvalidLength,
    InvalidValue,
    UnexpectedAuts,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "5GMM codec error: {self:?}")
    }
}
impl std::error::Error for Error {}

/// The three-bit key-set identifier and native/mapped context flag.
/// Value 7 (no key available) is not valid for the supported fresh-key procedure.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct NgKsi {
    pub mapped: bool,
    pub id: u8,
}
impl NgKsi {
    fn decode(v: u8) -> Result<Self, Error> {
        if v & 0xf0 != 0 {
            return Err(Error::NonzeroSpare);
        }
        let k = Self {
            mapped: v & 8 != 0,
            id: v & 7,
        };
        k.octet()?;
        Ok(k)
    }
    fn octet(self) -> Result<u8, Error> {
        if self.id >= 7 {
            return Err(Error::InvalidValue);
        }
        Ok(self.id | ((self.mapped as u8) << 3))
    }
}

// Deliberately omit Debug on messages containing credentials or identities.
#[derive(Clone, Eq, PartialEq)]
pub struct AuthenticationRequest<'a> {
    pub ngksi: NgKsi,
    pub abba: &'a [u8],
    pub rand: [u8; 16],
    pub autn: [u8; 16],
}
#[derive(Clone, Eq, PartialEq)]
pub struct AuthenticationResponse {
    pub res_star: [u8; 16],
}
#[derive(Clone, Eq, PartialEq)]
pub struct AuthenticationFailure {
    pub cause: u8,
    pub auts: Option<[u8; 14]>,
}
#[derive(Clone, Eq, PartialEq)]
pub struct SecurityModeCommand<'a> {
    pub ciphering: u8,
    pub integrity: u8,
    pub ngksi: NgKsi,
    /// Original UE security capability value bytes, not including LV length.
    pub ue_security_capabilities: &'a [u8],
    pub imeisv_requested: Option<bool>,
    /// Raw value octet; bit 1 HDP, bit 2 RINMR. Other bits must be zero.
    pub additional_security_info: Option<u8>,
}
#[derive(Clone, Eq, PartialEq, Default)]
pub struct SecurityModeComplete<'a> {
    /// Opaque 5GS mobile identity value (IMEISV), exactly nine octets.
    pub imeisv: Option<[u8; 9]>,
    /// Opaque inner NAS message; caller validates and processes separately.
    pub nas_message_container: Option<&'a [u8]>,
}
#[derive(Clone, Eq, PartialEq, Default)]
pub struct RegistrationComplete {
    /// Opaque SOR acknowledgement contents, not cryptographically verified.
    pub sor_acknowledgement: Option<[u8; 17]>,
}
#[derive(Clone, Eq, PartialEq)]
pub enum Message<'a> {
    AuthenticationRequest(AuthenticationRequest<'a>),
    AuthenticationResponse(AuthenticationResponse),
    AuthenticationFailure(AuthenticationFailure),
    SecurityModeCommand(SecurityModeCommand<'a>),
    SecurityModeComplete(SecurityModeComplete<'a>),
    RegistrationComplete(RegistrationComplete),
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (value, rest) = self.0.split_at_checked(n).ok_or(Error::Truncated)?;
        self.0 = rest;
        Ok(value)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Truncated)
    }
    fn lv(&mut self, min: usize, max: usize) -> Result<&'a [u8], Error> {
        let n = usize::from(self.byte()?);
        self.sized(n, min, max)
    }
    fn lve(&mut self, min: usize, max: usize) -> Result<&'a [u8], Error> {
        let n = usize::from(u16::from_be_bytes(self.array()?));
        self.sized(n, min, max)
    }
    fn sized(&mut self, n: usize, min: usize, max: usize) -> Result<&'a [u8], Error> {
        if !(min..=max).contains(&n) {
            return Err(Error::InvalidLength);
        }
        self.take(n)
    }
    fn lv_array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.lv(N, N)?.try_into().map_err(|_| Error::InvalidLength)
    }
    fn lve_array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.lve(N, N)?.try_into().map_err(|_| Error::InvalidLength)
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}
fn unique<T>(slot: &mut Option<T>, value: T, tag: u8) -> Result<(), Error> {
    if slot.is_some() {
        return Err(Error::DuplicateIe(tag));
    }
    *slot = Some(value);
    Ok(())
}

pub fn decode(bytes: &[u8]) -> Result<Message<'_>, Error> {
    if bytes.len() > MAX_MESSAGE_LEN {
        return Err(Error::TooLong);
    }
    let mut r = Reader(bytes);
    if r.byte()? != 0x7e {
        return Err(Error::WrongDiscriminator);
    }
    let header = r.byte()?;
    if header & 0xf0 != 0 {
        return Err(Error::NonzeroSpare);
    }
    if header != 0 {
        return Err(Error::ProtectedEnvelope(header));
    }
    match r.byte()? {
        AUTHENTICATION_REQUEST => {
            let ngksi = NgKsi::decode(r.byte()?)?;
            let abba = r.lv(2, 255)?;
            let mut rand = None;
            let mut autn = None;
            while !r.done() {
                let ie = r.byte()?;
                match ie {
                    0x21 => unique(&mut rand, r.array()?, ie)?,
                    0x20 => unique(&mut autn, r.lv_array()?, ie)?,
                    _ => return Err(Error::UnsupportedIe(ie)),
                }
            }
            Ok(Message::AuthenticationRequest(AuthenticationRequest {
                ngksi,
                abba,
                rand: rand.ok_or(Error::MissingIe(0x21))?,
                autn: autn.ok_or(Error::MissingIe(0x20))?,
            }))
        }
        AUTHENTICATION_RESPONSE => {
            let mut res_star = None;
            while !r.done() {
                let ie = r.byte()?;
                match ie {
                    0x2d => unique(&mut res_star, r.lv_array()?, ie)?,
                    _ => return Err(Error::UnsupportedIe(ie)),
                }
            }
            Ok(Message::AuthenticationResponse(AuthenticationResponse {
                res_star: res_star.ok_or(Error::MissingIe(0x2d))?,
            }))
        }
        AUTHENTICATION_FAILURE => {
            let cause = r.byte()?;
            let mut auts = None;
            while !r.done() {
                let ie = r.byte()?;
                match ie {
                    0x30 => unique(&mut auts, r.lv_array()?, ie)?,
                    _ => return Err(Error::UnsupportedIe(ie)),
                }
            }
            if cause == SYNCHRONIZATION_FAILURE && auts.is_none() {
                return Err(Error::MissingIe(0x30));
            }
            if cause != SYNCHRONIZATION_FAILURE && auts.is_some() {
                return Err(Error::UnexpectedAuts);
            }
            Ok(Message::AuthenticationFailure(AuthenticationFailure {
                cause,
                auts,
            }))
        }
        SECURITY_MODE_COMMAND => {
            let algorithms = r.byte()?;
            if algorithms & 0x88 != 0 {
                return Err(Error::InvalidValue);
            }
            let ngksi = NgKsi::decode(r.byte()?)?;
            let ue_security_capabilities = r.lv(2, 8)?;
            let mut imeisv_requested = None;
            let mut additional_security_info = None;
            while !r.done() {
                let ie = r.byte()?;
                match ie {
                    0xe0..=0xe1 => unique(&mut imeisv_requested, ie == 0xe1, 0xe0)?,
                    0xe2..=0xef => return Err(Error::InvalidValue),
                    0x36 => {
                        let [v] = r.lv_array()?;
                        if v & 0xfc != 0 {
                            return Err(Error::NonzeroSpare);
                        }
                        unique(&mut additional_security_info, v, ie)?;
                    }
                    _ => return Err(Error::UnsupportedIe(ie)),
                }
            }
            Ok(Message::SecurityModeCommand(SecurityModeCommand {
                ciphering: algorithms >> 4,
                integrity: algorithms & 0x0f,
                ngksi,
                ue_security_capabilities,
                imeisv_requested,
                additional_security_info,
            }))
        }
        SECURITY_MODE_COMPLETE => {
            let mut result = SecurityModeComplete::default();
            while !r.done() {
                let ie = r.byte()?;
                match ie {
                    0x77 => unique(&mut result.imeisv, r.lve_array()?, ie)?,
                    0x71 => unique(
                        &mut result.nas_message_container,
                        r.lve(1, MAX_MESSAGE_LEN)?,
                        ie,
                    )?,
                    _ => return Err(Error::UnsupportedIe(ie)),
                }
            }
            Ok(Message::SecurityModeComplete(result))
        }
        REGISTRATION_COMPLETE => {
            let mut result = RegistrationComplete::default();
            while !r.done() {
                let ie = r.byte()?;
                match ie {
                    0x73 => unique(&mut result.sor_acknowledgement, r.lve_array()?, ie)?,
                    _ => return Err(Error::UnsupportedIe(ie)),
                }
            }
            Ok(Message::RegistrationComplete(result))
        }
        v => Err(Error::UnsupportedMessage(v)),
    }
}

fn lv(out: &mut Vec<u8>, v: &[u8]) -> Result<(), Error> {
    let n = u8::try_from(v.len()).map_err(|_| Error::InvalidLength)?;
    out.push(n);
    out.extend_from_slice(v);
    Ok(())
}
fn lve(out: &mut Vec<u8>, v: &[u8]) -> Result<(), Error> {
    if v.len() > MAX_MESSAGE_LEN.saturating_sub(out.len() + 2) {
        return Err(Error::TooLong);
    }
    let n = u16::try_from(v.len()).map_err(|_| Error::InvalidLength)?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(v);
    Ok(())
}
fn tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<(), Error> {
    out.push(tag);
    lv(out, value)
}
fn tlve(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<(), Error> {
    out.push(tag);
    lve(out, value)
}

/// Produce a plain inner 5GMM message. Caller must wrap with negotiated NAS
/// integrity and encryption before transmitting when required by the procedure.
pub fn encode(message: &Message<'_>) -> Result<Vec<u8>, Error> {
    let mut out = vec![0x7e, 0x00];
    match message {
        Message::AuthenticationRequest(m) => {
            out.extend([AUTHENTICATION_REQUEST, m.ngksi.octet()?]);
            lv(&mut out, m.abba)?;
            out.push(0x21);
            out.extend(m.rand);
            tlv(&mut out, 0x20, &m.autn)?;
        }
        Message::AuthenticationResponse(m) => {
            out.push(AUTHENTICATION_RESPONSE);
            tlv(&mut out, 0x2d, &m.res_star)?;
        }
        Message::AuthenticationFailure(m) => {
            out.extend([AUTHENTICATION_FAILURE, m.cause]);
            if let Some(v) = &m.auts {
                tlv(&mut out, 0x30, v)?;
            }
        }
        Message::SecurityModeCommand(m) => {
            if m.ciphering > 7 || m.integrity > 7 {
                return Err(Error::InvalidValue);
            }
            out.extend([
                SECURITY_MODE_COMMAND,
                (m.ciphering << 4) | m.integrity,
                m.ngksi.octet()?,
            ]);
            lv(&mut out, m.ue_security_capabilities)?;
            if let Some(requested) = m.imeisv_requested {
                out.push(0xe0 | u8::from(requested));
            }
            if let Some(v) = m.additional_security_info {
                tlv(&mut out, 0x36, &[v])?;
            }
        }
        Message::SecurityModeComplete(m) => {
            out.push(SECURITY_MODE_COMPLETE);
            if let Some(v) = &m.imeisv {
                tlve(&mut out, 0x77, v)?;
            }
            if let Some(v) = m.nas_message_container {
                tlve(&mut out, 0x71, v)?;
            }
        }
        Message::RegistrationComplete(m) => {
            out.push(REGISTRATION_COMPLETE);
            if let Some(v) = &m.sor_acknowledgement {
                tlve(&mut out, 0x73, v)?;
            }
        }
    }
    decode(&out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    const REQUEST: &[u8] = &[
        0x7e, 0, 0x56, 2, 2, 0, 0, 0x21, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        0x20, 16, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
    ];
    const RESPONSE: &[u8] = &[
        0x7e, 0, 0x57, 0x2d, 16, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa,
        0xab, 0xac, 0xad, 0xae, 0xaf,
    ];
    const SYNC_FAIL: &[u8] = &[
        0x7e, 0, 0x59, 21, 0x30, 14, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13,
    ];
    const SMC: &[u8] = &[0x7e, 0, 0x5d, 0x22, 2, 2, 0xa0, 0xa0, 0xe1, 0x36, 1, 2];
    const SMC_COMPLETE: &[u8] = &[
        0x7e, 0, 0x5e, 0x77, 0, 9, 0x45, 0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0xf5, 0x71, 0,
        4, 0x7e, 0, 0x41, 0x71,
    ];

    fn round_trip(wire: &[u8]) {
        let decoded = decode(wire).unwrap();
        assert_eq!(encode(&decoded).unwrap(), wire);
    }
    fn expect_err(wire: &[u8], err: Error) {
        match decode(wire) {
            Err(actual) => assert_eq!(actual, err),
            Ok(_) => panic!("unexpected successful decode"),
        }
    }
    #[test]
    fn known_aka_wire() {
        round_trip(REQUEST);
        let Message::AuthenticationRequest(m) = decode(REQUEST).unwrap() else {
            panic!()
        };
        assert_eq!(
            m.ngksi,
            NgKsi {
                mapped: false,
                id: 2
            }
        );
        assert_eq!(m.abba, &[0, 0]);
        assert_eq!(
            m.rand,
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
        assert_eq!(
            m.autn,
            [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]
        );
        round_trip(RESPONSE);
        let Message::AuthenticationResponse(m) = decode(RESPONSE).unwrap() else {
            panic!()
        };
        assert_eq!(
            m.res_star,
            [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf
            ]
        );
        round_trip(SYNC_FAIL);
        round_trip(&[0x7e, 0, 0x59, 20]);
    }
    #[test]
    fn known_security_messages() {
        round_trip(SMC);
        let Message::SecurityModeCommand(m) = decode(SMC).unwrap() else {
            panic!()
        };
        assert_eq!((m.ciphering, m.integrity), (2, 2));
        assert_eq!(m.ue_security_capabilities, &[0xa0, 0xa0]);
        assert_eq!(m.imeisv_requested, Some(true));
        assert_eq!(m.additional_security_info, Some(2));
        round_trip(SMC_COMPLETE);
        let Message::SecurityModeComplete(m) = decode(SMC_COMPLETE).unwrap() else {
            panic!()
        };
        assert_eq!(m.nas_message_container, Some(&[0x7e, 0, 0x41, 0x71][..]));
        round_trip(&[0x7e, 0, 0x5e]);
        round_trip(&[0x7e, 0, 0x43]);
        let mut ack = vec![0x7e, 0, 0x43, 0x73, 0, 17];
        ack.extend([1; 17]);
        round_trip(&ack);
    }
    #[test]
    fn reject_bad_envelopes() {
        expect_err(&[0x2e, 0, 0x56], Error::WrongDiscriminator);
        expect_err(&[0x7e, 0x04, 0x56], Error::ProtectedEnvelope(4));
        expect_err(&[0x7e, 0x10, 0x56], Error::NonzeroSpare);
        expect_err(&[0x7e, 0, 0x41], Error::UnsupportedMessage(0x41));
        expect_err(&vec![0; MAX_MESSAGE_LEN + 1], Error::TooLong);
    }
    #[test]
    fn required_fields_cannot_be_truncated() {
        for wire in [REQUEST, RESPONSE, SYNC_FAIL] {
            for n in 0..wire.len() {
                assert!(
                    decode(&wire[..n]).is_err(),
                    "valid unexpected prefix of length {n}"
                );
            }
        }
        for n in 0..8 {
            assert!(decode(&SMC[..n]).is_err());
        }
        expect_err(&SMC_COMPLETE[..5], Error::Truncated);
    }
    #[test]
    fn duplicate_ies() {
        let mut req = REQUEST.to_vec();
        req.extend_from_slice(&REQUEST[7..24]);
        expect_err(&req, Error::DuplicateIe(0x21));
        let mut response = RESPONSE.to_vec();
        response.extend_from_slice(&RESPONSE[3..]);
        expect_err(&response, Error::DuplicateIe(0x2d));
        let mut smc = SMC.to_vec();
        smc.push(0xe0);
        expect_err(&smc, Error::DuplicateIe(0xe0));
    }
    #[test]
    fn malformed_lengths_and_unsupported_elements() {
        let mut req = REQUEST.to_vec();
        req[3] = 7;
        expect_err(&req, Error::InvalidValue);
        req[3] = 2;
        req[4] = 1;
        expect_err(&req, Error::InvalidLength);
        let mut response = RESPONSE.to_vec();
        response[4] = 15;
        expect_err(&response, Error::InvalidLength);
        expect_err(
            &[0x7e, 0, 0x57, 0x78, 0, 4, 1, 2, 3, 4],
            Error::UnsupportedIe(0x78),
        );
        expect_err(&[0x7e, 0, 0x59, 21], Error::MissingIe(0x30));
        let mut failure = SYNC_FAIL.to_vec();
        failure[3] = 20;
        expect_err(&failure, Error::UnexpectedAuts);
        expect_err(&[0x7e, 0, 0x5e, 0x71, 0, 0], Error::InvalidLength);
        expect_err(&[0x7e, 0, 0x5e, 0x71, 0xff, 0xff], Error::InvalidLength);
        expect_err(&[0x7e, 0, 0x43, 0x73, 0, 16], Error::InvalidLength);
    }
    #[test]
    fn encoding_rejects_invalid_public_structs() {
        let data = vec![0; MAX_MESSAGE_LEN];
        let m = Message::SecurityModeComplete(SecurityModeComplete {
            imeisv: None,
            nas_message_container: Some(&data),
        });
        assert_eq!(encode(&m), Err(Error::TooLong));
        let m = Message::AuthenticationRequest(AuthenticationRequest {
            ngksi: NgKsi {
                mapped: false,
                id: 7,
            },
            abba: &[0, 0],
            rand: [0; 16],
            autn: [0; 16],
        });
        assert_eq!(encode(&m), Err(Error::InvalidValue));
        let m = Message::AuthenticationFailure(AuthenticationFailure {
            cause: 21,
            auts: None,
        });
        assert_eq!(encode(&m), Err(Error::MissingIe(0x30)));
    }
}
