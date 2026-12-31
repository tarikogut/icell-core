//! Bounded, transport-independent Diameter framing subset.
//! RFC 6733 sections 3–4; command labels from 3GPP TS 29.229 and 29.272.
//! No live peer, key negotiation, authentication, or HSS functionality.

pub const MAX_FRAME: usize = 65_536;
const MAX_AVPS: usize = 256;
const HEADER: usize = 20;
const R: u8 = 0x80;
const P: u8 = 0x40;
const E: u8 = 0x20;
const T: u8 = 0x10;
const V: u8 = 0x80;
const M: u8 = 0x40;

pub const APP_BASE: u32 = 0;
pub const APP_CX: u32 = 16_777_216;
pub const APP_S6A: u32 = 16_777_251;
pub const VENDOR_3GPP: u32 = 10_415;
pub const CER_CEA: u32 = 257;
pub const DWR_DWA: u32 = 280;
pub const DPR_DPA: u32 = 282;
pub const UAR_UAA: u32 = 300;
pub const SAR_SAA: u32 = 301;
pub const LIR_LIA: u32 = 302;
pub const MAR_MAA: u32 = 303;
pub const RTR_RTA: u32 = 304;
pub const PPR_PPA: u32 = 305;
pub const ULR_ULA: u32 = 316;
pub const AIR_AIA: u32 = 318;
pub const AVP_USER_NAME: u32 = 1;
pub const AVP_HOST_IP_ADDRESS: u32 = 257;
pub const AVP_AUTH_APPLICATION_ID: u32 = 258;
pub const AVP_VENDOR_ID: u32 = 266;
pub const AVP_RESULT_CODE: u32 = 268;
pub const AVP_PRODUCT_NAME: u32 = 269;
pub const AVP_ORIGIN_HOST: u32 = 264;
pub const AVP_ORIGIN_REALM: u32 = 296;
pub const AVP_SESSION_ID: u32 = 263;
pub const AVP_DESTINATION_REALM: u32 = 283;
pub const AVP_DESTINATION_HOST: u32 = 293;
pub const AVP_VENDOR_SPECIFIC_APPLICATION_ID: u32 = 260;
pub const CX_VISITED_NETWORK_IDENTIFIER: u32 = 600;
pub const CX_PUBLIC_IDENTITY: u32 = 601;
pub const CX_SERVER_NAME: u32 = 602;
pub const CX_SIP_NUMBER_AUTH_ITEMS: u32 = 607;
pub const S6A_VISITED_PLMN_ID: u32 = 1407;
pub const S6A_NUMBER_OF_REQUESTED_VECTORS: u32 = 1410;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    Trailing,
    TooLarge,
    Version,
    Length,
    Flags,
    Vendor,
    Padding,
    UnknownCommand,
    UnknownMandatoryAvp { vendor: Option<u32>, code: u32 },
    BadValue,
    MissingAvp,
    DuplicateAvp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub flags: u8,
    pub command: u32,
    pub application: u32,
    pub hop_by_hop: u32,
    pub end_to_end: u32,
}
impl Header {
    pub fn request(&self) -> bool {
        self.flags & R != 0
    }
    pub fn validate(&self) -> Result<(), Error> {
        if self.command == 0 || self.command > 0xff_ffff {
            return Err(Error::BadValue);
        }
        if self.flags & 0x0f != 0
            || self.request() && self.flags & E != 0
            || !self.request() && self.flags & T != 0
        {
            return Err(Error::Flags);
        }
        Ok(())
    }
    /// A command class is not authorization and does not validate application AVPs.
    pub fn dispatch(&self) -> Result<Command, Error> {
        self.validate()?;
        let class = match (self.application, self.command) {
            (APP_BASE, CER_CEA) => Command::Capabilities,
            (APP_BASE, DWR_DWA) => Command::Watchdog,
            (APP_BASE, DPR_DPA) => Command::Disconnect,
            (APP_CX, UAR_UAA) => Command::CxAuthorization,
            (APP_CX, SAR_SAA) => Command::CxServerAssignment,
            (APP_CX, LIR_LIA) => Command::CxLocation,
            (APP_CX, MAR_MAA) => Command::CxMultimediaAuth,
            (APP_CX, RTR_RTA) => Command::CxRegistrationTermination,
            (APP_CX, PPR_PPA) => Command::CxPushProfile,
            (APP_S6A, ULR_ULA) => Command::S6aUpdateLocation,
            (APP_S6A, AIR_AIA) => Command::S6aAuthenticationInfo,
            _ => return Err(Error::UnknownCommand),
        };
        // CER, DWR, DPR are peer messages and cannot be proxied; Cx/S6a
        // commands in this selected application table are marked PXY.
        if (self.application == APP_BASE) == (self.flags & P != 0) {
            return Err(Error::Flags);
        }
        Ok(class)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Capabilities,
    Watchdog,
    Disconnect,
    CxAuthorization,
    CxServerAssignment,
    CxLocation,
    CxMultimediaAuth,
    CxRegistrationTermination,
    CxPushProfile,
    S6aUpdateLocation,
    S6aAuthenticationInfo,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Avp<'a> {
    pub code: u32,
    pub mandatory: bool,
    pub vendor: Option<u32>,
    pub data: &'a [u8],
}
impl Avp<'_> {
    pub fn unsigned32(&self) -> Result<u32, Error> {
        self.data
            .try_into()
            .map(u32::from_be_bytes)
            .map_err(|_| Error::BadValue)
    }
    fn length(&self) -> Result<usize, Error> {
        if self.code == 0 || self.vendor == Some(0) {
            return Err(Error::Vendor);
        }
        let header = if self.vendor.is_some() { 12 } else { 8 };
        let n = header + self.data.len();
        if n > MAX_FRAME {
            return Err(Error::TooLarge);
        }
        Ok(n)
    }
}
pub struct Message<'a> {
    pub header: Header,
    pub avps: Vec<Avp<'a>>,
}
fn u24(b: &[u8]) -> u32 {
    u32::from_be_bytes([0, b[0], b[1], b[2]])
}
fn u32be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
fn put24(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes()[1..]);
}

impl<'a> Message<'a> {
    /// Require one exact complete frame and strict zero reserved/padding bits.
    pub fn parse(raw: &'a [u8]) -> Result<Self, Error> {
        if raw.len() > MAX_FRAME {
            return Err(Error::TooLarge);
        }
        if raw.len() < HEADER {
            return Err(Error::Truncated);
        }
        if raw[0] != 1 {
            return Err(Error::Version);
        }
        let length = u24(&raw[1..4]) as usize;
        if !(HEADER..=MAX_FRAME).contains(&length) || length % 4 != 0 {
            return Err(Error::Length);
        }
        if raw.len() < length {
            return Err(Error::Truncated);
        }
        if raw.len() > length {
            return Err(Error::Trailing);
        }
        let header = Header {
            flags: raw[4],
            command: u24(&raw[5..8]),
            application: u32be(&raw[8..12]),
            hop_by_hop: u32be(&raw[12..16]),
            end_to_end: u32be(&raw[16..20]),
        };
        header.validate()?;
        let avps = parse_avps(&raw[HEADER..])?;
        Ok(Self { header, avps })
    }
    /// Caller supplies a dictionary for the selected application and command.
    /// Unknown mandatory AVPs fail closed; optional ones remain opaque.
    pub fn check_mandatory(&self, known: impl Fn(Option<u32>, u32) -> bool) -> Result<(), Error> {
        check_mandatory(&self.avps, known)
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.header.validate()?;
        if self.avps.len() > MAX_AVPS {
            return Err(Error::TooLarge);
        }
        let mut length = HEADER;
        for avp in &self.avps {
            let n = avp.length()?;
            length += (n + 3) & !3;
            if length > MAX_FRAME {
                return Err(Error::TooLarge);
            }
        }
        let mut output = Vec::with_capacity(length);
        output.push(1);
        put24(&mut output, length as u32);
        output.push(self.header.flags);
        put24(&mut output, self.header.command);
        output.extend_from_slice(&self.header.application.to_be_bytes());
        output.extend_from_slice(&self.header.hop_by_hop.to_be_bytes());
        output.extend_from_slice(&self.header.end_to_end.to_be_bytes());
        for avp in &self.avps {
            let n = avp.length()?;
            output.extend_from_slice(&avp.code.to_be_bytes());
            output
                .push(if avp.vendor.is_some() { V } else { 0 } | if avp.mandatory { M } else { 0 });
            put24(&mut output, n as u32);
            if let Some(vendor) = avp.vendor {
                output.extend_from_slice(&vendor.to_be_bytes());
            }
            output.extend_from_slice(avp.data);
            output.resize((output.len() + 3) & !3, 0);
        }
        Ok(output)
    }
    /// Minimal CER/CEA lab profile, not a complete RFC capability negotiation.
    pub fn validate_capabilities(&self) -> Result<(), Error> {
        if self.header.dispatch()? != Command::Capabilities {
            return Err(Error::UnknownCommand);
        }
        for code in [AVP_ORIGIN_HOST, AVP_ORIGIN_REALM, AVP_PRODUCT_NAME] {
            let a = self.unique_base(code)?;
            if a.data.is_empty() || !a.data.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
                return Err(Error::BadValue);
            }
        }
        self.unique_base(AVP_VENDOR_ID)?.unsigned32()?;
        let mut addresses = 0;
        for a in self
            .avps
            .iter()
            .filter(|a| a.vendor.is_none() && a.code == AVP_HOST_IP_ADDRESS)
        {
            addresses += 1;
            if !matches!(
                (a.data.get(..2), a.data.len()),
                (Some([0, 1]), 6) | (Some([0, 2]), 18)
            ) {
                return Err(Error::BadValue);
            }
        }
        if addresses == 0 {
            return Err(Error::MissingAvp);
        }
        if self.header.request() {
            if self
                .avps
                .iter()
                .any(|a| a.vendor.is_none() && a.code == AVP_RESULT_CODE)
            {
                return Err(Error::BadValue);
            }
        } else {
            self.unique_base(AVP_RESULT_CODE)?.unsigned32()?;
        }
        Ok(())
    }
    fn unique_base(&self, code: u32) -> Result<&Avp<'a>, Error> {
        let mut matching = self
            .avps
            .iter()
            .filter(|a| a.vendor.is_none() && a.code == code);
        let first = matching.next().ok_or(Error::MissingAvp)?;
        if matching.next().is_some() {
            return Err(Error::DuplicateAvp);
        }
        Ok(first)
    }
}

/// Parse the content of a known Grouped AVP without recursion. Caller determines
/// grouping from a validated dictionary and must impose an application depth limit.
pub fn parse_avps(mut raw: &[u8]) -> Result<Vec<Avp<'_>>, Error> {
    if raw.len() > MAX_FRAME {
        return Err(Error::TooLarge);
    }
    let mut avps = Vec::new();
    while !raw.is_empty() {
        if avps.len() >= MAX_AVPS {
            return Err(Error::TooLarge);
        }
        if raw.len() < 8 {
            return Err(Error::Truncated);
        }
        let code = u32be(&raw[..4]);
        let flags = raw[4];
        // RFC 6733 reserves P and the five low-order AVP bits; strict lab policy.
        if flags & 0x3f != 0 {
            return Err(Error::Flags);
        }
        let n = u24(&raw[5..8]) as usize;
        let header = if flags & V != 0 { 12 } else { 8 };
        if n < header {
            return Err(Error::Length);
        }
        let padded = (n + 3) & !3;
        if padded > raw.len() {
            return Err(Error::Truncated);
        }
        let vendor = if flags & V != 0 {
            Some(u32be(&raw[8..12]))
        } else {
            None
        };
        if code == 0 || vendor == Some(0) {
            return Err(Error::Vendor);
        }
        if raw[n..padded].iter().any(|&b| b != 0) {
            return Err(Error::Padding);
        }
        avps.push(Avp {
            code,
            mandatory: flags & M != 0,
            vendor,
            data: &raw[header..n],
        });
        raw = &raw[padded..];
    }
    Ok(avps)
}
pub fn check_mandatory(
    avps: &[Avp<'_>],
    known: impl Fn(Option<u32>, u32) -> bool,
) -> Result<(), Error> {
    for a in avps {
        if a.mandatory && !known(a.vendor, a.code) {
            return Err(Error::UnknownMandatoryAvp {
                vendor: a.vendor,
                code: a.code,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn header() -> Header {
        Header {
            flags: R | P,
            command: UAR_UAA,
            application: APP_CX,
            hop_by_hop: 0x01020304,
            end_to_end: 0x05060708,
        }
    }
    fn sample() -> Message<'static> {
        Message {
            header: header(),
            avps: vec![
                Avp {
                    code: CX_PUBLIC_IDENTITY,
                    mandatory: true,
                    vendor: Some(VENDOR_3GPP),
                    data: b"sip:alice@example.invalid",
                },
                Avp {
                    code: AVP_USER_NAME,
                    mandatory: true,
                    vendor: None,
                    data: b"abc",
                },
            ],
        }
    }
    fn error(b: &[u8]) -> Error {
        Message::parse(b).err().unwrap()
    }
    #[test]
    fn explicit_wire() {
        let wire = [
            1, 0, 0, 32, 0xc0, 0, 1, 44, 1, 0, 0, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 1, 0x40,
            0, 0, 11, b'a', b'b', b'c', 0,
        ];
        let m = Message::parse(&wire).unwrap();
        assert_eq!(m.header, header());
        assert_eq!(m.avps[0].data, b"abc");
        assert_eq!(m.encode().unwrap(), wire);
    }
    #[test]
    fn roundtrip_vendor_and_padding() {
        let frame = sample().encode().unwrap();
        let parsed = Message::parse(&frame).unwrap();
        assert!(parsed.avps == sample().avps);
        assert_eq!(parsed.encode().unwrap(), frame);
        assert_eq!(parsed.header.dispatch(), Ok(Command::CxAuthorization));
    }
    #[test]
    fn wrong_lengths_versions_and_truncation() {
        let f = sample().encode().unwrap();
        for i in 0..f.len() {
            assert!(Message::parse(&f[..i]).is_err());
        }
        let mut b = f.clone();
        b[0] = 2;
        assert_eq!(error(&b), Error::Version);
        let mut b = f.clone();
        b[3] -= 1;
        assert_eq!(error(&b), Error::Length);
        let mut b = f.clone();
        b.extend_from_slice(&[0; 4]);
        assert_eq!(error(&b), Error::Trailing);
        let mut b = f;
        b[26] = 0;
        b[27] = 7;
        assert_eq!(error(&b), Error::Length);
    }
    #[test]
    fn reserved_both_flags_and_request_error() {
        let f = sample().encode().unwrap();
        let mut b = f.clone();
        b[4] |= 1;
        assert_eq!(error(&b), Error::Flags);
        let mut b = f.clone();
        b[4] |= E;
        assert_eq!(error(&b), Error::Flags);
        let mut b = f.clone();
        b[4] = P | T;
        assert_eq!(error(&b), Error::Flags);
        let mut b = f;
        b[24] |= 0x20;
        assert_eq!(error(&b), Error::Flags);
    }
    #[test]
    fn bad_vendor_and_padding() {
        let f = sample().encode().unwrap();
        let mut b = f.clone();
        b[28..32].fill(0);
        assert_eq!(error(&b), Error::Vendor);
        let mut b = f;
        *b.last_mut().unwrap() = 0xff;
        assert_eq!(error(&b), Error::Padding);
    }
    #[test]
    fn mandatory_vendor_dictionary_and_optional_unknown() {
        let mut m = sample();
        assert_eq!(
            m.check_mandatory(|_, _| false),
            Err(Error::UnknownMandatoryAvp {
                vendor: Some(VENDOR_3GPP),
                code: CX_PUBLIC_IDENTITY
            })
        );
        m.avps.push(Avp {
            code: 399999,
            mandatory: false,
            vendor: None,
            data: &[],
        });
        assert_eq!(
            m.check_mandatory(|v, c| (v, c) == (Some(VENDOR_3GPP), CX_PUBLIC_IDENTITY)
                || (v, c) == (None, AVP_USER_NAME)),
            Ok(())
        );
    }
    #[test]
    fn command_and_application_boundary() {
        let mut h = header();
        h.command = ULR_ULA;
        assert_eq!(h.dispatch(), Err(Error::UnknownCommand));
        h.application = APP_S6A;
        assert_eq!(h.dispatch(), Ok(Command::S6aUpdateLocation));
        h.flags = R;
        assert_eq!(h.dispatch(), Err(Error::Flags));
        h.application = APP_BASE;
        h.command = CER_CEA;
        assert_eq!(h.dispatch(), Ok(Command::Capabilities));
    }
    fn base(code: u32, data: &[u8]) -> Avp<'_> {
        Avp {
            code,
            mandatory: true,
            vendor: None,
            data,
        }
    }
    #[test]
    fn capability_request_answer_minimum() {
        let mut m = Message {
            header: Header {
                application: APP_BASE,
                command: CER_CEA,
                flags: R,
                ..header()
            },
            avps: vec![
                base(AVP_ORIGIN_HOST, b"lab.example.invalid"),
                base(AVP_ORIGIN_REALM, b"example.invalid"),
                base(AVP_PRODUCT_NAME, b"iCell Lab"),
                base(AVP_VENDOR_ID, &[0, 0, 0, 0]),
                base(AVP_HOST_IP_ADDRESS, &[0, 1, 127, 0, 0, 1]),
            ],
        };
        assert_eq!(m.validate_capabilities(), Ok(()));
        m.header.flags = 0;
        assert_eq!(m.validate_capabilities(), Err(Error::MissingAvp));
        m.avps.push(base(AVP_RESULT_CODE, &[0, 0, 7, 209]));
        assert_eq!(m.validate_capabilities(), Ok(()));
        let wire = m.encode().unwrap();
        assert_eq!(
            Message::parse(&wire).unwrap().validate_capabilities(),
            Ok(())
        );
        m.avps.push(base(AVP_RESULT_CODE, &[0, 0, 7, 209]));
        assert_eq!(m.validate_capabilities(), Err(Error::DuplicateAvp));
    }
    #[test]
    fn bounded_avps_and_group() {
        let mut m = sample();
        m.avps = vec![base(AVP_USER_NAME, b"x"); 257];
        assert_eq!(m.encode(), Err(Error::TooLarge));
        let f = sample().encode().unwrap();
        let group = parse_avps(&f[HEADER..]).unwrap();
        assert!(group == sample().avps);
        assert!(parse_avps(&vec![0; MAX_FRAME + 1]).is_err());
    }
}
