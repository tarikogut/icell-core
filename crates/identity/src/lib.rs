#![forbid(unsafe_code)]
//! 5GS mobile identity value codecs (TS 24.501 v18.11.1 §9.11.3.4).
//! IMSI-format SUCI framing, lab-only null-scheme resolution, 5G-GUTI.
//! Encrypted SUCI is never treated as an IMSI; SIDF/ECIES is not implemented.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidDigits,
    InvalidLength,
    InvalidSpareBits,
    UnsupportedIdentity(u8),
    UnsupportedSupiFormat(u8),
    InvalidNullSchemeKey,
    UnsupportedConcealment,
    InvalidAmfId,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Plmn {
    mcc: String,
    mnc: String,
}

fn digits(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

impl Plmn {
    pub fn new(mcc: &str, mnc: &str) -> Result<Self, Error> {
        if !digits(mcc, 3, 3) || !digits(mnc, 2, 3) {
            return Err(Error::InvalidDigits);
        }
        Ok(Self {
            mcc: mcc.into(),
            mnc: mnc.into(),
        })
    }

    pub fn mcc(&self) -> &str {
        &self.mcc
    }
    pub fn mnc(&self) -> &str {
        &self.mnc
    }

    pub fn encode(&self) -> [u8; 3] {
        let mcc = self.mcc.as_bytes();
        let mnc = self.mnc.as_bytes();
        let a = |d: u8| d - b'0';
        let third = mnc.get(2).map_or(15, |d| a(*d));
        [
            (a(mcc[1]) << 4) | a(mcc[0]),
            (third << 4) | a(mcc[2]),
            (a(mnc[1]) << 4) | a(mnc[0]),
        ]
    }

    pub fn decode(bytes: [u8; 3]) -> Result<Self, Error> {
        let [x, y, z] = bytes;
        let values = [x & 15, x >> 4, y & 15, z & 15, z >> 4];
        if values.iter().any(|d| *d > 9) || !matches!(y >> 4, 0..=9 | 15) {
            return Err(Error::InvalidDigits);
        }
        let text = |ds: &[u8]| ds.iter().map(|d| char::from(b'0' + d)).collect::<String>();
        let mcc = text(&values[..3]);
        let mut mnc = text(&values[3..]);
        if y >> 4 != 15 {
            mnc.push(char::from(b'0' + (y >> 4)));
        }
        Self::new(&mcc, &mnc)
    }

    /// Serving network name for a 3GPP PLMN; two-digit MNCs are left-padded.
    pub fn serving_network_name(&self) -> String {
        format!("5G:mnc{:0>3}.mcc{}.3gppnetwork.org", self.mnc, self.mcc)
    }
}

impl fmt::Debug for Plmn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plmn")
            .field("mcc", &self.mcc)
            .field("mnc", &self.mnc)
            .finish()
    }
}

/// Permanent subscriber identity. Explicit access is required; Debug redacts it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Supi(String);

impl Supi {
    pub fn from_imsi(imsi: &str) -> Result<Self, Error> {
        if !digits(imsi, 6, 15) {
            return Err(Error::InvalidDigits);
        }
        Ok(Self(imsi.to_owned()))
    }

    pub fn imsi(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Supi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Supi([REDACTED])")
    }
}

fn bcd_pack(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|pair| {
            let low = pair[0] - b'0';
            let high = pair.get(1).map_or(15, |v| *v - b'0');
            (high << 4) | low
        })
        .collect()
}

fn bcd_unpack(bytes: &[u8], allow_multiple_fillers: bool) -> Result<String, Error> {
    let mut out = String::new();
    let mut filler = false;
    for (i, byte) in bytes.iter().enumerate() {
        for (j, nibble) in [byte & 15, byte >> 4].into_iter().enumerate() {
            match nibble {
                0..=9 if !filler => out.push(char::from(b'0' + nibble)),
                15 if allow_multiple_fillers || (i + 1 == bytes.len() && j == 1) => filler = true,
                _ => return Err(Error::InvalidDigits),
            }
        }
    }
    if out.is_empty() {
        return Err(Error::InvalidDigits);
    }
    Ok(out)
}

#[derive(Clone, PartialEq, Eq)]
pub struct Suci {
    plmn: Plmn,
    routing: String,
    scheme_id: u8,
    key_id: u8,
    scheme_output: Vec<u8>,
}

impl fmt::Debug for Suci {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Suci")
            .field("plmn", &self.plmn)
            .field("scheme_id", &self.scheme_id)
            .field("key_id", &self.key_id)
            .field("scheme_output_length", &self.scheme_output.len())
            .finish()
    }
}

impl Suci {
    pub fn new_null(plmn: Plmn, routing: &str, msin: &str) -> Result<Self, Error> {
        if !digits(routing, 1, 4) || !digits(msin, 1, 15 - 3 - plmn.mnc.len()) {
            return Err(Error::InvalidDigits);
        }
        Ok(Self {
            plmn,
            routing: routing.into(),
            scheme_id: 0,
            key_id: 0,
            scheme_output: bcd_pack(msin),
        })
    }

    pub fn plmn(&self) -> &Plmn {
        &self.plmn
    }
    pub fn protection_scheme(&self) -> u8 {
        self.scheme_id
    }
    pub fn home_key_id(&self) -> u8 {
        self.key_id
    }

    /// Use only for an explicitly configured null-scheme test network.
    pub fn resolve_null(&self) -> Result<Supi, Error> {
        if self.scheme_id != 0 {
            return Err(Error::UnsupportedConcealment);
        }
        let msin = bcd_unpack(&self.scheme_output, false)?;
        Supi::from_imsi(&format!("{}{}{}", self.plmn.mcc, self.plmn.mnc, msin))
    }

    pub fn decode(value: &[u8]) -> Result<Self, Error> {
        let [kind, a, b, c, r1, r2, scheme, key, output @ ..] = value else {
            return Err(Error::InvalidLength);
        };
        if kind & 7 != 1 {
            return Err(Error::UnsupportedIdentity(kind & 7));
        }
        if kind & 0x88 != 0 || scheme & 0xf0 != 0 {
            return Err(Error::InvalidSpareBits);
        }
        let format = (kind >> 4) & 7;
        if format != 0 {
            return Err(Error::UnsupportedSupiFormat(format));
        }
        let plmn = Plmn::decode([*a, *b, *c])?;
        let routing = bcd_unpack(&[*r1, *r2], true)?;
        if output.is_empty() || value.len() > u16::MAX as usize {
            return Err(Error::InvalidLength);
        }
        if *scheme == 0 {
            if *key != 0 {
                return Err(Error::InvalidNullSchemeKey);
            }
            let msin = bcd_unpack(output, false)?;
            return Self::new_null(plmn, &routing, &msin);
        }
        // Preserve encrypted/unknown scheme output for later SIDF. Never decrypt
        // or resolve this to a permanent subscriber identity in this milestone.
        Ok(Self {
            plmn,
            routing,
            scheme_id: *scheme,
            key_id: *key,
            scheme_output: output.to_vec(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut value = vec![1];
        value.extend_from_slice(&self.plmn.encode());
        let mut routing = bcd_pack(&self.routing);
        routing.resize(2, 0xff);
        value.extend_from_slice(&routing);
        value.extend_from_slice(&[self.scheme_id, self.key_id]);
        value.extend_from_slice(&self.scheme_output);
        value
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Guti {
    pub plmn: Plmn,
    pub region: u8,
    set: u16,
    pointer: u8,
    tmsi: u32,
}

impl fmt::Debug for Guti {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Guti")
            .field("plmn", &self.plmn)
            .field("region", &self.region)
            .field("set", &self.set)
            .field("pointer", &self.pointer)
            .field("tmsi", &"[REDACTED]")
            .finish()
    }
}

impl Guti {
    pub fn new(plmn: Plmn, region: u8, set: u16, pointer: u8, tmsi: u32) -> Result<Self, Error> {
        if set > 1023 || pointer > 63 {
            return Err(Error::InvalidAmfId);
        }
        Ok(Self {
            plmn,
            region,
            set,
            pointer,
            tmsi,
        })
    }

    pub fn set(&self) -> u16 {
        self.set
    }
    pub fn pointer(&self) -> u8 {
        self.pointer
    }
    pub fn tmsi(&self) -> u32 {
        self.tmsi
    }

    pub fn decode(value: &[u8]) -> Result<Self, Error> {
        let [kind, a, b, c, region, amf1, amf2, t1, t2, t3, t4] = value else {
            return Err(Error::InvalidLength);
        };
        if *kind != 0xf2 {
            return Err(Error::InvalidSpareBits);
        }
        let amf = u16::from_be_bytes([*amf1, *amf2]);
        Self::new(
            Plmn::decode([*a, *b, *c])?,
            *region,
            amf >> 6,
            (amf & 63) as u8,
            u32::from_be_bytes([*t1, *t2, *t3, *t4]),
        )
    }

    pub fn encode(&self) -> [u8; 11] {
        let [a, b, c] = self.plmn.encode();
        let [x, y] = ((self.set << 6) | u16::from(self.pointer)).to_be_bytes();
        let [t1, t2, t3, t4] = self.tmsi.to_be_bytes();
        [0xf2, a, b, c, self.region, x, y, t1, t2, t3, t4]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MobileIdentity {
    Suci(Suci),
    Guti(Guti),
}
impl MobileIdentity {
    pub fn decode(value: &[u8]) -> Result<Self, Error> {
        match value.first().ok_or(Error::InvalidLength)? & 7 {
            1 => Suci::decode(value).map(Self::Suci),
            2 => Guti::decode(value).map(Self::Guti),
            other => Err(Error::UnsupportedIdentity(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plmn_two_three_digits_and_serving_network() {
        let p = Plmn::new("999", "70").unwrap();
        assert_eq!(p.encode(), [0x99, 0xf9, 0x07]);
        assert_eq!(Plmn::decode(p.encode()).unwrap(), p);
        assert_eq!(p.serving_network_name(), "5G:mnc070.mcc999.3gppnetwork.org");
        let p = Plmn::new("999", "701").unwrap();
        assert_eq!(p.encode(), [0x99, 0x19, 0x07]);
        assert_eq!(Plmn::decode(p.encode()).unwrap(), p);
        assert!(Plmn::decode([0x9f, 0xf9, 7]).is_err());
    }

    #[test]
    fn suci_null_roundtrip_synthetic() {
        let p = Plmn::new("999", "70").unwrap();
        let s = Suci::new_null(p, "0", "1234567890").unwrap();
        let wire = [
            0x01, 0x99, 0xf9, 0x07, 0xf0, 0xff, 0, 0, 0x21, 0x43, 0x65, 0x87, 0x09,
        ];
        assert_eq!(s.encode(), wire);
        let read = Suci::decode(&wire).unwrap();
        assert_eq!(read, s);
        assert_eq!(read.resolve_null().unwrap().imsi(), "999701234567890");
        assert!(!format!("{read:?}").contains("1234567890"));
        assert!(!format!("{:?}", read.resolve_null().unwrap()).contains("99970"));
    }
    #[test]
    fn odd_digits_and_routing_filler() {
        let s = Suci::new_null(Plmn::new("999", "701").unwrap(), "123", "123456789").unwrap();
        let bytes = s.encode();
        assert_eq!(&bytes[4..6], &[0x21, 0xf3]);
        assert_eq!(*bytes.last().unwrap(), 0xf9);
        assert_eq!(Suci::decode(&bytes).unwrap(), s);
    }
    #[test]
    fn concealed_suci_not_resolvable() {
        let wire = [1, 0x99, 0xf9, 7, 0xf0, 0xff, 1, 7, 0xaa, 0xbb];
        let s = Suci::decode(&wire).unwrap();
        assert_eq!(s.encode(), wire);
        assert_eq!(s.resolve_null(), Err(Error::UnsupportedConcealment));
    }
    #[test]
    fn suci_bad_lengths_digits_and_spare_bits() {
        let wire = [1, 0x99, 0xf9, 7, 0xf0, 0xff, 0, 0, 0x21];
        for end in 0..9 {
            assert!(Suci::decode(&wire[..end]).is_err());
        }
        for (at, byte) in [(0, 0x81), (4, 0x0f), (6, 0x10), (7, 1), (8, 0xaf)] {
            let mut broken = wire;
            broken[at] = byte;
            assert!(Suci::decode(&broken).is_err(), "offset {at}");
        }
        assert_eq!(
            Suci::decode(&[0x11, 0x99, 0xf9, 7, 0xf0, 0xff, 0, 0, 0x21]),
            Err(Error::UnsupportedSupiFormat(1))
        );
    }
    #[test]
    fn guti_bitfields_and_privacy() {
        let guti = Guti::new(Plmn::new("999", "70").unwrap(), 9, 0x2ab, 0x2c, 0x11223344).unwrap();
        let wire = [0xf2, 0x99, 0xf9, 7, 9, 0xaa, 0xec, 0x11, 0x22, 0x33, 0x44];
        assert_eq!(guti.encode(), wire);
        assert_eq!(Guti::decode(&wire).unwrap(), guti);
        assert_eq!(Guti::decode(&wire[..10]), Err(Error::InvalidLength));
        assert!(Guti::new(guti.plmn.clone(), 0, 1024, 0, 0).is_err());
        assert!(Guti::new(guti.plmn.clone(), 0, 0, 64, 0).is_err());
        assert!(!format!("{guti:?}").contains("287454020"));
    }
}
