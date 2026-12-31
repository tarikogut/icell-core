//! TS 24.008 §10.5.6.3/.3A PCO/ePCO logical units; strict IPv4 subset.
//! NAS transport outer length/IEI is handled separately.
use crate::Error;
use std::net::Ipv4Addr;
pub const PCSCF_IPV4: u16 = 0x000c;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Request {
    pub pcscf_ipv4: bool,
    pub dns_ipv4: bool,
    pub nas_ipv4: bool,
    pub ims_signaling: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Response {
    pub pcscf_ipv4: Ipv4Addr,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Options {
    Request(Request),
    Response(Response),
}
fn units(
    raw: &[u8],
    mut on_unit: impl FnMut(u16, &[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    if raw.first() != Some(&0x80) {
        return Err(Error::InvalidProfile);
    }
    let mut b = &raw[1..];
    if b.is_empty() {
        return Err(Error::InvalidProfile);
    }
    while !b.is_empty() {
        if b.len() < 3 {
            return Err(Error::Truncated);
        }
        let id = u16::from_be_bytes([b[0], b[1]]);
        let n = b[2] as usize;
        if b.len() < 3 + n {
            return Err(Error::Truncated);
        }
        on_unit(id, &b[3..3 + n])?;
        b = &b[3 + n..];
    }
    Ok(())
}
impl Request {
    pub fn decode_value(raw: &[u8]) -> Result<Self, Error> {
        let mut r = Self::default();
        units(raw, |id, body| {
            if !body.is_empty() {
                return Err(Error::IncorrectLength);
            }
            let flag = match id {
                PCSCF_IPV4 => &mut r.pcscf_ipv4,
                0x000d => &mut r.dns_ipv4,
                0x000a => &mut r.nas_ipv4,
                0x0002 => &mut r.ims_signaling,
                _ => return Err(Error::UnsupportedIe(0x7b)),
            };
            if *flag {
                return Err(Error::DuplicateIe(0x7b));
            }
            *flag = true;
            Ok(())
        })?;
        Ok(r)
    }
    pub fn encode_value(self) -> Result<Vec<u8>, Error> {
        let mut v = vec![0x80];
        for (id, present) in [
            (0x0002u16, self.ims_signaling),
            (0x000a, self.nas_ipv4),
            (PCSCF_IPV4, self.pcscf_ipv4),
            (0x000d, self.dns_ipv4),
        ] {
            if present {
                v.extend(id.to_be_bytes());
                v.push(0);
            }
        }
        if v.len() == 1 {
            return Err(Error::InvalidProfile);
        }
        Ok(v)
    }
}
impl Response {
    pub fn new(pcscf_ipv4: Ipv4Addr) -> Result<Self, Error> {
        // P-CSCF must identify a routable service address in the private lab
        // topology. Never hand a UE its own loopback, multicast or unspecified.
        if !(pcscf_ipv4.is_private() || pcscf_ipv4.is_documentation())
            || pcscf_ipv4.is_loopback()
            || pcscf_ipv4.is_multicast()
            || pcscf_ipv4.is_broadcast()
            || pcscf_ipv4.is_unspecified()
        {
            return Err(Error::InvalidProfile);
        }
        Ok(Self { pcscf_ipv4 })
    }
    pub fn decode_value(raw: &[u8]) -> Result<Self, Error> {
        let mut addr = None;
        units(raw, |id, body| {
            if id != PCSCF_IPV4 {
                return Err(Error::UnsupportedIe(0x7b));
            }
            if addr.is_some() {
                return Err(Error::DuplicateIe(0x7b));
            }
            let a: [u8; 4] = body.try_into().map_err(|_| Error::IncorrectLength)?;
            addr = Some(Self::new(Ipv4Addr::from(a))?);
            Ok(())
        })?;
        addr.ok_or(Error::InvalidProfile)
    }
    pub fn encode_value(self) -> Result<Vec<u8>, Error> {
        Self::new(self.pcscf_ipv4)?;
        let mut v = vec![0x80, 0, 0x0c, 4];
        v.extend_from_slice(&self.pcscf_ipv4.octets());
        Ok(v)
    }
}
/// Negotiate only the requested P-CSCF address for an already-authorized IMS
/// signaling PDU/PDN; no DNS or IMS-voice support flag is fabricated.
pub fn negotiate(
    request: Request,
    dnn: &str,
    authorized: bool,
    pcscf: Option<Ipv4Addr>,
) -> Result<Option<Response>, Error> {
    if !request.pcscf_ipv4 || !dnn.eq_ignore_ascii_case("ims") || !authorized {
        return Ok(None);
    }
    pcscf.map(Response::new).transpose()
}
