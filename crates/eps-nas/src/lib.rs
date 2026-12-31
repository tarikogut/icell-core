#![forbid(unsafe_code)]
//! Bounded EPS NAS framing derived independently from TS 24.301 Release 10.
//! Plain EMM only; no protected NAS, AKA, or semantic validation of mobile identity/IEs.

pub const MAX_PACKET: usize = 4096;
pub const ATTACH_REQUEST: u8 = 0x41;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    TooLong,
    Truncated,
    NotEmm,
    NotPlain,
    NotAttachRequest,
    InvalidLength,
    SpareBitSet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmmHeader {
    pub message_type: u8,
}

impl EmmHeader {
    pub fn decode(packet: &[u8]) -> Result<(Self, &[u8]), Error> {
        if packet.len() > MAX_PACKET {
            return Err(Error::TooLong);
        }
        let first = *packet.first().ok_or(Error::Truncated)?;
        if first & 0x0f != 7 {
            return Err(Error::NotEmm);
        }
        if first >> 4 != 0 {
            return Err(Error::NotPlain);
        }
        let message_type = *packet.get(1).ok_or(Error::Truncated)?;
        Ok((Self { message_type }, &packet[2..]))
    }
}

#[derive(PartialEq, Eq)]
pub struct AttachRequest<'a> {
    pub attach_type: u8,
    pub nas_ksi: u8,
    // Sensitive identity contents must not be logged; intentionally no Debug on this struct.
    pub mobile_identity: &'a [u8],
    pub network_capability: &'a [u8],
    pub esm_container: &'a [u8],
    pub optional_ies: &'a [u8],
}

fn take<'a>(remaining: &mut &'a [u8], count: usize) -> Result<&'a [u8], Error> {
    if count > remaining.len() {
        return Err(Error::Truncated);
    }
    let (head, tail) = remaining.split_at(count);
    *remaining = tail;
    Ok(head)
}

fn lv<'a>(remaining: &mut &'a [u8], min: usize, max: usize) -> Result<&'a [u8], Error> {
    let len = take(remaining, 1)?[0] as usize;
    if !(min..=max).contains(&len) {
        return Err(Error::InvalidLength);
    }
    take(remaining, len)
}

impl<'a> AttachRequest<'a> {
    /// Frames mandatory IEs; optional bytes and mandatory IE content remain opaque.
    /// Bounds use TS 24.301 v10.14.0 Table 8.2.4.1, plus a lab message-size cap.
    pub fn decode(packet: &'a [u8]) -> Result<Self, Error> {
        let (header, mut rest) = EmmHeader::decode(packet)?;
        if header.message_type != ATTACH_REQUEST {
            return Err(Error::NotAttachRequest);
        }
        let packed = take(&mut rest, 1)?[0];
        if packed & 0x08 != 0 {
            return Err(Error::SpareBitSet);
        }
        let mobile_identity = lv(&mut rest, 4, 11)?;
        let network_capability = lv(&mut rest, 2, 13)?;
        let size = take(&mut rest, 2)?;
        let esm_size = u16::from_be_bytes([size[0], size[1]]) as usize;
        if !(3..=MAX_PACKET).contains(&esm_size) {
            return Err(Error::InvalidLength);
        }
        let esm_container = take(&mut rest, esm_size)?;
        Ok(Self {
            attach_type: packed & 0x07,
            nas_ksi: packed >> 4,
            mobile_identity,
            network_capability,
            esm_container,
            optional_ies: rest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Placeholder identity/IE bytes; not a real UE or a complete attach message.
    const FRAME: &[u8] = &[
        0x07, 0x41, 0x71, 4, 0, 0, 0, 0, 2, 0, 0, 0, 4, 0x02, 1, 0xd0, 0x11,
    ];
    #[test]
    fn frame_mandatory_ies() {
        let a = match AttachRequest::decode(FRAME) {
            Ok(a) => a,
            Err(e) => panic!("{e:?}"),
        };
        assert_eq!((a.attach_type, a.nas_ksi), (1, 7));
        assert_eq!(a.mobile_identity.len(), 4);
        assert_eq!(a.network_capability.len(), 2);
        assert_eq!(a.esm_container, &[2, 1, 0xd0, 0x11]);
        assert!(a.optional_ies.is_empty());
    }
    #[test]
    fn every_short_prefix_rejected() {
        for i in 0..FRAME.len() {
            assert!(AttachRequest::decode(&FRAME[..i]).is_err());
        }
    }
    #[test]
    fn protected_and_wrong_discriminator_rejected() {
        assert_eq!(
            AttachRequest::decode(&[0x17, 0x41]).err(),
            Some(Error::NotPlain)
        );
        assert_eq!(
            AttachRequest::decode(&[0x02, 0x41]).err(),
            Some(Error::NotEmm)
        );
        assert_eq!(
            AttachRequest::decode(&[0x07, 0x42]).err(),
            Some(Error::NotAttachRequest)
        );
    }
    #[test]
    fn length_and_spare_validation() {
        let mut p = FRAME.to_vec();
        p[3] = 255;
        assert_eq!(AttachRequest::decode(&p).err(), Some(Error::InvalidLength));
        let mut p = FRAME.to_vec();
        p[2] |= 8;
        assert_eq!(AttachRequest::decode(&p).err(), Some(Error::SpareBitSet));
        let mut p = FRAME.to_vec();
        p[11] = 0xff;
        assert!(AttachRequest::decode(&p).is_err());
        assert_eq!(
            AttachRequest::decode(&vec![0; MAX_PACKET + 1]).err(),
            Some(Error::TooLong)
        );
    }
    #[test]
    fn optional_ies_are_not_interpreted() {
        let mut p = FRAME.to_vec();
        p.push(0xff);
        let a = match AttachRequest::decode(&p) {
            Ok(a) => a,
            Err(e) => panic!("{e:?}"),
        };
        assert_eq!(a.optional_ies, &[0xff]);
    }
    #[test]
    fn short_input_framing_total() {
        for a in 0..=255 {
            for b in 0..=255 {
                let _ = AttachRequest::decode(&[a, b]);
            }
        }
    }
}

pub mod attach_accept;

pub mod pdn;
