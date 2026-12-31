#![forbid(unsafe_code)]
//! PFCP v1 single-message framing and minimal node heartbeat; no N4 session service.
//! TS 29.244 sections 7.2, 7.3, 7.4.2, 8.2.65.
pub const MAX_PACKET: usize = 65535;
pub const MAX_SEQUENCE: u32 = 0xff_ffff;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    TooLong,
    BadLength,
    UnsupportedVersion,
    FollowOnUnsupported,
    InvalidHeader,
    SequenceOutOfRange,
    UnsupportedMessage,
    InvalidHeartbeat,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub message_type: u8,
    pub seid: Option<u64>,
    pub sequence: u32,
    pub priority: Option<u8>,
}
impl Header {
    fn validate(self) -> Result<(), Error> {
        if self.sequence > MAX_SEQUENCE {
            return Err(Error::SequenceOutOfRange);
        }
        match self.message_type {
            1..=15 if self.seid.is_none() && self.priority.is_none() => Ok(()),
            50..=57 if self.seid.is_some() && self.priority.is_none_or(|p| p <= 15) => Ok(()),
            1..=15 | 50..=57 => Err(Error::InvalidHeader),
            _ => Err(Error::UnsupportedMessage),
        }
    }
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
        if bytes.len() > MAX_PACKET {
            return Err(Error::TooLong);
        }
        if bytes.len() < 8 {
            return Err(Error::Truncated);
        }
        let flags = bytes[0];
        if flags >> 5 != 1 {
            return Err(Error::UnsupportedVersion);
        }
        if flags & 4 != 0 {
            return Err(Error::FollowOnUnsupported);
        }
        if bytes.len() != 4 + u16::from_be_bytes([bytes[2], bytes[3]]) as usize {
            return Err(Error::BadLength);
        }
        let (s, mp) = (flags & 1 != 0, flags & 2 != 0);
        let offset = if s { 12 } else { 4 };
        if bytes.len() < offset + 4 {
            return Err(Error::Truncated);
        }
        let seid = if s {
            Some(u64::from_be_bytes(
                bytes[4..12].try_into().map_err(|_| Error::Truncated)?,
            ))
        } else {
            None
        };
        let sequence = u32::from_be_bytes([0, bytes[offset], bytes[offset + 1], bytes[offset + 2]]);
        let priority = mp.then_some(bytes[offset + 3] >> 4);
        let header = Self {
            message_type: bytes[1],
            seid,
            sequence,
            priority,
        };
        header.validate()?;
        Ok((header, &bytes[offset + 4..]))
    }
    /// Payload is opaque framing only; this is not a PFCP IE or session validator.
    pub fn encode(self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let header_len: usize = if self.seid.is_some() { 16 } else { 8 };
        let total = header_len
            .checked_add(payload.len())
            .ok_or(Error::TooLong)?;
        if total > MAX_PACKET {
            return Err(Error::TooLong);
        }
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&[
            0x20 | ((self.priority.is_some() as u8) << 1) | self.seid.is_some() as u8,
            self.message_type,
        ]);
        buf.extend_from_slice(&((total - 4) as u16).to_be_bytes());
        if let Some(seid) = self.seid {
            buf.extend_from_slice(&seid.to_be_bytes());
        }
        buf.extend_from_slice(&self.sequence.to_be_bytes()[1..]);
        buf.push(self.priority.unwrap_or(0) << 4);
        buf.extend_from_slice(payload);
        Ok(buf)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeartbeatKind {
    Request,
    Response,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heartbeat {
    pub kind: HeartbeatKind,
    pub sequence: u32,
    /// NTP seconds field; not calculated from current time by this codec.
    pub recovery_timestamp: u32,
}
impl Heartbeat {
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (header, payload) = Header::decode(bytes)?;
        let kind = match header.message_type {
            1 => HeartbeatKind::Request,
            2 => HeartbeatKind::Response,
            _ => return Err(Error::InvalidHeartbeat),
        };
        // Strict lab profile: exactly the mandatory fixed-size Recovery Time Stamp IE.
        if payload.len() != 8 || payload[..4] != [0, 96, 0, 4] {
            return Err(Error::InvalidHeartbeat);
        }
        Ok(Self {
            kind,
            sequence: header.sequence,
            recovery_timestamp: u32::from_be_bytes(
                payload[4..]
                    .try_into()
                    .map_err(|_| Error::InvalidHeartbeat)?,
            ),
        })
    }
    pub fn encode(self) -> Result<Vec<u8>, Error> {
        let message_type = match self.kind {
            HeartbeatKind::Request => 1,
            HeartbeatKind::Response => 2,
        };
        let mut ie = [0, 96, 0, 4, 0, 0, 0, 0];
        ie[4..].copy_from_slice(&self.recovery_timestamp.to_be_bytes());
        Header {
            message_type,
            seid: None,
            sequence: self.sequence,
            priority: None,
        }
        .encode(&ie)
    }
    /// A response matches the request sequence; the timestamp is the responder's
    /// supplied startup timestamp. No network send, timers or restart detection.
    pub fn response(self, local_recovery_timestamp: u32) -> Result<Self, Error> {
        if self.kind != HeartbeatKind::Request || self.sequence > MAX_SEQUENCE {
            return Err(Error::InvalidHeartbeat);
        }
        Ok(Self {
            kind: HeartbeatKind::Response,
            sequence: self.sequence,
            recovery_timestamp: local_recovery_timestamp,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const REQUEST: &[u8] = &[0x20, 1, 0, 12, 0x12, 0x34, 0x56, 0, 0, 96, 0, 4, 1, 2, 3, 4];
    #[test]
    fn heartbeat_golden_vector() {
        let h = Heartbeat::decode(REQUEST).unwrap();
        assert_eq!(h.sequence, 0x123456);
        assert_eq!(h.recovery_timestamp, 0x01020304);
        assert_eq!(h.encode().unwrap(), REQUEST);
        let rsp = h.response(0x11121314).unwrap();
        assert_eq!(
            rsp.encode().unwrap(),
            [0x20, 2, 0, 12, 0x12, 0x34, 0x56, 0, 0, 96, 0, 4, 0x11, 0x12, 0x13, 0x14]
        );
    }
    #[test]
    fn every_truncation_rejected() {
        for i in 0..REQUEST.len() {
            assert!(Heartbeat::decode(&REQUEST[..i]).is_err());
        }
    }
    #[test]
    fn invalid_heartbeat_header_and_ie() {
        for (offset, value) in [
            (0, 0x40),
            (0, 0x24),
            (0, 0x22),
            (0, 0x21),
            (1, 3),
            (9, 97),
            (11, 3),
        ] {
            let mut p = REQUEST.to_vec();
            p[offset] = value;
            assert!(Heartbeat::decode(&p).is_err());
        }
        let mut p = REQUEST.to_vec();
        p.push(0);
        assert_eq!(Heartbeat::decode(&p).err(), Some(Error::BadLength));
    }
    #[test]
    fn session_header_only() {
        let h = Header {
            message_type: 50,
            seid: Some(0),
            sequence: MAX_SEQUENCE,
            priority: Some(15),
        };
        let bytes = h.encode(&[1, 2]).unwrap();
        assert_eq!(Header::decode(&bytes).unwrap(), (h, &[1, 2][..]));
        assert!(Heartbeat::decode(&bytes).is_err());
    }
    #[test]
    fn bounds_rejected() {
        let mut h = Header {
            message_type: 1,
            seid: None,
            sequence: MAX_SEQUENCE + 1,
            priority: None,
        };
        assert_eq!(h.encode(&[]).err(), Some(Error::SequenceOutOfRange));
        h.sequence = MAX_SEQUENCE;
        assert_eq!(h.encode(&vec![0; MAX_PACKET]).err(), Some(Error::TooLong));
        h.seid = Some(1);
        assert_eq!(h.encode(&[]).err(), Some(Error::InvalidHeader));
    }
    #[test]
    fn no_echo_of_response() {
        let h = Heartbeat {
            kind: HeartbeatKind::Response,
            sequence: 1,
            recovery_timestamp: 1,
        };
        assert_eq!(h.response(2).err(), Some(Error::InvalidHeartbeat));
    }
}
