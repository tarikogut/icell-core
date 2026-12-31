//! TS 29.244 Rel-15 restricted IPv4 association lifecycle messages.
//! Optional features/resource advertisements are not implemented.
use crate::Error;
use icell_pfcp::Header;
use std::net::Ipv4Addr;
pub const SETUP_REQUEST: u8 = 5;
pub const SETUP_RESPONSE: u8 = 6;
pub const RELEASE_REQUEST: u8 = 9;
pub const RELEASE_RESPONSE: u8 = 10;
const NODE_ID: u16 = 60;
const CAUSE: u16 = 19;
const RECOVERY: u16 = 96;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    SetupRequest {
        node: Ipv4Addr,
        recovery: u32,
    },
    SetupResponse {
        node: Ipv4Addr,
        cause: u8,
        recovery: u32,
    },
    ReleaseRequest {
        node: Ipv4Addr,
    },
    ReleaseResponse {
        node: Ipv4Addr,
        cause: u8,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Association {
    pub sequence: u32,
    pub body: Body,
}
fn append(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend(kind.to_be_bytes());
    out.extend((value.len() as u16).to_be_bytes());
    out.extend(value);
}
impl Association {
    pub fn encode(self) -> Result<Vec<u8>, Error> {
        let (kind, node, cause, recovery) = match self.body {
            Body::SetupRequest { node, recovery } => (SETUP_REQUEST, node, None, Some(recovery)),
            Body::SetupResponse {
                node,
                cause,
                recovery,
            } => (SETUP_RESPONSE, node, Some(cause), Some(recovery)),
            Body::ReleaseRequest { node } => (RELEASE_REQUEST, node, None, None),
            Body::ReleaseResponse { node, cause } => (RELEASE_RESPONSE, node, Some(cause), None),
        };
        if !node.is_loopback() || cause.is_some_and(|cause| !matches!(cause, 1 | 64)) {
            return Err(Error::Unauthorized);
        }
        let mut value = vec![];
        let mut id = vec![0];
        id.extend(node.octets());
        append(&mut value, NODE_ID, &id);
        if let Some(cause) = cause {
            append(&mut value, CAUSE, &[cause]);
        }
        if let Some(recovery) = recovery {
            append(&mut value, RECOVERY, &recovery.to_be_bytes());
        }
        Header {
            message_type: kind,
            seid: None,
            sequence: self.sequence,
            priority: None,
        }
        .encode(&value)
        .map_err(|_| Error::Wire)
    }
    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        let (h, mut body) = Header::decode(wire).map_err(|_| Error::Wire)?;
        if h.seid.is_some() || h.priority.is_some() || wire[0] != 0x20 {
            return Err(Error::Wire);
        }
        let mut node = None;
        let mut cause = None;
        let mut recovery = None;
        while !body.is_empty() {
            if body.len() < 4 {
                return Err(Error::Wire);
            }
            let kind = u16::from_be_bytes([body[0], body[1]]);
            let n = u16::from_be_bytes([body[2], body[3]]) as usize;
            if body.len() < 4 + n {
                return Err(Error::Wire);
            }
            let data = &body[4..4 + n];
            body = &body[4 + n..];
            match (kind, data) {
                (NODE_ID, [0, a, b, c, d]) if node.is_none() => {
                    node = Some(Ipv4Addr::new(*a, *b, *c, *d))
                }
                (CAUSE, [v]) if cause.is_none() && matches!(v, 1 | 64) => cause = Some(*v),
                (RECOVERY, [a, b, c, d]) if recovery.is_none() => {
                    recovery = Some(u32::from_be_bytes([*a, *b, *c, *d]))
                }
                _ => return Err(Error::Wire),
            }
        }
        let node = node.ok_or(Error::Wire)?;
        if !node.is_loopback() {
            return Err(Error::Unauthorized);
        }
        let body = match (h.message_type, cause, recovery) {
            (SETUP_REQUEST, None, Some(recovery)) => Body::SetupRequest { node, recovery },
            (SETUP_RESPONSE, Some(cause), Some(recovery)) => Body::SetupResponse {
                node,
                cause,
                recovery,
            },
            (RELEASE_REQUEST, None, None) => Body::ReleaseRequest { node },
            (RELEASE_RESPONSE, Some(cause), None) => Body::ReleaseResponse { node, cause },
            _ => return Err(Error::Wire),
        };
        Ok(Self {
            sequence: h.sequence,
            body,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_association_vector() {
        // PFCP header 0x20 type5 length21, Node ID IPv4, Recovery IE.
        let bytes = [
            0x20, 5, 0, 21, 1, 2, 3, 0, 0, 60, 0, 5, 0, 127, 0, 0, 1, 0, 96, 0, 4, 1, 2, 3, 4,
        ];
        let request = Association {
            sequence: 0x010203,
            body: Body::SetupRequest {
                node: Ipv4Addr::LOCALHOST,
                recovery: 0x01020304,
            },
        };
        assert_eq!(request.encode().unwrap(), bytes);
        assert_eq!(Association::decode(&bytes).unwrap(), request);
        for n in 0..bytes.len() {
            assert!(Association::decode(&bytes[..n]).is_err());
        }
    }
}
