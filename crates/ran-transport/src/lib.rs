//! SCTP message transport only. The payload is opaque; no NGAP/S1AP codec is implied.
#![deny(unsafe_op_in_unsafe_fn)]

/// IANA SCTP payload identifiers (decimal, in host byte order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RanProtocol {
    Ngap,
    S1ap,
    M3ua,
}

impl RanProtocol {
    pub const fn ppid(self) -> u32 {
        match self {
            Self::Ngap => 60,
            Self::S1ap => 18,
            Self::M3ua => 3,
        }
    }

    pub const fn well_known_port(self) -> u16 {
        match self {
            Self::Ngap => 38412,
            Self::S1ap => 36412,
            Self::M3ua => 2905,
        }
    }
}

/// Maximum allowed transport record. Actual caller limit may be smaller.
pub const MAX_RECORD_BYTES: usize = 65_536;
/// One-to-one SCTP transport with association/message boundaries.
#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registered_protocol_numbers() {
        assert_eq!(
            (
                RanProtocol::Ngap.ppid(),
                RanProtocol::Ngap.well_known_port()
            ),
            (60, 38412)
        );
        assert_eq!(
            (
                RanProtocol::S1ap.ppid(),
                RanProtocol::S1ap.well_known_port()
            ),
            (18, 36412)
        );
    }
}
