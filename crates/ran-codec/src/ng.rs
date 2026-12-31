//! Typed NG Setup subset (one gNB, one TA, one PLMN and one slice).
use super::*;
#[derive(AsnType, Encode, Decode, Debug, Clone, Copy, PartialEq, Eq)]
#[rasn(enumerated)]
#[non_exhaustive]
enum Paging {
    V32,
    V64,
    V128,
    V256,
}

pub struct LabProfile {
    pub plmn: [u8; 3],
    pub gnb_id: u32,
    pub gnb_id_bits: usize,
    pub tac: [u8; 3],
    pub sst: u8,
}
pub fn validate_ng_setup_request(data: &[u8], profile: &LabProfile) -> Result<(), Error> {
    let ies = decode_setup_request(SetupProtocol::Ngap, data)?;
    let value = |id| ies.iter().find(|ie| ie.id == id).unwrap().value.as_ref();
    // Root gNB choice, no extensions; derive constrained 22..32 bit ID
    // exactly using the aligned PER representation, independently verified.
    if !(22..=32).contains(&profile.gnb_id_bits)
        || u64::from(profile.gnb_id) >= (1u64 << profile.gnb_id_bits)
    {
        return Err(Error::Unsupported);
    }
    let width = profile.gnb_id_bits.div_ceil(8);
    let id = (profile.gnb_id << (width * 8 - profile.gnb_id_bits)).to_be_bytes();
    let mut expected_global = vec![0];
    expected_global.extend(profile.plmn);
    expected_global.push(((profile.gnb_id_bits - 22) as u8) << 3);
    expected_global.extend(&id[4 - width..]);
    if value(27) != expected_global {
        return Err(Error::Unsupported);
    }
    // Single-TA, single-PLMN, single-SST profile; encode exact X.691 root
    // subset so all reserved extension/presence bits must be zero. rasn
    // 0.28.15 does not correctly align the nested 1..1024 sequence length.
    // Cross-verified against the independent asn1tools generated fixture.
    let mut expected_tas = vec![0, 0];
    expected_tas.extend(profile.tac);
    expected_tas.push(0);
    expected_tas.extend(profile.plmn);
    expected_tas.extend([0, 0, profile.sst >> 5, profile.sst << 3]);
    if value(102) != expected_tas {
        return Err(Error::Unsupported);
    }
    let _: Paging = decode_exact(value(21))?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> {
        s.trim()
            .as_bytes()
            .chunks_exact(2)
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect()
    }
    #[test]
    fn validates_independent_profile() {
        let request = hex(include_str!("../fixtures/ng-request.hex"));
        let profile = LabProfile {
            plmn: [0x00, 0xf1, 0x10],
            gnb_id: 1,
            gnb_id_bits: 22,
            tac: [0, 0, 1],
            sst: 1,
        };
        assert_eq!(validate_ng_setup_request(&request, &profile), Ok(()));
    }
}
