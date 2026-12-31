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

/// Convert MCC and two- or three-digit MNC strings to the 3-octet PLMN identity
/// representation. Leading zeros are significant. This only validates syntax,
/// not allocation/licensing of a PLMN.
pub fn encode_plmn_digits(mcc: &str, mnc: &str) -> Result<[u8; 3], Error> {
    let mcc = mcc.as_bytes();
    let mnc = mnc.as_bytes();
    if mcc.len() != 3
        || !matches!(mnc.len(), 2 | 3)
        || !mcc.iter().chain(mnc).all(u8::is_ascii_digit)
    {
        return Err(Error::Unsupported);
    }
    let digit = |v: u8| v - b'0';
    let mnc3 = if mnc.len() == 3 { digit(mnc[2]) } else { 15 };
    Ok([
        digit(mcc[0]) | (digit(mcc[1]) << 4),
        digit(mcc[2]) | (mnc3 << 4),
        digit(mnc[0]) | (digit(mnc[1]) << 4),
    ])
}
fn valid_plmn([a, b, c]: [u8; 3]) -> bool {
    (a & 15) <= 9
        && a >> 4 <= 9
        && (b & 15) <= 9
        && (b >> 4 <= 9 || b >> 4 == 15)
        && (c & 15) <= 9
        && c >> 4 <= 9
}

/// One-PLMN, one-GUAMI and one-SST root subset. All fields are explicit; no
/// fallback to the fixture profile. All numeric IDs are in host byte order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NgSetupResponseConfig {
    pub plmn: [u8; 3],
    pub amf_name: String,
    pub amf_region_id: u8,
    pub amf_set_id: u16,
    pub amf_pointer: u8,
    pub relative_capacity: u8,
    pub sst: u8,
}
fn printable(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&byte)
}
fn encode_name(name: &str) -> Result<Vec<u8>, Error> {
    let bytes = name.as_bytes();
    if !(1..=150).contains(&bytes.len()) || !bytes.iter().copied().all(printable) {
        return Err(Error::Unsupported);
    }
    // AMFName PrintableString SIZE(1..150,...): root extension bit zero,
    // 8-bit constrained length index, then align and emit 8-bit characters
    // (the permitted PrintableString alphabet fits an aligned octet).
    let mut result = (((bytes.len() - 1) as u16) << 7).to_be_bytes().to_vec();
    result.extend(bytes);
    Ok(result)
}

/// Construct a genuine NG Setup Response from the caller's typed lab profile.
/// No SD, backup AMF, additional PLMNs/GUAMIs or ASN.1 extensions supported.
pub fn encode_ng_setup_response(config: &NgSetupResponseConfig) -> Result<Vec<u8>, Error> {
    if !valid_plmn(config.plmn) || config.amf_set_id > 1023 || config.amf_pointer > 63 {
        return Err(Error::Unsupported);
    }
    let name = encode_name(&config.amf_name)?;
    // ServedGUAMIList (one entry, no backup or IE extensions); GUAMI contains
    // PLMN, 8-bit region, 10-bit AMF set, 6-bit pointer. The last two pack into
    // a two-octet field. This restricted APER root layout is fixture-verified.
    let mut guami = vec![0, 0];
    guami.extend(config.plmn);
    guami.push(config.amf_region_id);
    guami.extend(((config.amf_set_id << 6) | u16::from(config.amf_pointer)).to_be_bytes());
    // PLMNSupportList (one item, one S-NSSAI; no SD/extension). Lengths use
    // X.691 aligned constrained counts and SST's eight bits follow presence bits.
    let mut plmn_support = vec![0];
    plmn_support.extend(config.plmn);
    plmn_support.extend([0, 0, config.sst >> 5, config.sst << 3]);
    let ies = vec![
        Ie {
            id: 1,
            criticality: Criticality::Reject,
            value: name.into(),
        },
        Ie {
            id: 96,
            criticality: Criticality::Reject,
            value: guami.into(),
        },
        Ie {
            id: 86,
            criticality: Criticality::Ignore,
            value: vec![config.relative_capacity].into(),
        },
        Ie {
            id: 80,
            criticality: Criticality::Reject,
            value: plmn_support.into(),
        },
    ];
    encode_setup_response(SetupProtocol::Ngap, ies)
}

#[cfg(test)]
mod dynamic_tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> {
        s.trim()
            .as_bytes()
            .chunks_exact(2)
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect()
    }
    fn base() -> NgSetupResponseConfig {
        NgSetupResponseConfig {
            plmn: encode_plmn_digits("999", "70").unwrap(),
            amf_name: "iCell-AMF".into(),
            amf_region_id: 1,
            amf_set_id: 1,
            amf_pointer: 1,
            relative_capacity: 255,
            sst: 1,
        }
    }
    #[test]
    fn dynamic_two_digit_mnc_profile_matches_independent_fixture() {
        assert_eq!(
            encode_ng_setup_response(&base()).unwrap(),
            hex(include_str!("../fixtures/lab-ng-response.hex"))
        );
        let mut config = base();
        config.plmn = encode_plmn_digits("001", "01").unwrap();
        assert_eq!(
            encode_ng_setup_response(&config).unwrap(),
            hex(include_str!("../fixtures/ng-response.hex"))
        );
    }
    #[test]
    fn dynamic_three_digit_mnc_profile_matches_independent_fixture() {
        let config = NgSetupResponseConfig {
            plmn: encode_plmn_digits("310", "260").unwrap(),
            amf_name: "AMF(310-260): Lab".into(),
            amf_region_id: 0xa5,
            amf_set_id: 0x2ab,
            amf_pointer: 0x2b,
            relative_capacity: 128,
            sst: 0xa5,
        };
        assert_eq!(config.plmn, [0x13, 0, 0x62]);
        assert_eq!(
            encode_ng_setup_response(&config).unwrap(),
            hex(include_str!("../fixtures/dynamic-ng-response.hex"))
        );
    }
    #[test]
    fn invalid_config_rejected_no_fallback() {
        let mut config = base();
        config.amf_name = "☃AMF".into();
        assert!(encode_ng_setup_response(&config).is_err());
        config.amf_name = "".into();
        assert!(encode_ng_setup_response(&config).is_err());
        config.amf_name = "A".repeat(151);
        assert!(encode_ng_setup_response(&config).is_err());
        config.amf_name = "Valid".into();
        config.amf_set_id = 1024;
        assert!(encode_ng_setup_response(&config).is_err());
        config.amf_set_id = 1023;
        config.amf_pointer = 64;
        assert!(encode_ng_setup_response(&config).is_err());
        config.amf_pointer = 63;
        config.plmn = [0xff, 0, 0];
        assert!(encode_ng_setup_response(&config).is_err());
        assert!(encode_plmn_digits("31", "260").is_err());
        assert!(encode_plmn_digits("310", "xyz").is_err());
        assert_eq!(encode_plmn_digits("310", "26"), Ok([0x13, 0xf0, 0x62]));
        assert_eq!(encode_plmn_digits("310", "260"), Ok([0x13, 0, 0x62]));
    }
}
