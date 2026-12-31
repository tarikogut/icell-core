#![forbid(unsafe_code)]
//! Experimental Milenage and 5G-AKA derivation primitives for an isolated lab.
//! Includes AUTS MAC-S validation; no subscriber database, SQN management or protocol state.

use aes::cipher::{Block, BlockEncrypt, KeyInit};
use aes::Aes128;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Milenage f1/f1*, f2/f3/f4/f5/f5* results. Secret fields are deliberately
/// not printable via Debug. Erasure on drop is best effort.
pub struct Milenage {
    pub mac_a: [u8; 8],
    pub mac_s: [u8; 8],
    pub res: [u8; 8],
    pub ck: [u8; 16],
    pub ik: [u8; 16],
    pub ak: [u8; 6],
    pub ak_star: [u8; 6],
}
impl Drop for Milenage {
    fn drop(&mut self) {
        self.mac_a.zeroize();
        self.mac_s.zeroize();
        self.res.zeroize();
        self.ck.zeroize();
        self.ik.zeroize();
        self.ak.zeroize();
        self.ak_star.zeroize();
    }
}

/// TS 33.501 Annex A outputs; intentionally does not implement Debug or Clone.
pub struct FiveGKeys {
    pub xres_star: [u8; 16],
    pub hxres_star: [u8; 16],
    pub kausf: [u8; 32],
    pub kseaf: [u8; 32],
}
impl Drop for FiveGKeys {
    fn drop(&mut self) {
        self.xres_star.zeroize();
        self.hxres_star.zeroize();
        self.kausf.zeroize();
        self.kseaf.zeroize();
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidServingNetworkName,
    ParameterTooLong,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidServingNetworkName => "invalid serving network name",
            Self::ParameterTooLong => "KDF parameter exceeds 16-bit length",
        })
    }
}
impl std::error::Error for Error {}

fn xor16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut result = [0; 16];
    for i in 0..16 {
        result[i] = a[i] ^ b[i];
    }
    result
}
fn encrypt(cipher: &Aes128, input: &[u8; 16]) -> [u8; 16] {
    let mut block = Block::<Aes128>::clone_from_slice(input);
    cipher.encrypt_block(&mut block);
    let mut out = [0; 16];
    out.copy_from_slice(&block);
    block.as_mut_slice().zeroize();
    out
}

/// TS 35.206, OPc = OP xor AES_K(OP).
pub fn opc(k: &[u8; 16], op: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(k.into());
    let block = Zeroizing::new(encrypt(&cipher, op));
    xor16(&block, op)
}

fn out2345(
    cipher: &Aes128,
    temp: &[u8; 16],
    opc: &[u8; 16],
    rotation: usize,
    constant: u8,
) -> [u8; 16] {
    let mut input = Zeroizing::new(xor16(temp, opc));
    input.rotate_left(rotation);
    input[15] ^= constant;
    let output = Zeroizing::new(encrypt(cipher, &input));
    xor16(&output, opc)
}

/// TS 35.206 Milenage with standard c1..c5 and r1..r5 constants.
pub fn milenage(
    k: &[u8; 16],
    opc: &[u8; 16],
    rand: &[u8; 16],
    sqn: &[u8; 6],
    amf: &[u8; 2],
) -> Milenage {
    let cipher = Aes128::new(k.into());
    let rand_xor = Zeroizing::new(xor16(rand, opc));
    let temp = Zeroizing::new(encrypt(&cipher, &rand_xor));
    let mut in1 = Zeroizing::new([0; 16]);
    in1[..6].copy_from_slice(sqn);
    in1[6..8].copy_from_slice(amf);
    in1[8..14].copy_from_slice(sqn);
    in1[14..].copy_from_slice(amf);
    let mut f1_input = Zeroizing::new(xor16(&in1, opc));
    f1_input.rotate_left(8);
    for i in 0..16 {
        f1_input[i] ^= temp[i];
    }
    let f1_encrypted = Zeroizing::new(encrypt(&cipher, &f1_input));
    let out1 = Zeroizing::new(xor16(&f1_encrypted, opc));
    let out2 = Zeroizing::new(out2345(&cipher, &temp, opc, 0, 1));
    let out3 = out2345(&cipher, &temp, opc, 4, 2);
    let out4 = out2345(&cipher, &temp, opc, 8, 4);
    let out5 = Zeroizing::new(out2345(&cipher, &temp, opc, 12, 8));
    Milenage {
        mac_a: out1[..8].try_into().expect("fixed slice"),
        mac_s: out1[8..].try_into().expect("fixed slice"),
        res: out2[8..].try_into().expect("fixed slice"),
        ck: out3,
        ik: out4,
        ak: out2[..6].try_into().expect("fixed slice"),
        ak_star: out5[..6].try_into().expect("fixed slice"),
    }
}

fn concealed_sqn(sqn: &[u8; 6], ak: &[u8; 6]) -> [u8; 6] {
    let mut result = [0; 6];
    for i in 0..6 {
        result[i] = sqn[i] ^ ak[i];
    }
    result
}

/// Construct AUTN = (SQN xor AK) || AMF || MAC-A for the matching Milenage result.
pub fn autn(sqn: &[u8; 6], amf: &[u8; 2], m: &Milenage) -> [u8; 16] {
    let mut result = [0; 16];
    result[..6].copy_from_slice(&concealed_sqn(sqn, &m.ak));
    result[6..8].copy_from_slice(amf);
    result[8..].copy_from_slice(&m.mac_a);
    result
}

/// Only canonical PLMN serving-network names are supported here (not SNPN).
fn valid_snn(snn: &str) -> bool {
    let b = snn.as_bytes();
    b.len() == 32
        && &b[..6] == b"5G:mnc"
        && b[6..9].iter().all(u8::is_ascii_digit)
        && &b[9..13] == b".mcc"
        && b[13..16].iter().all(u8::is_ascii_digit)
        && &b[16..] == b".3gppnetwork.org"
}

// TS 33.220 Annex B: FC || P0 || L0 || ...; Li is two-byte big endian.
fn kdf(key: &[u8], fc: u8, parameters: &[&[u8]]) -> Result<[u8; 32], Error> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&[fc]);
    for parameter in parameters {
        let length = u16::try_from(parameter.len()).map_err(|_| Error::ParameterTooLong)?;
        mac.update(parameter);
        mac.update(&length.to_be_bytes());
    }
    let mut output = mac.finalize().into_bytes();
    let mut result = [0; 32];
    result.copy_from_slice(&output);
    output.as_mut_slice().zeroize();
    Ok(result)
}

/// TS 33.501 Annex A.5: rightmost 128 bits of SHA-256(RAND || RES* or XRES*).
pub fn hres_star(rand: &[u8; 16], res_star: &[u8; 16]) -> [u8; 16] {
    let mut hash = Sha256::new();
    hash.update(rand);
    hash.update(res_star);
    let mut digest = hash.finalize();
    let result = digest[16..].try_into().expect("fixed slice");
    digest.as_mut_slice().zeroize();
    result
}

/// TS 33.501 A.2, A.4, A.5, A.6. Caller must authorize the serving network,
/// select a fresh SQN/RAND and supply the matching Milenage result; this helper
/// does not enforce those protocol-level requirements.
pub fn derive_5g(
    m: &Milenage,
    rand: &[u8; 16],
    sqn: &[u8; 6],
    serving_network_name: &str,
) -> Result<FiveGKeys, Error> {
    if !valid_snn(serving_network_name) {
        return Err(Error::InvalidServingNetworkName);
    }
    let snn = serving_network_name.as_bytes();
    let mut key = Zeroizing::new([0; 32]);
    key[..16].copy_from_slice(&m.ck);
    key[16..].copy_from_slice(&m.ik);
    let sqnak = Zeroizing::new(concealed_sqn(sqn, &m.ak));
    let kausf = Zeroizing::new(kdf(&key[..], 0x6a, &[snn, &sqnak[..]])?);
    let full_xres = Zeroizing::new(kdf(&key[..], 0x6b, &[snn, rand, &m.res])?);
    let xres_star = full_xres[16..].try_into().expect("fixed slice");
    let hxres_star = hres_star(rand, &xres_star);
    let kseaf = kdf(&kausf[..], 0x6c, &[snn])?;
    Ok(FiveGKeys {
        xres_star,
        hxres_star,
        kausf: *kausf,
        kseaf,
    })
}

/// TS 33.102 resynchronisation: AUTS = (SQN_MS xor AK*) || MAC-S,
/// with all-zero AMF. Recover SQN only after constant-time MAC-S verification.
/// Caller must bind RAND to an outstanding, single-use authentication vector.
pub fn verify_auts(
    k: &[u8; 16],
    opc: &[u8; 16],
    rand: &[u8; 16],
    auts: &[u8; 14],
) -> Option<[u8; 6]> {
    let dummy = milenage(k, opc, rand, &[0; 6], &[0; 2]);
    let mut sqn = [0; 6];
    for i in 0..6 {
        sqn[i] = auts[i] ^ dummy.ak_star[i];
    }
    let m = milenage(k, opc, rand, &sqn, &[0; 2]);
    if bool::from(m.mac_s.ct_eq(&auts[6..])) {
        Some(sqn)
    } else {
        sqn.zeroize();
        None
    }
}

/// Fixed-size constant-time comparison (provided by subtle).
pub fn verify_res_star(expected: &[u8; 16], received: &[u8; 16]) -> bool {
    bool::from(expected.ct_eq(received))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), N * 2);
        std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }
    fn fixture() -> ([u8; 16], [u8; 16], [u8; 16], [u8; 6], [u8; 2]) {
        (
            hex("465b5ce8b199b49faa5f0a2ee238a6bc"),
            hex("cdc202d5123e20f62b6d676ac72cb318"),
            hex("23553cbe9637a89d218ae64dae47bf35"),
            hex("ff9bb4d0b607"),
            hex("b9b9"),
        )
    }
    #[test]
    fn milenage_known_answer() {
        // Synthetic public TS 35.208 test set 1/2, not a real subscriber.
        let (k, op, rand, sqn, amf) = fixture();
        let op_c = opc(&k, &op);
        assert_eq!(op_c, hex("cd63cb71954a9f4e48a5994e37a02baf"));
        let m = milenage(&k, &op_c, &rand, &sqn, &amf);
        assert_eq!(m.mac_a, hex("4a9ffac354dfafb3"));
        assert_eq!(m.mac_s, hex("01cfaf9ec4e871e9"));
        assert_eq!(m.res, hex("a54211d5e3ba50bf"));
        assert_eq!(m.ak, hex("aa689c648370"));
        assert_eq!(m.ck, hex("b40ba9a3c58b2a05bbf0d987b21bf8cb"));
        assert_eq!(m.ik, hex("f769bcd751044604127672711c6d3441"));
        assert_eq!(m.ak_star, hex("451e8beca43b"));
        assert_eq!(
            autn(&sqn, &amf, &m),
            hex("55f328b43577b9b94a9ffac354dfafb3")
        );
    }
    #[test]
    fn auts_independent_openssl_reference() {
        // TS35.208 fixture, zero-AMF MAC-S independently calculated using OpenSSL AES.
        let (k, op, rand, sqn, _) = fixture();
        let opc = opc(&k, &op);
        let mut a = hex("ba853f3c123ccf44e93596e355c6");
        assert_eq!(verify_auts(&k, &opc, &rand, &a), Some(sqn));
        a[13] ^= 1;
        assert_eq!(verify_auts(&k, &opc, &rand, &a), None);
        a[13] ^= 1;
        let mut wrong = rand;
        wrong[0] ^= 1;
        assert_eq!(verify_auts(&k, &opc, &wrong, &a), None);
    }
    #[test]
    fn five_g_independent_reference() {
        // Synthetic Milenage fixture + independently calculated Python standard-library HMAC/SHA-256 values.
        let (k, op, rand, sqn, amf) = fixture();
        let m = milenage(&k, &opc(&k, &op), &rand, &sqn, &amf);
        let keys = derive_5g(&m, &rand, &sqn, "5G:mnc070.mcc999.3gppnetwork.org").unwrap();
        assert_eq!(keys.xres_star, hex("dd7ccf2eb8c36ef1f67062c553788357"));
        assert_eq!(keys.hxres_star, hex("7da719c61657096d0725d6d975a53f3d"));
        assert_eq!(
            keys.kausf,
            hex("75e57ab670ad4d0c1ee03b6e68250af7bd0e66ab2f9d74f5faccd126dc25d69c")
        );
        assert_eq!(
            keys.kseaf,
            hex("5beb161059b19911976c78676691a98692312643257d3db7e07c6bb34dda59d9")
        );
        assert!(verify_res_star(&keys.xres_star, &keys.xres_star));
        let mut wrong = keys.xres_star;
        wrong[15] ^= 1;
        assert!(!verify_res_star(&keys.xres_star, &wrong));
        assert_ne!(keys.hxres_star, hres_star(&rand, &wrong));
    }
    #[test]
    fn serving_network_binding() {
        let (k, op, rand, sqn, amf) = fixture();
        let m = milenage(&k, &opc(&k, &op), &rand, &sqn, &amf);
        let a = derive_5g(&m, &rand, &sqn, "5G:mnc070.mcc999.3gppnetwork.org").unwrap();
        let b = derive_5g(&m, &rand, &sqn, "5G:mnc071.mcc999.3gppnetwork.org").unwrap();
        assert_ne!(a.xres_star, b.xres_star);
        assert_ne!(a.kseaf, b.kseaf);
        for invalid in [
            "",
            "5G:mnc70.mcc999.3gppnetwork.org",
            "5G:mncA70.mcc999.3gppnetwork.org",
            "5G:mnc070.mcc999.3gppnetwork.org.",
        ] {
            assert!(matches!(
                derive_5g(&m, &rand, &sqn, invalid),
                Err(Error::InvalidServingNetworkName)
            ));
        }
    }
    #[test]
    fn rejects_oversized_kdf_parameter() {
        assert_eq!(
            kdf(&[0; 32], 0, &[&vec![0; 65536]]),
            Err(Error::ParameterTooLong)
        );
    }
}
