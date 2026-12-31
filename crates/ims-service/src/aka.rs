//! RFC 3310 AKAv1-MD5 Digest subset, qop=auth, one-use challenge.
use crate::Error;
use base64::{engine::general_purpose::STANDARD, Engine};
use md5::{Digest, Md5};
use std::collections::HashMap;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub fn nonce(rand: &[u8; 16], autn: &[u8; 16]) -> String {
    let mut pair = [0u8; 32];
    pair[..16].copy_from_slice(rand);
    pair[16..].copy_from_slice(autn);
    STANDARD.encode(pair)
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn md5(parts: &[&[u8]]) -> Zeroizing<String> {
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    Zeroizing::new(hex(&h.finalize()))
}
/// The AKA RES/XRES octets are the binary password, not hex text.
pub fn digest(
    private: &str,
    realm: &str,
    res: &[u8; 8],
    nonce: &str,
    cnonce: &str,
    uri: &str,
) -> Zeroizing<String> {
    let a1 = md5(&[private.as_bytes(), b":", realm.as_bytes(), b":", res]);
    let a2 = md5(&[b"REGISTER:", uri.as_bytes()]);
    md5(&[
        a1.as_bytes(),
        b":",
        nonce.as_bytes(),
        b":00000001:",
        cnonce.as_bytes(),
        b":auth:",
        a2.as_bytes(),
    ])
}
pub fn parse(value: &str) -> Result<HashMap<&str, &str>, Error> {
    let rest = value.strip_prefix("Digest ").ok_or(Error::Auth)?;
    let mut m = HashMap::new();
    for item in rest.split(',') {
        let (k, v) = item.trim().split_once('=').ok_or(Error::Auth)?;
        let value = if let Some(s) = v.strip_prefix('"') {
            s.strip_suffix('"').ok_or(Error::Auth)?
        } else {
            v
        };
        if k.is_empty()
            || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.is_empty()
            || !value
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"\\\"".contains(&b))
            || m.insert(k, value).is_some()
        {
            return Err(Error::Auth);
        }
    }
    Ok(m)
}
pub fn verify(
    value: &str,
    private: &str,
    realm: &str,
    res: &[u8; 8],
    n: &str,
    uri: &str,
) -> Result<(), Error> {
    let a = parse(value)?;
    let cnonce = *a.get("cnonce").ok_or(Error::Auth)?;
    let response = *a.get("response").ok_or(Error::Auth)?;
    if a.len() != 9
        || a.get("username") != Some(&private)
        || a.get("realm") != Some(&realm)
        || a.get("nonce") != Some(&n)
        || a.get("uri") != Some(&uri)
        || a.get("algorithm") != Some(&"AKAv1-MD5")
        || a.get("qop") != Some(&"auth")
        || a.get("nc") != Some(&"00000001")
        || cnonce.len() < 8
        || cnonce.len() > 64
        || response.len() != 32
        || !response.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::Auth);
    }
    let expected = digest(private, realm, res, n, cnonce, uri);
    if !bool::from(
        expected
            .as_bytes()
            .ct_eq(response.to_ascii_lowercase().as_bytes()),
    ) {
        return Err(Error::Auth);
    }
    Ok(())
}
/// Synthetic UA helper: verify AUTN network MAC and monotonically increasing
/// SQN before recovering RES. No AUTS resynchronization and no real SIM access.
pub fn verify_autn(
    k: &[u8; 16],
    opc: &[u8; 16],
    n: &str,
    last_sqn: &mut u64,
) -> Result<Zeroizing<[u8; 8]>, Error> {
    let raw = STANDARD.decode(n).map_err(|_| Error::Auth)?;
    if raw.len() != 32 {
        return Err(Error::Auth);
    }
    let rand = raw[..16].try_into().map_err(|_| Error::Auth)?;
    let autn = &raw[16..];
    let amf = autn[6..8].try_into().map_err(|_| Error::Auth)?;
    let first = icell_aka::milenage(k, opc, &rand, &[0; 6], &amf);
    let sqn: [u8; 6] = std::array::from_fn(|i| autn[i] ^ first.ak[i]);
    let s = u64::from_be_bytes([0, 0, sqn[0], sqn[1], sqn[2], sqn[3], sqn[4], sqn[5]]);
    let m = icell_aka::milenage(k, opc, &rand, &sqn, &amf);
    if !bool::from(m.mac_a.ct_eq(&autn[8..])) || s <= *last_sqn {
        return Err(Error::Auth);
    }
    *last_sqn = s;
    Ok(Zeroizing::new(m.res))
}
