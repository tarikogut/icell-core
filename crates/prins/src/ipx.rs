//! Restricted single-intermediary JWS request modification profile. Pins exact
//! out-of-band ES256 verification keys; no cert provisioning, N32 negotiation,
//! multi-IPX or response modification. Only synthetic x-ipx-route can change.
use super::*;
use ring::{
    rand::SystemRandom,
    signature::{self, EcdsaKeyPair, KeyPair},
};
const HEADER: &str = "x-ipx-route";
#[derive(Clone)]
pub struct Trust {
    sender: String,
    ipx: String,
    sender_key: Vec<u8>,
    ipx_key: Vec<u8>,
    allowed: BTreeSet<String>,
}
fn identity(s: &str) -> bool {
    s.ends_with(".test") && s.len() <= 253 && s.split('.').all(valid_name)
}
fn route(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}
impl Trust {
    pub fn new(
        sender: &str,
        ipx: &str,
        sender_key: &[u8],
        ipx_key: &[u8],
        allowed: &[&str],
    ) -> Result<Self, Error> {
        if !identity(sender)
            || !identity(ipx)
            || sender == ipx
            || sender_key == ipx_key
            || sender_key.len() != 65
            || ipx_key.len() != 65
            || sender_key[0] != 4
            || ipx_key[0] != 4
            || allowed.is_empty()
            || allowed.len() > 8
            || allowed.iter().any(|s| !route(s))
        {
            return Err(Error::Policy);
        }
        Ok(Self {
            sender: sender.into(),
            ipx: ipx.into(),
            sender_key: sender_key.into(),
            ipx_key: ipx_key.into(),
            allowed: allowed.iter().map(|v| v.to_string()).collect(),
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Patch {
    op: String,
    path: String,
    value: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Modifications {
    identity: String,
    tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operations: Option<Vec<Patch>>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FlatJwsJson {
    protected: String,
    payload: String,
    signature: String,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Wire {
    reformatted_data: FlatJweJson,
    modifications_block: Vec<FlatJwsJson>,
}
fn protected_jws() -> String {
    B64.encode(br#"{"alg":"ES256"}"#)
}
fn signed(data: Modifications, key: &EcdsaKeyPair) -> Result<FlatJwsJson, Error> {
    let protected = protected_jws();
    let payload = B64.encode(encode(&data)?);
    let sig = key
        .sign(
            &SystemRandom::new(),
            format!("{protected}.{payload}").as_bytes(),
        )
        .map_err(|_| Error::Crypto)?;
    Ok(FlatJwsJson {
        protected,
        payload,
        signature: B64.encode(sig.as_ref()),
    })
}
fn verify(j: &FlatJwsJson, key: &[u8], id: &str, tag: &str) -> Result<Modifications, Error> {
    if j.protected != protected_jws() {
        return Err(Error::Policy);
    }
    let sig = decode(&j.signature)?;
    if sig.len() != 64 {
        return Err(Error::Invalid);
    }
    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, key)
        .verify(format!("{}.{}", j.protected, j.payload).as_bytes(), &sig)
        .map_err(|_| Error::Crypto)?;
    let data: Modifications =
        serde_json::from_slice(&decode(&j.payload)?).map_err(|_| Error::Invalid)?;
    if data.identity != id || data.tag != tag || decode(tag)?.len() != 16 {
        return Err(Error::Policy);
    }
    Ok(data)
}
fn header(j: &FlatJweJson, trust: &Trust) -> Result<(String, String), Error> {
    let d: Integrity = serde_json::from_slice(&decode(&j.aad)?).map_err(|_| Error::Invalid)?;
    if d.meta_data.authorized_ipx_id != trust.ipx {
        return Err(Error::Policy);
    }
    let mut matches = d
        .headers
        .iter()
        .enumerate()
        .filter(|(_, h)| h.header == HEADER);
    let (i, h) = matches.next().ok_or(Error::Policy)?;
    if matches.next().is_some() {
        return Err(Error::Policy);
    }
    let v = h
        .value
        .as_str()
        .filter(|s| trust.allowed.contains(*s))
        .ok_or(Error::Policy)?;
    Ok((format!("/headers/{i}/value"), v.into()))
}
fn original(wire: &[u8], trust: &Trust, expected: usize) -> Result<Wire, Error> {
    if wire.len() > MAX {
        return Err(Error::Invalid);
    }
    let m: Wire = serde_json::from_slice(wire).map_err(|_| Error::Invalid)?;
    if m.modifications_block.len() != expected {
        return Err(Error::Policy);
    }
    let initial = verify(
        &m.modifications_block[0],
        &trust.sender_key,
        &trust.sender,
        &m.reformatted_data.tag,
    )?;
    if initial.operations.is_some() {
        return Err(Error::Policy);
    }
    Ok(m)
}
impl Channel {
    pub fn seal_for_ipx(
        &mut self,
        input: RequestData,
        trust: &Trust,
        sender: &EcdsaKeyPair,
    ) -> Result<Vec<u8>, Error> {
        if self.policy.headers.get(HEADER) != Some(&Protection::IntegrityOnly)
            || !input
                .headers
                .get(HEADER)
                .is_some_and(|v| trust.allowed.contains(v))
            || sender.public_key().as_ref() != trust.sender_key
        {
            return Err(Error::Policy);
        }
        let base = self.seal_authorized(input, &trust.ipx)?;
        let j: N32fReformattedReqMsg = serde_json::from_slice(&base).map_err(|_| Error::Invalid)?;
        let signature = signed(
            Modifications {
                identity: trust.sender.clone(),
                tag: j.reformatted_data.tag.clone(),
                operations: None,
            },
            sender,
        )?;
        encode(&Wire {
            reformatted_data: j.reformatted_data,
            modifications_block: vec![signature],
        })
    }
    pub fn open_from_ipx(&mut self, wire: &[u8], trust: &Trust) -> Result<RequestData, Error> {
        if self.policy.headers.get(HEADER) != Some(&Protection::IntegrityOnly) {
            return Err(Error::Policy);
        }
        let m = original(wire, trust, 2)?;
        let (path, old) = header(&m.reformatted_data, trust)?;
        let changes = verify(
            &m.modifications_block[1],
            &trust.ipx_key,
            &trust.ipx,
            &m.reformatted_data.tag,
        )?;
        let next = match changes.operations.as_deref() {
            None => old,
            Some([p])
                if p.op == "replace" && p.path == path && trust.allowed.contains(&p.value) =>
            {
                p.value.clone()
            }
            _ => return Err(Error::Policy),
        };
        let base = encode(&N32fReformattedReqMsg {
            reformatted_data: m.reformatted_data,
        })?;
        let mut authenticated = self.open_authorized(&base, &trust.ipx)?;
        // Only after both signatures and AEAD have succeeded.
        authenticated.headers.insert(HEADER.into(), next);
        Ok(authenticated)
    }
}
/// IPX sees only AAD and may append exactly one signed allowlisted patch,
/// leaving original JWE ciphertext, tag, and AAD unchanged.
pub fn relay(
    wire: &[u8],
    trust: &Trust,
    ipx: &EcdsaKeyPair,
    new_route: Option<&str>,
) -> Result<Vec<u8>, Error> {
    if ipx.public_key().as_ref() != trust.ipx_key {
        return Err(Error::Policy);
    }
    let mut m = original(wire, trust, 1)?;
    let (path, _) = header(&m.reformatted_data, trust)?;
    let operations = match new_route {
        None => None,
        Some(value) if trust.allowed.contains(value) => Some(vec![Patch {
            op: "replace".into(),
            path,
            value: value.into(),
        }]),
        _ => return Err(Error::Policy),
    };
    let sig = signed(
        Modifications {
            identity: trust.ipx.clone(),
            tag: m.reformatted_data.tag.clone(),
            operations,
        },
        ipx,
    )?;
    m.modifications_block.push(sig);
    encode(&m)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn key() -> EcdsaKeyPair {
        let r = SystemRandom::new();
        let d =
            EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &r).unwrap();
        EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, d.as_ref(), &r)
            .unwrap()
    }
    #[test]
    fn single_ipx_signed_patch_and_tampering() {
        let sender = key();
        let intermediary = key();
        let trust = Trust::new(
            "sepp.test",
            "ipx.test",
            sender.public_key().as_ref(),
            intermediary.public_key().as_ref(),
            &["edge-a", "edge-b"],
        )
        .unwrap();
        let line = RequestLine {
            method: "POST".into(),
            scheme: "https".into(),
            authority: "producer.test".into(),
            path: "/nf/v1".into(),
            protocol_version: "HTTP/2".into(),
        };
        let policy = Policy::new(
            line.clone(),
            BTreeMap::from([(HEADER.into(), Protection::IntegrityOnly)]),
            BTreeMap::from([("/secret".into(), Protection::Encrypted)]),
        )
        .unwrap();
        let input = RequestData {
            line,
            headers: BTreeMap::from([(HEADER.into(), "edge-a".into())]),
            payload: BTreeMap::from([("/secret".into(), json!({"private":"synthetic"}))]),
        };
        let mut a = Master::from_exporter([8; 64])
            .request_channel([9; 8], Direction::ParallelRequest, policy.clone())
            .unwrap();
        let mut b = Master::from_exporter([8; 64])
            .request_channel([9; 8], Direction::ParallelRequest, policy)
            .unwrap();
        let first = a.seal_for_ipx(input.clone(), &trust, &sender).unwrap();
        assert!(b.open_from_ipx(&first, &trust).is_err());
        assert!(relay(&first, &trust, &intermediary, Some("not-authorized")).is_err());
        let next = relay(&first, &trust, &intermediary, Some("edge-b")).unwrap();
        let mut tamper: Wire = serde_json::from_slice(&next).unwrap();
        tamper.modifications_block[1].payload.push('A');
        assert!(b.open_from_ipx(&encode(&tamper).unwrap(), &trust).is_err());
        let mut forged: Wire = serde_json::from_slice(&next).unwrap();
        let (_, path) = ("", "/requestLine/path");
        forged.modifications_block[1] = signed(
            Modifications {
                identity: "ipx.test".into(),
                tag: forged.reformatted_data.tag.clone(),
                operations: Some(vec![Patch {
                    op: "replace".into(),
                    path: path.into(),
                    value: "edge-b".into(),
                }]),
            },
            &intermediary,
        )
        .unwrap();
        assert!(b.open_from_ipx(&encode(&forged).unwrap(), &trust).is_err());
        let result = b.open_from_ipx(&next, &trust).unwrap();
        assert_eq!(result.headers[HEADER], "edge-b");
        assert_eq!(result.payload, input.payload);
        assert!(b.open_from_ipx(&next, &trust).is_err());
        let second = a.seal_for_ipx(input, &trust, &sender).unwrap();
        let second = relay(&second, &trust, &intermediary, None).unwrap();
        assert_eq!(
            b.open_from_ipx(&second, &trust).unwrap().headers[HEADER],
            "edge-a"
        );
    }
}
