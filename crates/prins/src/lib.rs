#![forbid(unsafe_code)]
//! TS 29.573 Annex A.3 and TS 33.501 protected request subset. No network.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use ring::{aead, hkdf};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
pub mod ipx;
mod response;
pub use response::{N32fReformattedRspMsg, ResponseChannel, ResponseData, ResponsePolicy};
const MAX: usize = 32768;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Policy,
    Crypto,
    Replay,
    Exhausted,
    DuplicateContext,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Direction {
    ParallelRequest,
    ParallelResponse,
    ReverseRequest,
    ReverseResponse,
}
impl Direction {
    fn labels(self) -> (&'static [u8], &'static [u8]) {
        match self {
            Self::ParallelRequest => (b"parallel_request_key", b"parallel_request_iv_salt"),
            Self::ParallelResponse => (b"parallel_response_key", b"parallel_response_iv_salt"),
            Self::ReverseRequest => (b"reverse_request_key", b"reverse_request_iv_salt"),
            Self::ReverseResponse => (b"reverse_response_key", b"reverse_response_iv_salt"),
        }
    }
}
struct Length(usize);
impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}
fn derive<const N: usize>(
    master: &[u8; 64],
    context: [u8; 8],
    label: &[u8],
) -> Result<[u8; N], Error> {
    let p = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, master);
    let pieces: [&[u8]; 3] = [b"N32", &context, label];
    let mut out = [0; N];
    p.expand(&pieces, Length(N))
        .map_err(|_| Error::Crypto)?
        .fill(&mut out)
        .map_err(|_| Error::Crypto)?;
    Ok(out)
}
/// Import ONLY a fresh 64-byte authenticated TLS exporter output from an N32-c
/// implementation selecting PRINS. This module does not perform exporter/negotiation.
pub struct Master {
    secret: [u8; 64],
    used: BTreeSet<([u8; 8], Direction)>,
}
impl Master {
    pub fn from_exporter(secret: [u8; 64]) -> Self {
        Self {
            secret,
            used: BTreeSet::new(),
        }
    }
    /// Single use per context/direction in this Master instance. Must never reconstruct
    /// a Master with the same exporter secret for the same local peer/direction.
    pub fn request_channel(
        &mut self,
        context: [u8; 8],
        direction: Direction,
        policy: Policy,
    ) -> Result<Channel, Error> {
        if !matches!(
            direction,
            Direction::ParallelRequest | Direction::ReverseRequest
        ) {
            return Err(Error::Invalid);
        }
        if self.used.len() >= 64 || !self.used.insert((context, direction)) {
            return Err(Error::DuplicateContext);
        }
        let (key, salt) = direction.labels();
        let k = derive::<16>(&self.secret, context, key)?;
        let salt = derive::<8>(&self.secret, context, salt)?;
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_128_GCM, &k).map_err(|_| Error::Crypto)?,
        );
        Ok(Channel {
            context,
            key,
            salt,
            seq: 0,
            policy,
            mode: None,
        })
    }
}
impl Drop for Master {
    fn drop(&mut self) {
        self.secret.fill(0);
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    IntegrityOnly,
    Encrypted,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestLine {
    pub method: String,
    pub scheme: String,
    pub authority: String,
    pub path: String,
    pub protocol_version: String,
}
fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}
#[derive(Clone)]
pub struct Policy {
    line: RequestLine,
    headers: BTreeMap<String, Protection>,
    payload: BTreeMap<String, Protection>,
}
impl Policy {
    pub fn new(
        line: RequestLine,
        headers: BTreeMap<String, Protection>,
        payload: BTreeMap<String, Protection>,
    ) -> Result<Self, Error> {
        if line.method != "POST"
            || !["http", "https"].contains(&line.scheme.as_str())
            || !line.authority.ends_with(".test")
            || !line.authority.split('.').all(valid_name)
            || line.authority.len() > 253
            || line.protocol_version != "HTTP/2"
            || line.path.len() > 256
            || !line.path.starts_with('/')
            || !line
                .path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
            || line.path.split('/').any(|p| p == "." || p == "..")
            || headers.len() > 16
            || payload.len() > 16
            || headers.keys().any(|k| !valid_name(k))
            || payload
                .keys()
                .any(|k| !k.strip_prefix('/').is_some_and(valid_name))
            || (!headers
                .values()
                .chain(payload.values())
                .any(|p| *p == Protection::Encrypted))
        {
            return Err(Error::Policy);
        }
        Ok(Self {
            line,
            headers,
            payload,
        })
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestData {
    pub line: RequestLine,
    pub headers: BTreeMap<String, String>,
    pub payload: BTreeMap<String, Value>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Metadata {
    n32f_context_id: String,
    message_id: String,
    authorized_ipx_id: String,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Header {
    header: String,
    value: Value,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Payload {
    ie_path: String,
    ie_value_location: String,
    value: Value,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Integrity {
    meta_data: Metadata,
    request_line: RequestLine,
    headers: Vec<Header>,
    payload: Vec<Payload>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CipherBlock {
    data_to_encrypt: Vec<Value>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlatJweJson {
    pub protected: String,
    pub aad: String,
    pub iv: String,
    pub ciphertext: String,
    pub tag: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct N32fReformattedReqMsg {
    pub reformatted_data: FlatJweJson,
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn decode(s: &str) -> Result<Vec<u8>, Error> {
    if s.len() > MAX {
        return Err(Error::Invalid);
    }
    let b = B64.decode(s).map_err(|_| Error::Invalid)?;
    if B64.encode(&b) != s {
        return Err(Error::Invalid);
    }
    Ok(b)
}
fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>, Error> {
    let b = serde_json::to_vec(v).map_err(|_| Error::Invalid)?;
    if b.len() > MAX {
        return Err(Error::Invalid);
    }
    Ok(b)
}
fn protected() -> String {
    B64.encode(br#"{"alg":"dir","enc":"A128GCM"}"#)
}
fn aad(protected: &str, external: &str) -> Vec<u8> {
    format!("{protected}.{external}").into_bytes()
}
fn nonce(salt: [u8; 8], sequence: u64) -> Result<[u8; 12], Error> {
    let seq = u32::try_from(sequence).map_err(|_| Error::Exhausted)?;
    let mut out = [0; 12];
    out[..8].copy_from_slice(&salt);
    out[8..].copy_from_slice(&seq.to_be_bytes());
    Ok(out)
}
fn index(v: &Value) -> Result<usize, Error> {
    let obj = v.as_object().ok_or(Error::Policy)?;
    if obj.len() != 1 {
        return Err(Error::Policy);
    }
    let n = obj
        .get("encBlockIndex")
        .and_then(Value::as_u64)
        .ok_or(Error::Policy)?;
    usize::try_from(n)
        .ok()
        .filter(|n| *n > 0 && *n <= 32)
        .ok_or(Error::Policy)
}
fn wrap(v: Value, p: Protection, encrypted: &mut Vec<Value>) -> Value {
    if p == Protection::Encrypted {
        encrypted.push(v);
        json!({"encBlockIndex":encrypted.len()})
    } else {
        v
    }
}
fn unref(
    value: Value,
    p: Protection,
    encrypted: &[Value],
    used: &mut BTreeSet<usize>,
) -> Result<Value, Error> {
    if p == Protection::Encrypted {
        let i = index(&value)?;
        if !used.insert(i) {
            return Err(Error::Policy);
        }
        encrypted.get(i - 1).cloned().ok_or(Error::Policy)
    } else {
        if value.get("encBlockIndex").is_some() {
            return Err(Error::Policy);
        }
        Ok(value)
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Seal,
    Open,
}
/// Non-clonable state; one role (sender OR receiver) so key/nonce cannot be
/// reused accidentally in opposite operations. Strict monotonically ordered lab receiver.
pub struct Channel {
    context: [u8; 8],
    key: aead::LessSafeKey,
    salt: [u8; 8],
    seq: u64,
    policy: Policy,
    mode: Option<Mode>,
}
impl Channel {
    pub fn next_message_id(&self) -> Result<String, Error> {
        u32::try_from(self.seq).map_err(|_| Error::Exhausted)?;
        Ok(format!("{:016x}", self.seq))
    }
    fn mode(&mut self, mode: Mode) -> Result<(), Error> {
        if self.mode.is_some_and(|m| m != mode) {
            return Err(Error::Policy);
        }
        self.mode = Some(mode);
        Ok(())
    }
    pub fn seal(&mut self, input: RequestData) -> Result<Vec<u8>, Error> {
        self.seal_authorized(input, "NULL")
    }
    fn seal_authorized(&mut self, input: RequestData, ipx: &str) -> Result<Vec<u8>, Error> {
        self.mode(Mode::Seal)?;
        if input.line != self.policy.line
            || input.headers.keys().ne(self.policy.headers.keys())
            || input.payload.keys().ne(self.policy.payload.keys())
            || input.payload.values().any(|v| !v.is_object())
            || input
                .headers
                .values()
                .any(|v| v.len() > 1024 || v.contains(['\r', '\n']))
        {
            return Err(Error::Policy);
        }
        let mut encrypted = Vec::new();
        let headers = input
            .headers
            .into_iter()
            .map(|(k, v)| {
                let protection = self.policy.headers[&k];
                Header {
                    header: k,
                    value: wrap(Value::String(v), protection, &mut encrypted),
                }
            })
            .collect();
        let payload = input
            .payload
            .into_iter()
            .map(|(k, v)| {
                let protection = self.policy.payload[&k];
                Payload {
                    ie_path: k,
                    ie_value_location: "BODY".into(),
                    value: wrap(v, protection, &mut encrypted),
                }
            })
            .collect();
        let integrity = Integrity {
            meta_data: Metadata {
                n32f_context_id: hex(&self.context),
                message_id: format!("{:016x}", self.seq),
                authorized_ipx_id: ipx.into(),
            },
            request_line: input.line,
            headers,
            payload,
        };
        let external = B64.encode(encode(&integrity)?);
        let protected = protected();
        let mut plaintext = encode(&CipherBlock {
            data_to_encrypt: encrypted,
        })?;
        let iv = nonce(self.salt, self.seq)?;
        self.seq += 1; // consume nonce before invoking cryptography, even if it fails.
        let tag = self
            .key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(iv),
                aead::Aad::from(aad(&protected, &external)),
                &mut plaintext,
            )
            .map_err(|_| Error::Crypto)?;
        encode(&N32fReformattedReqMsg {
            reformatted_data: FlatJweJson {
                protected,
                aad: external,
                iv: B64.encode(iv),
                ciphertext: B64.encode(plaintext),
                tag: B64.encode(tag.as_ref()),
            },
        })
    }
    pub fn open(&mut self, wire: &[u8]) -> Result<RequestData, Error> {
        self.open_authorized(wire, "NULL")
    }
    fn open_authorized(&mut self, wire: &[u8], ipx: &str) -> Result<RequestData, Error> {
        self.mode(Mode::Open)?;
        if wire.len() > MAX {
            return Err(Error::Invalid);
        }
        let msg: N32fReformattedReqMsg =
            serde_json::from_slice(wire).map_err(|_| Error::Invalid)?;
        let j = msg.reformatted_data;
        if j.protected != protected() {
            return Err(Error::Policy);
        }
        let nonce_expected = nonce(self.salt, self.seq)?;
        if decode(&j.iv)? != nonce_expected {
            return Err(Error::Replay);
        }
        let mut cipher = decode(&j.ciphertext)?;
        let tag = decode(&j.tag)?;
        if tag.len() != 16 {
            return Err(Error::Invalid);
        }
        cipher.extend(tag);
        let clear = self
            .key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce_expected),
                aead::Aad::from(aad(&j.protected, &j.aad)),
                &mut cipher,
            )
            .map_err(|_| Error::Crypto)?;
        let cipher: CipherBlock = serde_json::from_slice(clear).map_err(|_| Error::Invalid)?;
        let data: Integrity =
            serde_json::from_slice(&decode(&j.aad)?).map_err(|_| Error::Invalid)?;
        if data.meta_data.n32f_context_id != hex(&self.context)
            || data.meta_data.message_id != format!("{:016x}", self.seq)
            || data.meta_data.authorized_ipx_id != ipx
            || data.request_line != self.policy.line
            || cipher.data_to_encrypt.is_empty()
            || cipher.data_to_encrypt.len() > 32
            || data.headers.len() != self.policy.headers.len()
            || data.payload.len() != self.policy.payload.len()
        {
            return Err(Error::Policy);
        }
        let (mut headers, mut payload, mut used) =
            (BTreeMap::new(), BTreeMap::new(), BTreeSet::new());
        for h in data.headers {
            let p = *self.policy.headers.get(&h.header).ok_or(Error::Policy)?;
            let v = unref(h.value, p, &cipher.data_to_encrypt, &mut used)?;
            let v = v
                .as_str()
                .filter(|v| v.len() <= 1024 && !v.contains(['\r', '\n']))
                .ok_or(Error::Policy)?;
            if headers.insert(h.header, v.into()).is_some() {
                return Err(Error::Policy);
            }
        }
        for h in data.payload {
            if h.ie_value_location != "BODY" {
                return Err(Error::Policy);
            }
            let p = *self.policy.payload.get(&h.ie_path).ok_or(Error::Policy)?;
            let v = unref(h.value, p, &cipher.data_to_encrypt, &mut used)?;
            if !v.is_object() || payload.insert(h.ie_path, v).is_some() {
                return Err(Error::Policy);
            }
        }
        if used.len() != cipher.data_to_encrypt.len() {
            return Err(Error::Policy);
        }
        self.seq += 1;
        Ok(RequestData {
            line: data.request_line,
            headers,
            payload,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Policy, RequestData) {
        let line = RequestLine {
            method: "POST".into(),
            scheme: "http".into(),
            authority: "producer.test".into(),
            path: "/example/v1".into(),
            protocol_version: "HTTP/2".into(),
        };
        let headers = BTreeMap::from([
            ("content-type".into(), Protection::IntegrityOnly),
            ("x-synthetic-secret".into(), Protection::Encrypted),
        ]);
        let payload = BTreeMap::from([
            ("/public".into(), Protection::IntegrityOnly),
            ("/private".into(), Protection::Encrypted),
        ]);
        let p = Policy::new(line.clone(), headers, payload).unwrap();
        let r = RequestData {
            line,
            headers: BTreeMap::from([
                ("content-type".into(), "application/json".into()),
                ("x-synthetic-secret".into(), "private-test-value".into()),
            ]),
            payload: BTreeMap::from([
                ("/public".into(), json!({"visible":true})),
                ("/private".into(), json!({"hidden":"synthetic-only"})),
            ]),
        };
        (p, r)
    }
    #[test]
    fn independent_kdf_and_nist_aes_gcm_vectors() {
        let master = std::array::from_fn(|i| i as u8);
        let ctx = [1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(
            hex(&derive::<16>(&master, ctx, b"parallel_request_key").unwrap()),
            "bb6cf297379b9d8fa3e0b6a48e875419"
        );
        assert_eq!(
            hex(&derive::<8>(&master, ctx, b"parallel_request_iv_salt").unwrap()),
            "d0bc694d081be46d"
        );
        let key =
            aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &[0; 16]).unwrap());
        let mut plain = [0; 16];
        let tag = key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key([0; 12]),
                aead::Aad::empty(),
                &mut plain,
            )
            .unwrap();
        assert_eq!(hex(&plain), "0388dace60b6a392f328c2b971b2fe78");
        assert_eq!(hex(tag.as_ref()), "ab6e47d42cec13bdf53a67b21257bddf");
    }
    #[test]
    fn protected_envelope_roundtrip_tamper_replay_and_policy() {
        let (policy, request) = fixture();
        let secret = std::array::from_fn(|i| i as u8);
        let ctx = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut tx = Master::from_exporter(secret);
        let mut rx = Master::from_exporter(secret);
        let mut sender = tx
            .request_channel(ctx, Direction::ParallelRequest, policy.clone())
            .unwrap();
        let mut receiver = rx
            .request_channel(ctx, Direction::ParallelRequest, policy.clone())
            .unwrap();
        let wire = sender.seal(request.clone()).unwrap();
        let obj: N32fReformattedReqMsg = serde_json::from_slice(&wire).unwrap();
        let external = String::from_utf8(decode(&obj.reformatted_data.aad).unwrap()).unwrap();
        assert!(external.contains("visible"));
        assert!(external.contains("encBlockIndex"));
        assert!(!external.contains("private-test-value"));
        assert!(!external.contains("synthetic-only"));
        let mut altered = obj.clone();
        altered.reformatted_data.aad = B64.encode(external.replace("visible", "tampered"));
        assert_eq!(
            receiver.open(&encode(&altered).unwrap()),
            Err(Error::Crypto)
        );
        let mut altered = obj.clone();
        let mut tag = decode(&altered.reformatted_data.tag).unwrap();
        tag[0] ^= 1;
        altered.reformatted_data.tag = B64.encode(tag);
        assert_eq!(
            receiver.open(&encode(&altered).unwrap()),
            Err(Error::Crypto)
        );
        let mut modded = serde_json::from_slice::<Value>(&wire).unwrap();
        modded["modificationsBlock"] = json!([]);
        assert_eq!(
            receiver.open(&encode(&modded).unwrap()),
            Err(Error::Invalid)
        );
        assert_eq!(receiver.open(&wire).unwrap(), request);
        assert_eq!(receiver.open(&wire), Err(Error::Replay));
        let second = sender.seal(request.clone()).unwrap();
        assert_eq!(receiver.open(&second).unwrap(), request);
        let mut wrong = request;
        wrong.line.path = "/unauthorized".into();
        assert_eq!(sender.seal(wrong), Err(Error::Policy));
        assert!(matches!(
            tx.request_channel(ctx, Direction::ParallelRequest, policy),
            Err(Error::DuplicateContext)
        ));
    }
    #[test]
    fn nonce_exhaustion_and_role_separation() {
        let (p, r) = fixture();
        let mut tx = Master::from_exporter([42; 64]);
        let mut s = tx
            .request_channel([1; 8], Direction::ReverseRequest, p)
            .unwrap();
        s.seq = u32::MAX as u64;
        let wire = s.seal(r.clone()).unwrap();
        assert_eq!(s.seal(r), Err(Error::Exhausted));
        assert_eq!(s.open(&wire), Err(Error::Policy));
    }
}
