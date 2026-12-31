//! Paired response protection, separate direction-specific key/IV state.
use super::*;
#[derive(Clone)]
pub struct ResponsePolicy {
    headers: BTreeMap<String, Protection>,
    payload: BTreeMap<String, Protection>,
}
impl ResponsePolicy {
    pub fn new(
        headers: BTreeMap<String, Protection>,
        payload: BTreeMap<String, Protection>,
    ) -> Result<Self, Error> {
        if headers.len() > 16
            || payload.len() > 16
            || headers.keys().any(|k| !valid_name(k))
            || payload
                .keys()
                .any(|k| !k.strip_prefix('/').is_some_and(valid_name))
            || !headers
                .values()
                .chain(payload.values())
                .any(|p| *p == Protection::Encrypted)
        {
            return Err(Error::Policy);
        }
        Ok(Self { headers, payload })
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseData {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub payload: BTreeMap<String, Value>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ResponseIntegrity {
    meta_data: Metadata,
    status_line: String,
    headers: Vec<Header>,
    payload: Vec<Payload>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct N32fReformattedRspMsg {
    pub reformatted_data: FlatJweJson,
}
pub struct ResponseChannel {
    context: [u8; 8],
    key: aead::LessSafeKey,
    salt: [u8; 8],
    seq: u64,
    policy: ResponsePolicy,
    mode: Option<Mode>,
}
impl Master {
    pub fn response_channel(
        &mut self,
        context: [u8; 8],
        direction: Direction,
        policy: ResponsePolicy,
    ) -> Result<ResponseChannel, Error> {
        if !matches!(
            direction,
            Direction::ParallelResponse | Direction::ReverseResponse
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
        Ok(ResponseChannel {
            context,
            key,
            salt,
            seq: 0,
            policy,
            mode: None,
        })
    }
}
fn id_valid(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
impl ResponseChannel {
    fn mode(&mut self, m: Mode) -> Result<(), Error> {
        if self.mode.is_some_and(|v| v != m) {
            return Err(Error::Policy);
        }
        self.mode = Some(m);
        Ok(())
    }
    pub fn seal(&mut self, message_id: &str, input: ResponseData) -> Result<Vec<u8>, Error> {
        self.mode(Mode::Seal)?;
        if !id_valid(message_id)
            || !(200..=599).contains(&input.status)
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
                let p = self.policy.headers[&k];
                Header {
                    header: k,
                    value: wrap(Value::String(v), p, &mut encrypted),
                }
            })
            .collect();
        let payload = input
            .payload
            .into_iter()
            .map(|(k, v)| {
                let p = self.policy.payload[&k];
                Payload {
                    ie_path: k,
                    ie_value_location: "BODY".into(),
                    value: wrap(v, p, &mut encrypted),
                }
            })
            .collect();
        let integrity = ResponseIntegrity {
            meta_data: Metadata {
                n32f_context_id: hex(&self.context),
                message_id: message_id.into(),
                authorized_ipx_id: "NULL".into(),
            },
            status_line: input.status.to_string(),
            headers,
            payload,
        };
        let external = B64.encode(encode(&integrity)?);
        let protected = protected();
        let mut plaintext = encode(&CipherBlock {
            data_to_encrypt: encrypted,
        })?;
        let iv = nonce(self.salt, self.seq)?;
        self.seq += 1;
        let tag = self
            .key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(iv),
                aead::Aad::from(aad(&protected, &external)),
                &mut plaintext,
            )
            .map_err(|_| Error::Crypto)?;
        encode(&N32fReformattedRspMsg {
            reformatted_data: FlatJweJson {
                protected,
                aad: external,
                iv: B64.encode(iv),
                ciphertext: B64.encode(plaintext),
                tag: B64.encode(tag.as_ref()),
            },
        })
    }
    pub fn open(&mut self, message_id: &str, wire: &[u8]) -> Result<ResponseData, Error> {
        self.mode(Mode::Open)?;
        if !id_valid(message_id) || wire.len() > MAX {
            return Err(Error::Invalid);
        }
        let msg: N32fReformattedRspMsg =
            serde_json::from_slice(wire).map_err(|_| Error::Invalid)?;
        let j = msg.reformatted_data;
        if j.protected != protected() {
            return Err(Error::Policy);
        }
        let iv = nonce(self.salt, self.seq)?;
        if decode(&j.iv)? != iv {
            return Err(Error::Replay);
        }
        let mut data = decode(&j.ciphertext)?;
        let tag = decode(&j.tag)?;
        if tag.len() != 16 {
            return Err(Error::Invalid);
        }
        data.extend(tag);
        let data = self
            .key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(iv),
                aead::Aad::from(aad(&j.protected, &j.aad)),
                &mut data,
            )
            .map_err(|_| Error::Crypto)?;
        let cipher: CipherBlock = serde_json::from_slice(data).map_err(|_| Error::Invalid)?;
        let integrity: ResponseIntegrity =
            serde_json::from_slice(&decode(&j.aad)?).map_err(|_| Error::Invalid)?;
        let status: u16 = integrity.status_line.parse().map_err(|_| Error::Policy)?;
        if !(200..=599).contains(&status)
            || integrity.status_line != status.to_string()
            || integrity.meta_data.n32f_context_id != hex(&self.context)
            || integrity.meta_data.message_id != message_id
            || integrity.meta_data.authorized_ipx_id != "NULL"
            || integrity.headers.len() != self.policy.headers.len()
            || integrity.payload.len() != self.policy.payload.len()
            || cipher.data_to_encrypt.is_empty()
            || cipher.data_to_encrypt.len() > 32
        {
            return Err(Error::Policy);
        }
        let (mut headers, mut payload, mut used) =
            (BTreeMap::new(), BTreeMap::new(), BTreeSet::new());
        for h in integrity.headers {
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
        for h in integrity.payload {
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
        Ok(ResponseData {
            status,
            headers,
            payload,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn response_separate_key_and_transaction_binding() {
        let p = ResponsePolicy::new(
            BTreeMap::from([("content-type".into(), Protection::IntegrityOnly)]),
            BTreeMap::from([("/answer".into(), Protection::Encrypted)]),
        )
        .unwrap();
        let mut a = Master::from_exporter([42; 64]);
        let mut b = Master::from_exporter([42; 64]);
        let mut s = a
            .response_channel([1; 8], Direction::ParallelResponse, p.clone())
            .unwrap();
        let mut r = b
            .response_channel([1; 8], Direction::ParallelResponse, p)
            .unwrap();
        let data = ResponseData {
            status: 201,
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
            payload: BTreeMap::from([("/answer".into(), json!({"hello":"synthetic"}))]),
        };
        let wire = s.seal("0000000000000001", data.clone()).unwrap();
        assert_eq!(r.open("0000000000000002", &wire), Err(Error::Policy));
        assert_eq!(r.open("0000000000000001", &wire).unwrap(), data);
        assert_eq!(r.open("0000000000000001", &wire), Err(Error::Replay));
    }
}
