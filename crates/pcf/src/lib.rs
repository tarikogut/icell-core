#![forbid(unsafe_code)]
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, header, server::conn::http2, service::service_fn, Method, Request, Response,
    StatusCode, Uri,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
pub const SM_POLICIES: &str = "/npcf-smpolicycontrol/v1/sm-policies";
const LIMIT: usize = 256;
const BODY: usize = 8192;
type Reply = Response<Full<Bytes>>;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Forbidden,
    NotFound,
    Conflict,
    Capacity,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plmn {
    pub mcc: String,
    pub mnc: String,
}
impl Plmn {
    fn valid(&self) -> bool {
        ["001", "999"].contains(&self.mcc.as_str())
            && [2, 3].contains(&self.mnc.len())
            && self.mnc.bytes().all(|b| b.is_ascii_digit())
    }
    fn owns(&self, s: &str) -> bool {
        s.starts_with(&format!("imsi-{}{}", self.mcc, self.mnc))
    }
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snssai {
    pub sst: u8,
    pub sd: Option<String>,
}
impl Snssai {
    fn valid(&self) -> bool {
        self.sst != 0
            && self.sd.as_ref().is_none_or(|s| {
                s.len() == 6
                    && s.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
            })
    }
}
fn supi(s: &str) -> bool {
    s.strip_prefix("imsi-").is_some_and(|d| {
        d.len() == 15
            && d.bytes().all(|b| b.is_ascii_digit())
            && (d.starts_with("001") || d.starts_with("999"))
    })
}
fn dnn(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.split('.').all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn callback(s: &str) -> bool {
    let Ok(u) = s.parse::<Uri>() else {
        return false;
    };
    s.len() <= 256
        && u.scheme_str() == Some("http")
        && u.query().is_none()
        && u.authority().is_some_and(|a| {
            a.host()
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|i| i.is_loopback())
        })
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub supi: String,
    pub dnn: String,
    pub slice: Snssai,
    pub home: Plmn,
    pub visited: Vec<Plmn>,
    pub ambr_ul: u32,
    pub ambr_dl: u32,
    pub roaming_ambr_ul: u32,
    pub roaming_ambr_dl: u32,
    pub ims: bool,
    pub voice: bool,
    pub voice_roaming: bool,
}
impl Profile {
    fn valid(&self) -> bool {
        supi(&self.supi)
            && self.home.valid()
            && self.home.owns(&self.supi)
            && dnn(&self.dnn)
            && self.slice.valid()
            && self.visited.len() <= 8
            && self.visited.iter().all(|p| p.valid() && p != &self.home)
            && self.visited.iter().collect::<BTreeSet<_>>().len() == self.visited.len()
            && (1..=1_000_000_000).contains(&self.ambr_ul)
            && (1..=1_000_000_000).contains(&self.ambr_dl)
            && (1..=self.ambr_ul).contains(&self.roaming_ambr_ul)
            && (1..=self.ambr_dl).contains(&self.roaming_ambr_dl)
            && self.ims == (self.dnn == "ims")
            && (!self.voice || self.ims)
            && (!self.voice_roaming || self.voice)
    }
    fn permits(&self, p: &Plmn) -> bool {
        p == &self.home || self.visited.contains(p)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SmPolicyContextData {
    pub supi: String,
    pub pdu_session_id: u8,
    pub pdu_session_type: String,
    pub dnn: String,
    pub notification_uri: String,
    pub slice_info: Snssai,
    pub serving_network: Plmn,
    #[serde(default)]
    pub invalid_supi: bool,
}
impl SmPolicyContextData {
    fn valid(&self) -> bool {
        supi(&self.supi)
            && (1..=15).contains(&self.pdu_session_id)
            && self.pdu_session_type == "IPV4"
            && dnn(&self.dnn)
            && callback(&self.notification_uri)
            && self.slice_info.valid()
            && self.serving_network.valid()
            && !self.invalid_supi
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceGrant {
    pub remote_media: Ipv4Addr,
    pub udp_port: u16,
    pub gbr_ul: u32,
    pub gbr_dl: u32,
}
impl VoiceGrant {
    fn valid(&self) -> bool {
        self.remote_media.octets()[..3] == [192, 0, 2]
            && self.udp_port >= 1024
            && (8000..=128000).contains(&self.gbr_ul)
            && (8000..=128000).contains(&self.gbr_dl)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyUpdate {
    #[serde(default)]
    pub rep_policy_ctrl_req_triggers: Vec<String>,
    pub serving_network: Option<Plmn>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDelete {}
fn rate(n: u32) -> String {
    format!("{n} bps")
}
fn arp(n: u8) -> Value {
    json!({"priorityLevel":n,"preemptCap":"NOT_PREEMPT","preemptVuln":"PREEMPTABLE"})
}
struct Session {
    context: SmPolicyContextData,
    profile: Profile,
    voice: Option<VoiceGrant>,
    advertised: bool,
}
impl Session {
    fn can_voice(&self) -> bool {
        self.profile.ims
            && self.profile.voice
            && (self.context.serving_network == self.profile.home || self.profile.voice_roaming)
    }
    fn decision(&mut self) -> Value {
        let (ul, dl) = if self.context.serving_network == self.profile.home {
            (self.profile.ambr_ul, self.profile.ambr_dl)
        } else {
            (self.profile.roaming_ambr_ul, self.profile.roaming_ambr_dl)
        };
        let (mut pcc, mut qos) = (
            BTreeMap::<String, Value>::new(),
            BTreeMap::<String, Value>::new(),
        );
        if let Some(v) = self.voice.as_ref().filter(|_| self.can_voice()) {
            qos.insert("voice-media".into(),json!({"qosId":"voice-media","5qi":1,"arp":arp(8),"gbrUl":rate(v.gbr_ul),"gbrDl":rate(v.gbr_dl),"maxbrUl":rate(v.gbr_ul),"maxbrDl":rate(v.gbr_dl)}));
            pcc.insert("voice-media".into(),json!({"pccRuleId":"voice-media","precedence":100,"flowInfos":[{"flowDescription":format!("permit out 17 from {} {} to assigned",v.remote_media,v.udp_port),"flowDirection":"BIDIRECTIONAL"}],"refQosData":["voice-media"]}));
            self.advertised = true;
        } else if self.advertised {
            pcc.insert("voice-media".into(), Value::Null);
            self.advertised = false;
        }
        let mut out = json!({"sessRules":{"session":{"sessRuleId":"session","authSessAmbr":{"uplink":rate(ul),"downlink":rate(dl)},"authDefQos":{"5qi":if self.profile.ims{5}else{9},"arp":arp(if self.profile.ims{8}else{12})}}},"policyCtrlReqTriggers":["PLMN_CH"]});
        if !pcc.is_empty() {
            out["pccRules"] = json!(pcc);
        }
        if !qos.is_empty() {
            out["qosDecs"] = json!(qos);
        }
        out
    }
}
pub struct PolicyEngine {
    profiles: BTreeMap<(String, String, Snssai), Profile>,
    sessions: BTreeMap<String, Session>,
    by_pdu: BTreeMap<(String, u8), String>,
    next: u64,
}
impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}
impl PolicyEngine {
    pub fn new() -> Self {
        Self {
            profiles: BTreeMap::new(),
            sessions: BTreeMap::new(),
            by_pdu: BTreeMap::new(),
            next: 1,
        }
    }
    pub fn provision(&mut self, p: Profile) -> Result<(), Error> {
        if !p.valid() {
            return Err(Error::Invalid);
        }
        let key = (p.supi.clone(), p.dnn.clone(), p.slice.clone());
        if self.profiles.contains_key(&key) {
            return Err(Error::Conflict);
        }
        if self.profiles.len() >= LIMIT {
            return Err(Error::Capacity);
        }
        self.profiles.insert(key, p);
        Ok(())
    }
    pub fn create(&mut self, input: SmPolicyContextData) -> Result<(String, Value), Error> {
        if !input.valid() {
            return Err(Error::Invalid);
        }
        let key = (input.supi.clone(), input.pdu_session_id);
        let p = self
            .profiles
            .get(&(
                input.supi.clone(),
                input.dnn.clone(),
                input.slice_info.clone(),
            ))
            .ok_or(Error::Forbidden)?
            .clone();
        if !p.permits(&input.serving_network) {
            return Err(Error::Forbidden);
        }
        if let Some(id) = self.by_pdu.get(&key).cloned() {
            let s = self.sessions.get_mut(&id).ok_or(Error::Conflict)?;
            if s.context != input {
                return Err(Error::Conflict);
            }
            return Ok((id, s.decision()));
        }
        if self.sessions.len() >= LIMIT {
            return Err(Error::Capacity);
        }
        let id = format!("sm-policy-{}", self.next);
        self.next = self.next.checked_add(1).ok_or(Error::Capacity)?;
        let mut s = Session {
            context: input,
            profile: p,
            voice: None,
            advertised: false,
        };
        let decision = s.decision();
        self.sessions.insert(id.clone(), s);
        self.by_pdu.insert(key, id.clone());
        Ok((id, decision))
    }
    pub fn update(&mut self, id: &str, input: PolicyUpdate) -> Result<Value, Error> {
        let s = self.sessions.get_mut(id).ok_or(Error::NotFound)?;
        match (
            input.rep_policy_ctrl_req_triggers.as_slice(),
            input.serving_network,
        ) {
            ([], None) => {}
            ([trigger], Some(plmn)) if trigger == "PLMN_CH" && plmn.valid() => {
                if !s.profile.permits(&plmn) {
                    return Err(Error::Forbidden);
                }
                s.context.serving_network = plmn;
                if !s.can_voice() {
                    s.voice = None;
                }
            }
            _ => return Err(Error::Invalid),
        }
        let mut decision = s.decision();
        // Full-state refresh explicitly repeats the voice removal until a new
        // grant exists, so a lost HTTP response cannot leave stale QoS installed.
        if s.profile.ims && s.voice.is_none() {
            decision["pccRules"] = json!({"voice-media": null});
        }
        Ok(decision)
    }
    /// Trusted internal AF authorization; NEVER a caller-controlled Npcf JSON field.
    pub fn authorize_voice(
        &mut self,
        id: &str,
        supi: &str,
        grant: VoiceGrant,
    ) -> Result<(), Error> {
        if !grant.valid() {
            return Err(Error::Invalid);
        }
        let s = self.sessions.get_mut(id).ok_or(Error::NotFound)?;
        if s.context.supi != supi || !s.can_voice() {
            return Err(Error::Forbidden);
        }
        s.voice = Some(grant);
        Ok(())
    }
    pub fn revoke_voice(&mut self, id: &str, supi: &str) -> Result<(), Error> {
        let s = self.sessions.get_mut(id).ok_or(Error::NotFound)?;
        if s.context.supi != supi {
            return Err(Error::Forbidden);
        }
        s.voice = None;
        Ok(())
    }
    pub fn delete(&mut self, id: &str) -> Result<(), Error> {
        let s = self.sessions.remove(id).ok_or(Error::NotFound)?;
        self.by_pdu
            .remove(&(s.context.supi, s.context.pdu_session_id));
        Ok(())
    }
}
/// Explicit local SMF secret, not OAuth2 or UE identity.
pub struct SmfAuth(Vec<u8>);
impl SmfAuth {
    pub fn new(token: &str) -> Result<Self, Error> {
        if !(32..=128).contains(&token.len())
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(Error::Invalid);
        }
        Ok(Self(format!("Bearer {token}").into_bytes()))
    }
    fn permits(&self, h: &header::HeaderMap) -> bool {
        let mut v = h.get_all(header::AUTHORIZATION).iter();
        let Some(t) = v.next() else { return false };
        v.next().is_none() && bool::from(t.as_bytes().ct_eq(&self.0))
    }
}
fn response(status: StatusCode, data: Bytes, media: Option<&str>) -> Reply {
    let mut b = Response::builder().status(status);
    if let Some(m) = media {
        b = b.header(header::CONTENT_TYPE, m);
    }
    b.body(Full::new(data)).unwrap()
}
fn problem(status: StatusCode, detail: &str) -> Reply {
    response(
        status,
        Bytes::from(json!({"status":status.as_u16(),"detail":detail}).to_string()),
        Some("application/problem+json"),
    )
}
fn mapped(e: Error) -> Reply {
    match e {
        Error::Invalid => problem(StatusCode::BAD_REQUEST, "invalid policy context"),
        Error::Forbidden => problem(StatusCode::FORBIDDEN, "not authorized"),
        Error::NotFound => problem(StatusCode::NOT_FOUND, "unknown policy resource"),
        Error::Conflict => problem(StatusCode::CONFLICT, "policy conflict"),
        Error::Capacity => problem(StatusCode::SERVICE_UNAVAILABLE, "policy capacity reached"),
    }
}
fn decision_response(code: StatusCode, d: Value) -> Reply {
    response(code, Bytes::from(d.to_string()), Some("application/json"))
}
async fn handle(
    req: Request<Incoming>,
    engine: Arc<Mutex<PolicyEngine>>,
    auth: Arc<SmfAuth>,
    origin: String,
) -> Reply {
    if !auth.permits(req.headers()) {
        return problem(StatusCode::UNAUTHORIZED, "authenticated SMF required");
    }
    if req.method() != Method::POST {
        return problem(StatusCode::METHOD_NOT_ALLOWED, "POST required");
    }
    if req.uri().path().len() > 256 || req.uri().query().is_some() {
        return mapped(Error::Invalid);
    }
    if req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/json")
    {
        return problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "application/json required",
        );
    }
    let (parts, body) = req.into_parts();
    let bytes = match timeout(Duration::from_secs(3), Limited::new(body, BODY).collect()).await {
        Ok(Ok(v)) => v.to_bytes(),
        Ok(Err(_)) => return problem(StatusCode::PAYLOAD_TOO_LARGE, "body limit"),
        Err(_) => return problem(StatusCode::REQUEST_TIMEOUT, "body timeout"),
    };
    let Ok(mut engine) = engine.lock() else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "policy unavailable");
    };
    if parts.uri.path() == SM_POLICIES {
        let Ok(input) = serde_json::from_slice::<SmPolicyContextData>(&bytes) else {
            return mapped(Error::Invalid);
        };
        return match engine.create(input) {
            Ok((id, d)) => {
                let mut r = decision_response(StatusCode::CREATED, d);
                r.headers_mut().insert(
                    header::LOCATION,
                    header::HeaderValue::from_str(&format!("{origin}{SM_POLICIES}/{id}")).unwrap(),
                );
                r
            }
            Err(e) => mapped(e),
        };
    }
    let prefix = format!("{SM_POLICIES}/");
    let Some((id, op)) = parts
        .uri
        .path()
        .strip_prefix(&prefix)
        .and_then(|v| v.split_once('/'))
    else {
        return mapped(Error::NotFound);
    };
    match op {
        "update" => {
            let Ok(input) = serde_json::from_slice::<PolicyUpdate>(&bytes) else {
                return mapped(Error::Invalid);
            };
            match engine.update(id, input) {
                Ok(d) => decision_response(StatusCode::OK, d),
                Err(e) => mapped(e),
            }
        }
        "delete" => {
            if serde_json::from_slice::<PolicyDelete>(&bytes).is_err() {
                return mapped(Error::Invalid);
            }
            match engine.delete(id) {
                Ok(()) => response(StatusCode::NO_CONTENT, Bytes::new(), None),
                Err(e) => mapped(e),
            }
        }
        _ => mapped(Error::NotFound),
    }
}
pub async fn serve(
    listener: TcpListener,
    engine: Arc<Mutex<PolicyEngine>>,
    auth: SmfAuth,
) -> std::io::Result<()> {
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "PCF loopback only",
        ));
    }
    let origin = format!("http://{addr}");
    let auth = Arc::new(auth);
    let slots = Arc::new(Semaphore::new(16));
    loop {
        let (stream, peer) = listener.accept().await?;
        if !peer.ip().is_loopback() {
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let (engine, auth, origin) = (engine.clone(), auth.clone(), origin.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let mut b = http2::Builder::new(TokioExecutor::new());
            b.max_concurrent_streams(8).max_header_list_size(8192);
            let conn = b.serve_connection(
                TokioIo::new(stream),
                service_fn(move |req| {
                    let (engine, auth, origin) = (engine.clone(), auth.clone(), origin.clone());
                    async move { Ok::<_, Infallible>(handle(req, engine, auth, origin).await) }
                }),
            );
            let _ = timeout(Duration::from_secs(60), conn).await;
        });
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use hyper::client::conn::http2;
    use tokio::net::TcpStream;
    const TOKEN: &str = "synthetic_smf_test_token_001_123456";
    fn home() -> Plmn {
        Plmn {
            mcc: "001".into(),
            mnc: "01".into(),
        }
    }
    fn visited() -> Plmn {
        Plmn {
            mcc: "999".into(),
            mnc: "007".into(),
        }
    }
    fn slice() -> Snssai {
        Snssai {
            sst: 1,
            sd: Some("010203".into()),
        }
    }
    fn subscriber() -> String {
        "imsi-001010000000001".into()
    }
    fn profile(dnn: &str) -> Profile {
        Profile {
            supi: subscriber(),
            dnn: dnn.into(),
            slice: slice(),
            home: home(),
            visited: vec![visited()],
            ambr_ul: 2_000_000,
            ambr_dl: 10_000_000,
            roaming_ambr_ul: 1_000_000,
            roaming_ambr_dl: 2_000_000,
            ims: dnn == "ims",
            voice: dnn == "ims",
            voice_roaming: false,
        }
    }
    fn input(dnn: &str, id: u8) -> SmPolicyContextData {
        SmPolicyContextData {
            supi: subscriber(),
            pdu_session_id: id,
            pdu_session_type: "IPV4".into(),
            dnn: dnn.into(),
            notification_uri: "http://127.0.0.1:8888/callback".into(),
            slice_info: slice(),
            serving_network: home(),
            invalid_supi: false,
        }
    }
    fn media() -> VoiceGrant {
        VoiceGrant {
            remote_media: "192.0.2.10".parse().unwrap(),
            udp_port: 4000,
            gbr_ul: 64000,
            gbr_dl: 64000,
        }
    }
    async fn send(
        sender: &mut http2::SendRequest<Full<Bytes>>,
        uri: &str,
        token: Option<&str>,
        data: impl Serialize,
    ) -> (StatusCode, Option<String>, Value) {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(t) = token {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let res = timeout(
            Duration::from_secs(4),
            sender.send_request(
                b.body(Full::new(Bytes::from(serde_json::to_vec(&data).unwrap())))
                    .unwrap(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(res.version(), hyper::Version::HTTP_2);
        let code = res.status();
        let loc = res
            .headers()
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_owned());
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (
            code,
            loc,
            if body.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&body).unwrap()
            },
        )
    }
    #[tokio::test]
    async fn real_h2_authenticated_qos_lifecycle_and_roaming() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let engine = Arc::new(Mutex::new(PolicyEngine::new()));
        engine.lock().unwrap().provision(profile("ims")).unwrap();
        engine
            .lock()
            .unwrap()
            .provision(profile("internet"))
            .unwrap();
        let server = tokio::spawn(serve(
            listener,
            engine.clone(),
            SmfAuth::new(TOKEN).unwrap(),
        ));
        let (mut sender, conn) = http2::handshake(
            TokioExecutor::new(),
            TokioIo::new(TcpStream::connect(addr).await.unwrap()),
        )
        .await
        .unwrap();
        let client = tokio::spawn(conn);
        let create = format!("http://{addr}{SM_POLICIES}");
        assert_eq!(
            send(&mut sender, &create, None, input("ims", 1)).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send(&mut sender, &create, Some("wrong"), input("ims", 1))
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        let mut bad = input("ims", 1);
        bad.supi = "imsi-001010000000002".into();
        assert_eq!(
            send(&mut sender, &create, Some(TOKEN), bad).await.0,
            StatusCode::FORBIDDEN
        );
        let mut bad = input("ims", 1);
        bad.slice_info.sst = 2;
        assert_eq!(
            send(&mut sender, &create, Some(TOKEN), bad).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&mut sender, &create, Some(TOKEN), input("unsubscribed", 1))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        let (code, loc, p) = send(&mut sender, &create, Some(TOKEN), input("ims", 1)).await;
        assert_eq!(code, StatusCode::CREATED);
        let loc = loc.unwrap();
        let id = loc.rsplit('/').next().unwrap();
        assert_eq!(p["sessRules"]["session"]["authDefQos"]["5qi"], 5);
        assert!(p.get("qosDecs").is_none());
        let update = format!("{loc}/update");
        assert_eq!(
            send(&mut sender, &update, Some(TOKEN), json!({"5qi":1}))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            engine
                .lock()
                .unwrap()
                .authorize_voice(id, "imsi-001010000000002", media()),
            Err(Error::Forbidden)
        );
        engine
            .lock()
            .unwrap()
            .authorize_voice(id, &subscriber(), media())
            .unwrap();
        let (code, _, p) = send(&mut sender, &update, Some(TOKEN), json!({})).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(p["qosDecs"]["voice-media"]["5qi"], 1);
        assert_eq!(p["qosDecs"]["voice-media"]["gbrUl"], "64000 bps");
        assert_eq!(p["pccRules"]["voice-media"]["refQosData"][0], "voice-media");
        let (code, _, p) = send(
            &mut sender,
            &update,
            Some(TOKEN),
            json!({"repPolicyCtrlReqTriggers":["PLMN_CH"],"servingNetwork":visited()}),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(
            p["sessRules"]["session"]["authSessAmbr"]["downlink"],
            "2000000 bps"
        );
        assert!(p["pccRules"]["voice-media"].is_null());
        assert_eq!(
            engine
                .lock()
                .unwrap()
                .authorize_voice(id, &subscriber(), media()),
            Err(Error::Forbidden)
        );
        assert_eq!(send(&mut sender,&update,Some(TOKEN),json!({"repPolicyCtrlReqTriggers":["PLMN_CH"],"servingNetwork":{"mcc":"999","mnc":"008"}})).await.0,StatusCode::FORBIDDEN);
        let (code, _, p) = send(&mut sender, &create, Some(TOKEN), input("internet", 2)).await;
        assert_eq!(code, StatusCode::CREATED);
        assert_eq!(p["sessRules"]["session"]["authDefQos"]["5qi"], 9);
        assert!(p.get("qosDecs").is_none());
        let delete = format!("{loc}/delete");
        assert_eq!(
            send(&mut sender, &delete, Some(TOKEN), json!({})).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(&mut sender, &delete, Some(TOKEN), json!({})).await.0,
            StatusCode::NOT_FOUND
        );
        server.abort();
        client.abort();
    }
    #[test]
    fn trusted_context_validation() {
        let mut e = PolicyEngine::new();
        let mut bad = profile("ims");
        bad.home.mcc = "286".into();
        assert_eq!(e.provision(bad), Err(Error::Invalid));
        e.provision(profile("internet")).unwrap();
        assert_eq!(e.provision(profile("internet")), Err(Error::Conflict));
        let (id, _) = e.create(input("internet", 1)).unwrap();
        assert_eq!(
            e.authorize_voice(&id, &subscriber(), media()),
            Err(Error::Forbidden)
        );
        let mut bad = input("internet", 1);
        bad.notification_uri = "http://192.0.2.1/callback".into();
        assert_eq!(e.create(bad), Err(Error::Invalid));
        assert!(SmfAuth::new("short").is_err());
    }
    #[tokio::test]
    async fn rejects_public_listener() {
        let l = TcpListener::bind("0.0.0.0:0").await.unwrap();
        assert_eq!(
            serve(
                l,
                Arc::new(Mutex::new(PolicyEngine::new())),
                SmfAuth::new(TOKEN).unwrap()
            )
            .await
            .unwrap_err()
            .kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }
}
