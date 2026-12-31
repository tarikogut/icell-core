#![forbid(unsafe_code)]
//! Actual local HTTP/2 Npcf consumer binding PCF default QoS to SMF allocation.
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{client::conn::http2, header, Method, Request, StatusCode, Uri};
use hyper_util::rt::{TokioExecutor, TokioIo};
use icell_amf_nas::Controller;
use icell_pcf::{Plmn, PolicyUpdate, SmPolicyContextData, Snssai, SM_POLICIES};
use icell_session::{Authorization, DnnPolicy, Manager, Resources, SessionKey, Slice};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{net::TcpStream, task::JoinHandle, time::timeout};
const DEADLINE: Duration = Duration::from_secs(5);
const MAX_RESPONSE: usize = 16 * 1024;
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    NonLocal,
    InvalidInput,
    NotRegistered,
    Transport,
    Timeout,
    Http(StatusCode),
    UnsafeLocation,
    InvalidDecision,
    InvalidSession,
    Session(icell_session::Error),
}
/// Trusted SMF context from authentication and protected NAS; never unverified UE identity.
pub struct SessionRequest {
    pub key: SessionKey,
    pub dnn: String,
    pub slice: Slice,
    pub serving_plmn: Plmn,
}
impl SessionRequest {
    pub fn from_registered(
        amf: &Controller,
        psi: u8,
        dnn: &str,
        slice: Slice,
        serving_plmn: Plmn,
    ) -> Result<Self, Error> {
        let supi = amf.registered_supi().ok_or(Error::NotRegistered)?.clone();
        let key = SessionKey::new(supi, psi).map_err(Error::Session)?;
        Ok(Self {
            key,
            dnn: dnn.into(),
            slice,
            serving_plmn,
        })
    }
    fn context(&self, notification: &str) -> SmPolicyContextData {
        SmPolicyContextData {
            supi: format!("imsi-{}", self.key.supi.imsi()),
            pdu_session_id: self.key.psi(),
            pdu_session_type: "IPV4".into(),
            dnn: self.dnn.clone(),
            notification_uri: notification.into(),
            slice_info: Snssai {
                sst: self.slice.sst,
                sd: self
                    .slice
                    .sd
                    .map(|bytes| bytes.iter().map(|b| format!("{b:02X}")).collect()),
            },
            serving_network: self.serving_plmn.clone(),
            invalid_supi: false,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultPolicy {
    pub five_qi: u8,
    pub ambr_ul_bps: u32,
    pub ambr_dl_bps: u32,
}
fn bitrate(v: &Value) -> Result<u32, Error> {
    let n = v
        .as_str()
        .and_then(|s| s.strip_suffix(" bps"))
        .and_then(|n| n.parse::<u32>().ok())
        .ok_or(Error::InvalidDecision)?;
    if !(1..=1_000_000_000).contains(&n) {
        return Err(Error::InvalidDecision);
    }
    Ok(n)
}
fn policy(body: &[u8], dnn: &str) -> Result<DefaultPolicy, Error> {
    let v: Value = serde_json::from_slice(body).map_err(|_| Error::InvalidDecision)?;
    let rules = v["sessRules"].as_object().ok_or(Error::InvalidDecision)?;
    if rules.len() != 1 {
        return Err(Error::InvalidDecision);
    }
    let (id, s) = rules.iter().next().unwrap();
    if s["sessRuleId"].as_str() != Some(id) || id.is_empty() || id.len() > 64 {
        return Err(Error::InvalidDecision);
    }
    let qi = s["authDefQos"]["5qi"]
        .as_u64()
        .ok_or(Error::InvalidDecision)?;
    if qi != if dnn == "ims" { 5 } else { 9 } {
        return Err(Error::InvalidDecision);
    }
    let arp = s["authDefQos"]["arp"]["priorityLevel"]
        .as_u64()
        .ok_or(Error::InvalidDecision)?;
    if !(1..=15).contains(&arp) {
        return Err(Error::InvalidDecision);
    }
    Ok(DefaultPolicy {
        five_qi: qi as u8,
        ambr_ul_bps: bitrate(&s["authSessAmbr"]["uplink"])?,
        ambr_dl_bps: bitrate(&s["authSessAmbr"]["downlink"])?,
    })
}
/// A trusted PCF-selected authorized media flow; it is never supplied by UE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoicePolicy {
    pub remote_media: std::net::Ipv4Addr,
    pub udp_port: u16,
    pub gbr_ul_bps: u32,
    pub gbr_dl_bps: u32,
    pub mbr_ul_bps: u32,
    pub mbr_dl_bps: u32,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceChange {
    Unchanged,
    Remove,
    Install(VoicePolicy),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDelta {
    pub default: DefaultPolicy,
    pub voice: VoiceChange,
    binding: Option<PolicyBinding>,
}
/// Opaque binding to the PCF origin, policy resource, authenticated session key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyBinding {
    origin: SocketAddr,
    reference: String,
    key: SessionKey,
}
impl PolicyDelta {
    pub fn binding(&self) -> Option<&PolicyBinding> {
        self.binding.as_ref()
    }
}
fn delta(bytes: &[u8], dnn: &str) -> Result<PolicyDelta, Error> {
    let default = policy(bytes, dnn)?;
    let v: Value = serde_json::from_slice(bytes).map_err(|_| Error::InvalidDecision)?;
    let voice = match v.get("pccRules").and_then(Value::as_object) {
        None => {
            if v.get("qosDecs").is_some() {
                return Err(Error::InvalidDecision);
            }
            VoiceChange::Unchanged
        }
        Some(rules) => {
            if dnn != "ims" || rules.len() != 1 {
                return Err(Error::InvalidDecision);
            }
            let p = rules.get("voice-media").ok_or(Error::InvalidDecision)?;
            if p.is_null() {
                if v.get("qosDecs").is_some() {
                    return Err(Error::InvalidDecision);
                }
                VoiceChange::Remove
            } else {
                let q = v
                    .get("qosDecs")
                    .and_then(Value::as_object)
                    .filter(|m| m.len() == 1)
                    .and_then(|m| m.get("voice-media"))
                    .ok_or(Error::InvalidDecision)?;
                let flows = p["flowInfos"]
                    .as_array()
                    .filter(|v| v.len() == 1)
                    .ok_or(Error::InvalidDecision)?;
                if p["pccRuleId"] != "voice-media"
                    || p["precedence"] != 100
                    || p["refQosData"] != json!(["voice-media"])
                    || q["qosId"] != "voice-media"
                    || q["5qi"] != 1
                    || flows[0]["flowDirection"] != "BIDIRECTIONAL"
                {
                    return Err(Error::InvalidDecision);
                }
                let f = flows[0]["flowDescription"]
                    .as_str()
                    .ok_or(Error::InvalidDecision)?;
                let fields: Vec<_> = f.split_ascii_whitespace().collect();
                let ["permit", "out", "17", "from", ip, port, "to", "assigned"] = fields.as_slice()
                else {
                    return Err(Error::InvalidDecision);
                };
                let remote_media: std::net::Ipv4Addr =
                    ip.parse().map_err(|_| Error::InvalidDecision)?;
                let udp_port: u16 = port.parse().map_err(|_| Error::InvalidDecision)?;
                let gbr_ul_bps = bitrate(&q["gbrUl"])?;
                let gbr_dl_bps = bitrate(&q["gbrDl"])?;
                let mbr_ul_bps = bitrate(&q["maxbrUl"])?;
                let mbr_dl_bps = bitrate(&q["maxbrDl"])?;
                if remote_media.octets()[..3] != [192, 0, 2]
                    || udp_port < 1024
                    || !(8000..=128000).contains(&gbr_ul_bps)
                    || !(8000..=128000).contains(&gbr_dl_bps)
                    || mbr_ul_bps < gbr_ul_bps
                    || mbr_dl_bps < gbr_dl_bps
                    || mbr_ul_bps > 128000
                    || mbr_dl_bps > 128000
                {
                    return Err(Error::InvalidDecision);
                }
                VoiceChange::Install(VoicePolicy {
                    remote_media,
                    udp_port,
                    gbr_ul_bps,
                    gbr_dl_bps,
                    mbr_ul_bps,
                    mbr_dl_bps,
                })
            }
        }
    };
    Ok(PolicyDelta {
        default,
        voice,
        binding: None,
    })
}
/// Opaque policy grant, bound to exactly one authenticated SUPI/PSI/DNN/slice
/// and one owning PCF origin. A different session cannot reuse this proof.
pub struct AuthorizedPolicy {
    key: SessionKey,
    dnn: String,
    slice: Slice,
    serving_plmn: Plmn,
    reference: String,
    origin: SocketAddr,
    decision: DefaultPolicy,
}
impl AuthorizedPolicy {
    pub fn key(&self) -> &SessionKey {
        &self.key
    }
    pub fn decision(&self) -> DefaultPolicy {
        self.decision
    }
    pub fn binding(&self) -> PolicyBinding {
        PolicyBinding {
            origin: self.origin,
            reference: self.reference.clone(),
            key: self.key.clone(),
        }
    }
    pub fn reference(&self) -> &str {
        &self.reference
    }
    pub fn prepare_matching(
        &self,
        manager: &mut Manager,
        key: &SessionKey,
        dnn: &str,
        slice: Slice,
    ) -> Result<Resources, Error> {
        if key != &self.key || dnn != self.dnn || slice != self.slice {
            return Err(Error::InvalidSession);
        }
        let p =
            DnnPolicy::new(&self.dnn, self.slice, self.decision.five_qi).map_err(Error::Session)?;
        let a = Authorization::from_trusted_policy(self.key.supi.clone(), p);
        manager
            .prepare(key.clone(), dnn, slice, &a)
            .map_err(Error::Session)
    }
    pub fn prepare(&self, manager: &mut Manager) -> Result<Resources, Error> {
        self.prepare_matching(manager, &self.key, &self.dnn, self.slice)
    }
}
type Sender = http2::SendRequest<Full<Bytes>>;
pub struct PcfClient {
    addr: SocketAddr,
    token: String,
    notification: String,
    sender: Sender,
    driver: JoinHandle<()>,
}
impl Drop for PcfClient {
    fn drop(&mut self) {
        self.driver.abort()
    }
}
async fn connect(addr: SocketAddr) -> Result<(Sender, JoinHandle<()>), Error> {
    if !addr.ip().is_loopback() {
        return Err(Error::NonLocal);
    }
    let stream = timeout(DEADLINE, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let mut b = http2::Builder::new(TokioExecutor::new());
    b.max_header_list_size(8192);
    let (sender, conn) = timeout(DEADLINE, b.handshake(TokioIo::new(stream)))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((sender, driver))
}
struct Reply {
    code: StatusCode,
    location: Option<String>,
    body: Bytes,
    is_json: bool,
}
fn location(addr: SocketAddr, s: &str) -> Result<String, Error> {
    if s.len() > 512 {
        return Err(Error::UnsafeLocation);
    }
    let u: Uri = s.parse().map_err(|_| Error::UnsafeLocation)?;
    if u.scheme().is_some() || u.authority().is_some() {
        if u.scheme_str() != Some("http")
            || u.authority().map(|a| a.as_str()) != Some(addr.to_string().as_str())
        {
            return Err(Error::UnsafeLocation);
        }
    }
    if u.query().is_some() {
        return Err(Error::UnsafeLocation);
    }
    let prefix = format!("{SM_POLICIES}/");
    let id = u
        .path()
        .strip_prefix(&prefix)
        .ok_or(Error::UnsafeLocation)?;
    if id.is_empty()
        || id.len() > 128
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::UnsafeLocation);
    }
    Ok(u.path().into())
}
impl PcfClient {
    pub async fn connect(
        addr: SocketAddr,
        token: &str,
        notification: SocketAddr,
    ) -> Result<Self, Error> {
        if !notification.ip().is_loopback() {
            return Err(Error::NonLocal);
        }
        if !(32..=128).contains(&token.len())
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(Error::InvalidInput);
        }
        let (sender, driver) = connect(addr).await?;
        Ok(Self {
            addr,
            token: format!("Bearer {token}"),
            notification: format!("http://{notification}/sm-policy-notify"),
            sender,
            driver,
        })
    }
    pub async fn reconnect(&mut self) -> Result<(), Error> {
        let (s, d) = connect(self.addr).await?;
        self.driver.abort();
        self.sender = s;
        self.driver = d;
        Ok(())
    }
    async fn post(&mut self, path: &str, data: Value) -> Result<Reply, Error> {
        let bytes = serde_json::to_vec(&data).map_err(|_| Error::InvalidInput)?;
        if bytes.len() > 8192 {
            return Err(Error::InvalidInput);
        }
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}{path}", self.addr))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, &self.token)
            .body(Full::new(Bytes::from(bytes)))
            .map_err(|_| Error::InvalidInput)?;
        timeout(DEADLINE, async {
            self.sender.ready().await.map_err(|_| Error::Transport)?;
            let res = self
                .sender
                .send_request(req)
                .await
                .map_err(|_| Error::Transport)?;
            if res.version() != hyper::Version::HTTP_2 {
                return Err(Error::InvalidDecision);
            }
            let code = res.status();
            let location = res
                .headers()
                .get(header::LOCATION)
                .map(|v| {
                    v.to_str()
                        .map(str::to_owned)
                        .map_err(|_| Error::UnsafeLocation)
                })
                .transpose()?;
            let is_json = res
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                == Some("application/json");
            let body = Limited::new(res.into_body(), MAX_RESPONSE)
                .collect()
                .await
                .map_err(|_| Error::InvalidDecision)?
                .to_bytes();
            Ok(Reply {
                code,
                location,
                body,
                is_json,
            })
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
    /// The caller must already have authenticated the SUPI and protected session
    /// request; use SessionRequest::from_registered in AMF/NAS orchestration.
    pub async fn authorize(&mut self, input: SessionRequest) -> Result<AuthorizedPolicy, Error> {
        let r = self
            .post(
                SM_POLICIES,
                serde_json::to_value(input.context(&self.notification))
                    .map_err(|_| Error::InvalidInput)?,
            )
            .await?;
        if r.code != StatusCode::CREATED {
            return Err(Error::Http(r.code));
        }
        let reference = location(
            self.addr,
            r.location.as_deref().ok_or(Error::UnsafeLocation)?,
        )?;
        let d = if r.is_json {
            policy(&r.body, &input.dnn)
        } else {
            Err(Error::InvalidDecision)
        };
        let decision = match d {
            Ok(d) => d,
            Err(e) => {
                let _ = self.post(&format!("{reference}/delete"), json!({})).await;
                return Err(e);
            }
        };
        Ok(AuthorizedPolicy {
            key: input.key,
            dnn: input.dnn,
            slice: input.slice,
            serving_plmn: input.serving_plmn,
            reference,
            origin: self.addr,
            decision,
        })
    }
    /// Actual PCF Create precedes SMF tentative allocation. No resources on denial.
    /// On local allocation failure, attempt PCF delete; uncertainty remains explicit.
    pub async fn authorize_and_prepare(
        &mut self,
        manager: &mut Manager,
        input: SessionRequest,
    ) -> Result<(AuthorizedPolicy, Resources), Error> {
        let grant = self.authorize(input).await?;
        match grant.prepare(manager) {
            Ok(r) => Ok((grant, r)),
            Err(e) => {
                self.delete(grant).await?;
                Err(e)
            }
        }
    }
    /// Query current policy after trusted internal AF authorization/revocation.
    /// Full-state IMS removal is idempotent; no direct UE-supplied flow.
    pub async fn refresh(&mut self, grant: &mut AuthorizedPolicy) -> Result<PolicyDelta, Error> {
        self.update(
            grant,
            PolicyUpdate {
                rep_policy_ctrl_req_triggers: vec![],
                serving_network: None,
            },
        )
        .await
    }
    async fn update(
        &mut self,
        grant: &mut AuthorizedPolicy,
        input: PolicyUpdate,
    ) -> Result<PolicyDelta, Error> {
        if grant.origin != self.addr {
            return Err(Error::UnsafeLocation);
        }
        let next_plmn = input.serving_network.clone();
        let r = self
            .post(
                &format!("{}/update", grant.reference),
                serde_json::to_value(input).map_err(|_| Error::InvalidInput)?,
            )
            .await?;
        if r.code != StatusCode::OK {
            return Err(Error::Http(r.code));
        }
        if !r.is_json {
            return Err(Error::InvalidDecision);
        }
        let mut d = delta(&r.body, &grant.dnn)?;
        d.binding = Some(grant.binding());
        grant.decision = d.default;
        if let Some(plmn) = next_plmn {
            grant.serving_plmn = plmn;
        }
        Ok(d)
    }
    pub async fn update_roaming_delta(
        &mut self,
        grant: &mut AuthorizedPolicy,
        plmn: Plmn,
    ) -> Result<PolicyDelta, Error> {
        self.update(
            grant,
            PolicyUpdate {
                rep_policy_ctrl_req_triggers: vec!["PLMN_CH".into()],
                serving_network: Some(plmn),
            },
        )
        .await
    }
    /// Refresh the decision for a PLMN change; does not alter an already configured
    /// NAS/RAN or UPF path. Caller must enforce updated AMBR in those adapters.
    pub async fn update_roaming(
        &mut self,
        grant: &mut AuthorizedPolicy,
        plmn: Plmn,
    ) -> Result<DefaultPolicy, Error> {
        Ok(self.update_roaming_delta(grant, plmn).await?.default)
    }

    /// Consume the local grant only after an attempted remote Delete; caller is
    /// responsible for retry/reconciliation if the network result is uncertain.
    pub async fn delete(&mut self, grant: AuthorizedPolicy) -> Result<(), Error> {
        if grant.origin != self.addr {
            return Err(Error::UnsafeLocation);
        }
        let r = self
            .post(&format!("{}/delete", grant.reference), json!({}))
            .await?;
        if r.code != StatusCode::NO_CONTENT {
            return Err(Error::Http(r.code));
        }
        if !r.body.is_empty() {
            return Err(Error::InvalidDecision);
        }
        Ok(())
    }
    pub async fn release(
        &mut self,
        manager: &mut Manager,
        grant: AuthorizedPolicy,
    ) -> Result<(), Error> {
        let key = grant.key.clone();
        let result = self.delete(grant).await;
        manager.release(&key);
        result
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use icell_identity::Supi;
    use icell_pcf::{serve, PolicyEngine, Profile, SmfAuth};
    use std::{
        net::Ipv4Addr,
        sync::{Arc, Mutex},
    };
    use tokio::net::TcpListener;
    const TOKEN: &str = "synthetic_smf_policy_token_123456789";
    fn supi() -> Supi {
        Supi::from_imsi("001010000000001").unwrap()
    }
    fn slice() -> Slice {
        Slice {
            sst: 1,
            sd: Some([1, 2, 3]),
        }
    }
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
    fn profile(dnn: &str) -> Profile {
        Profile {
            supi: format!("imsi-{}", supi().imsi()),
            dnn: dnn.into(),
            slice: Snssai {
                sst: 1,
                sd: Some("010203".into()),
            },
            home: home(),
            visited: vec![visited()],
            ambr_ul: 2000000,
            ambr_dl: 10000000,
            roaming_ambr_ul: 1000000,
            roaming_ambr_dl: 2000000,
            ims: dnn == "ims",
            voice: dnn == "ims",
            voice_roaming: false,
        }
    }
    fn session(dnn: &str, psi: u8) -> SessionRequest {
        SessionRequest {
            key: SessionKey::new(supi(), psi).unwrap(),
            dnn: dnn.into(),
            slice: slice(),
            serving_plmn: home(),
        }
    }
    #[tokio::test]
    async fn actual_h2_pcf_authorizes_smf_default_qos_and_denies_bad_session() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let mut engine = PolicyEngine::new();
        engine.provision(profile("ims")).unwrap();
        engine.provision(profile("internet")).unwrap();
        let server = tokio::spawn(serve(
            l,
            Arc::new(Mutex::new(engine)),
            SmfAuth::new(TOKEN).unwrap(),
        ));
        let mut client = PcfClient::connect(addr, TOKEN, "127.0.0.1:8888".parse().unwrap())
            .await
            .unwrap();
        let mut manager = Manager::new(Ipv4Addr::new(10, 45, 0, 0), 28, 3).unwrap();
        let mut grant = client.authorize(session("ims", 1)).await.unwrap();
        assert_eq!(
            grant.decision(),
            DefaultPolicy {
                five_qi: 5,
                ambr_ul_bps: 2000000,
                ambr_dl_bps: 10000000
            }
        );
        let wrong = SessionKey::new(supi(), 2).unwrap();
        assert_eq!(
            grant.prepare_matching(&mut manager, &wrong, "ims", slice()),
            Err(Error::InvalidSession)
        );
        assert_eq!(
            grant.prepare_matching(&mut manager, grant.key(), "internet", slice()),
            Err(Error::InvalidSession)
        );
        let r = grant.prepare(&mut manager).unwrap();
        assert_eq!(r.default_five_qi, 5);
        assert_eq!(r.default_qfi, 1);
        assert!(manager.active_by_teid(r.upf_teid).is_none());
        let roamed = client.update_roaming(&mut grant, visited()).await.unwrap();
        assert_eq!(roamed.ambr_dl_bps, 2000000);
        assert_eq!(
            client
                .update_roaming(
                    &mut grant,
                    Plmn {
                        mcc: "999".into(),
                        mnc: "008".into()
                    }
                )
                .await,
            Err(Error::Http(StatusCode::FORBIDDEN))
        );
        assert_eq!(grant.decision(), roamed);
        let bad = session("unsubscribed", 2);
        assert!(matches!(
            client.authorize_and_prepare(&mut manager, bad).await,
            Err(Error::Http(StatusCode::FORBIDDEN))
        ));
        let (data, resources) = client
            .authorize_and_prepare(&mut manager, session("internet", 2))
            .await
            .unwrap();
        assert_eq!(resources.default_five_qi, 9);
        let reference = grant.reference().to_owned();
        client.release(&mut manager, grant).await.unwrap();
        assert!(manager
            .release(&SessionKey::new(supi(), 1).unwrap())
            .is_none());
        assert_eq!(
            client
                .post(&format!("{reference}/delete"), json!({}))
                .await
                .unwrap()
                .code,
            StatusCode::NOT_FOUND
        );
        client.release(&mut manager, data).await.unwrap();
        server.abort();
    }
    #[test]
    fn rejects_forged_policy_and_location() {
        let d = json!({"sessRules":{"session":{"sessRuleId":"session","authDefQos":{"5qi":1,"arp":{"priorityLevel":1}},"authSessAmbr":{"uplink":"1000 bps","downlink":"1000 bps"}}}});
        assert_eq!(
            policy(&serde_json::to_vec(&d).unwrap(), "ims"),
            Err(Error::InvalidDecision)
        );
        let addr = "127.0.0.1:7779".parse().unwrap();
        assert_eq!(
            location(
                addr,
                "http://192.0.2.1/npcf-smpolicycontrol/v1/sm-policies/x"
            ),
            Err(Error::UnsafeLocation)
        );
        assert!(location(addr, "/npcf-smpolicycontrol/v1/sm-policies/../x").is_err());
        let a = Controller::default();
        assert!(matches!(
            SessionRequest::from_registered(&a, 1, "ims", slice(), home()),
            Err(Error::NotRegistered)
        ));
    }
}
