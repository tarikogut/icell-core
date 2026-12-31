//! Isolated home-routed inter-SMF control subset; no SEPP relay, NAS or live UE.
#![forbid(unsafe_code)]
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, header, service::service_fn, Method, Request as HttpRequest, Response,
    StatusCode,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use icell_roaming_policy::{Breakout, Direction, Plmn, Registry, Request, Service};
use serde::{Deserialize, Serialize};
use std::{
    convert::Infallible,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpListener, time::timeout};
pub const COLLECTION: &str = "/nsmf-pdusession/v1/pdu-sessions";
const MAX_BODY: usize = 8192;
const LIMIT: Duration = Duration::from_secs(3);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Denied,
    State,
    Transport,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub session_id: u64,
    pub ue_ipv4: Ipv4Addr,
    pub data_peer_ipv4: Ipv4Addr,
    pub visited: SocketAddrV4,
    pub home: SocketAddrV4,
    pub uplink_teid: u32,
    pub downlink_teid: u32,
    pub qfi: u8,
}
fn tunnel(addr: SocketAddrV4, teid: u32) -> TunnelInfo {
    TunnelInfo {
        ipv4_addr: *addr.ip(),
        gtp_teid: format!("{teid:08x}"),
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TunnelInfo {
    pub ipv4_addr: Ipv4Addr,
    pub gtp_teid: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WirePlmn {
    pub mcc: String,
    pub mnc: String,
}
impl From<&Plmn> for WirePlmn {
    fn from(p: &Plmn) -> Self {
        Self {
            mcc: p.mcc().into(),
            mnc: p.mnc().into(),
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snssai {
    pub sst: u8,
    pub sd: String,
}
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateData {
    pub supi: String,
    pub pdu_session_id: u8,
    pub dnn: String,
    #[serde(rename = "sNssai")]
    pub snssai: Snssai,
    pub vsmf_id: String,
    pub serving_network: WirePlmn,
    pub vsmf_pdu_session_uri: String,
    pub vcn_tunnel_info: TunnelInfo,
    pub an_type: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ambr {
    pub uplink: String,
    pub downlink: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QosFlow {
    pub qfi: u8,
    pub qos_rules: String,
    pub default_qos_rule_ind: bool,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreatedData {
    pub pdu_session_type: String,
    pub ssc_mode: String,
    pub hcn_tunnel_info: TunnelInfo,
    pub session_ambr: Ambr,
    pub qos_flows_setup_list: Vec<QosFlow>,
    pub h_smf_instance_id: String,
    pub ue_ipv4_address: Ipv4Addr,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateData {
    pub request_indication: String,
    pub vcn_tunnel_info: TunnelInfo,
}
/// Verified, externally provisioned session and local topology. Only one
/// such context per test instance; the HTTP body cannot modify any field.
pub struct Provision {
    pub tenant: String,
    pub home_plmn: Plmn,
    pub visited_plmn: Plmn,
    pub realm: String,
    pub supi: String,
    pub pdu_session_id: u8,
    pub dnn: String,
    pub snssai: Snssai,
    pub vsmf_id: String,
    pub hsmf_id: String,
    pub callback_uri: String,
    pub ambr: Ambr,
    /// NAS QoS rule value bytes from authorized profile; not interpreted here.
    pub qos_rules: Vec<u8>,
    pub binding: Binding,
}
fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn dnn(s: &str, home: &Plmn) -> bool {
    let suffix = format!(".mnc{:0>3}.mcc{}.gprs", home.mnc(), home.mcc());
    s.ends_with(&suffix)
        && s.len() <= 100
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn valid_ambr(v: &str) -> bool {
    v.split_once(' ').is_some_and(|(n, u)| {
        n.len() <= 10
            && n.parse::<u32>().is_ok_and(|x| x > 0)
            && matches!(u, "bps" | "Kbps" | "Mbps" | "Gbps")
    })
}
impl Provision {
    pub fn validate(&self, registry: &Registry) -> Result<(), Error> {
        let allowed = registry
            .authorize(&Request {
                tenant: &self.tenant,
                direction: Direction::Outbound,
                home: self.home_plmn.clone(),
                visited: self.visited_plmn.clone(),
                partner_realm: &self.realm,
                service: Service::N9,
            })
            .map_err(|_| Error::Denied)?;
        if allowed.breakout != Breakout::HomeRouted {
            return Err(Error::Denied);
        }
        let b = self.binding;
        let supi_digits = self.supi.strip_prefix("imsi-").ok_or(Error::Invalid)?;
        let prefix = format!("{}{}", self.home_plmn.mcc(), self.home_plmn.mnc());
        if !(6..=15).contains(&supi_digits.len())
            || !supi_digits.bytes().all(|b| b.is_ascii_digit())
            || !supi_digits.starts_with(&prefix)
            || !matches!(self.home_plmn.mcc(), "001" | "999")
            || !matches!(self.visited_plmn.mcc(), "001" | "999")
            || !(1..=15).contains(&self.pdu_session_id)
            || !dnn(&self.dnn, &self.home_plmn)
            || self.snssai.sst == 0
            || self.snssai.sd.len() != 6
            || !self.snssai.sd.bytes().all(|b| b.is_ascii_hexdigit())
            || !uuid(&self.vsmf_id)
            || !uuid(&self.hsmf_id)
            || self.callback_uri.len() > 200
            || !self.callback_uri.starts_with("http://127.0.0.1:")
            || !valid_ambr(&self.ambr.uplink)
            || !valid_ambr(&self.ambr.downlink)
            || self.qos_rules.is_empty()
            || self.qos_rules.len() > 512
            || b.session_id == 0
            || b.uplink_teid == 0
            || b.downlink_teid == 0
            || !(1..=63).contains(&b.qfi)
            || !b.home.ip().is_loopback()
            || !b.visited.ip().is_loopback()
            || b.home.port() == 0
            || b.visited.port() == 0
            || b.home == b.visited
            || b.ue_ipv4 == b.data_peer_ipv4
            || !b.ue_ipv4.is_private()
            || !b.data_peer_ipv4.is_private()
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn create_data(&self) -> CreateData {
        CreateData {
            supi: self.supi.clone(),
            pdu_session_id: self.pdu_session_id,
            dnn: self.dnn.clone(),
            snssai: self.snssai.clone(),
            vsmf_id: self.vsmf_id.clone(),
            serving_network: (&self.visited_plmn).into(),
            vsmf_pdu_session_uri: self.callback_uri.clone(),
            vcn_tunnel_info: tunnel(self.binding.visited, self.binding.downlink_teid),
            an_type: "3GPP_ACCESS".into(),
        }
    }
    fn response(&self) -> CreatedData {
        CreatedData {
            pdu_session_type: "IPV4".into(),
            ssc_mode: "1".into(),
            hcn_tunnel_info: tunnel(self.binding.home, self.binding.uplink_teid),
            session_ambr: self.ambr.clone(),
            qos_flows_setup_list: vec![QosFlow {
                qfi: self.binding.qfi,
                qos_rules: STANDARD.encode(&self.qos_rules),
                default_qos_rule_ind: true,
            }],
            h_smf_instance_id: self.hsmf_id.clone(),
            ue_ipv4_address: self.binding.ue_ipv4,
        }
    }
    pub fn modify_data(&self) -> UpdateData {
        UpdateData {
            request_indication: "NW_REQ_PDU_SES_MOD".into(),
            vcn_tunnel_info: tunnel(self.binding.visited, self.binding.downlink_teid),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Idle,
    Created,
    UpfsReady,
    Active,
    Released,
}
pub struct HomeSmf {
    profile: Provision,
    state: State,
}
impl HomeSmf {
    pub fn new(registry: &Registry, profile: Provision) -> Result<Self, Error> {
        profile.validate(registry)?;
        Ok(Self {
            profile,
            state: State::Idle,
        })
    }
    pub fn create(&mut self, body: &CreateData) -> Result<CreatedData, Error> {
        if *body != self.profile.create_data() {
            return Err(Error::Denied);
        }
        if self.state != State::Idle {
            return Err(Error::State);
        }
        self.state = State::Created;
        Ok(self.profile.response())
    }
    /// Trusted local PFCP/UPF integration supplies the exact successfully
    /// provisioned binding. Never callable from the SBI request.
    pub fn confirm_upfs(&mut self, verified: Binding) -> Result<(), Error> {
        if verified != self.profile.binding {
            return Err(Error::Denied);
        }
        if self.state != State::Created {
            return Err(Error::State);
        }
        self.state = State::UpfsReady;
        Ok(())
    }
    pub fn modify(&mut self, body: &UpdateData) -> Result<(), Error> {
        if *body != self.profile.modify_data() {
            return Err(Error::Denied);
        }
        if self.state != State::UpfsReady {
            return Err(Error::State);
        }
        self.state = State::Active;
        Ok(())
    }
    pub fn active_binding(&self) -> Option<Binding> {
        (self.state == State::Active).then_some(self.profile.binding)
    }
    pub fn release(&mut self) -> Result<(), Error> {
        if !matches!(
            self.state,
            State::Created | State::UpfsReady | State::Active
        ) {
            return Err(Error::State);
        }
        self.state = State::Released;
        Ok(())
    }
    pub fn reference(&self) -> String {
        format!("lab-{}", self.profile.binding.session_id)
    }
}

fn response(status: StatusCode, body: Vec<u8>, location: Option<String>) -> Response<Full<Bytes>> {
    let mut b = Response::builder().status(status);
    if !body.is_empty() {
        b = b.header(
            header::CONTENT_TYPE,
            if status.is_success() {
                "application/json"
            } else {
                "application/problem+json"
            },
        );
    }
    if let Some(v) = location {
        b = b.header(header::LOCATION, v);
    }
    b.body(Full::new(Bytes::from(body)))
        .expect("static validated response")
}
fn bad(status: StatusCode) -> Response<Full<Bytes>> {
    response(
        status,
        serde_json::to_vec(
            &serde_json::json!({"status":status.as_u16(),"title":"lab request rejected"}),
        )
        .unwrap(),
        None,
    )
}
fn err(e: Error) -> Response<Full<Bytes>> {
    bad(match e {
        Error::Invalid => StatusCode::BAD_REQUEST,
        Error::Denied => StatusCode::FORBIDDEN,
        Error::State => StatusCode::CONFLICT,
        Error::Transport => StatusCode::INTERNAL_SERVER_ERROR,
    })
}
async fn handle(
    req: HttpRequest<Incoming>,
    state: Arc<Mutex<HomeSmf>>,
    base: String,
) -> Response<Full<Bytes>> {
    if req.method() != Method::POST || req.uri().query().is_some() {
        return bad(StatusCode::BAD_REQUEST);
    }
    let path = req.uri().path().to_owned();
    let json = req
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes() == b"application/json");
    let Ok(Ok(body)) = timeout(LIMIT, Limited::new(req.into_body(), MAX_BODY).collect()).await
    else {
        return bad(StatusCode::PAYLOAD_TOO_LARGE);
    };
    let body = body.to_bytes();
    let Ok(mut s) = state.lock() else {
        return err(Error::Transport);
    };
    let resource = format!("{COLLECTION}/{}", s.reference());
    if path == COLLECTION {
        if !json {
            return bad(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let Ok(v) = serde_json::from_slice::<CreateData>(&body) else {
            return err(Error::Invalid);
        };
        match s.create(&v) {
            Ok(v) => response(
                StatusCode::CREATED,
                serde_json::to_vec(&v).unwrap(),
                Some(format!("{base}{resource}")),
            ),
            Err(e) => err(e),
        }
    } else if path == format!("{resource}/modify") {
        if !json {
            return bad(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let Ok(v) = serde_json::from_slice::<UpdateData>(&body) else {
            return err(Error::Invalid);
        };
        match s.modify(&v) {
            Ok(()) => response(StatusCode::NO_CONTENT, vec![], None),
            Err(e) => err(e),
        }
    } else if path == format!("{resource}/release") {
        // ReleaseData is conditional; supported bodyless request only.
        if !body.is_empty() {
            return err(Error::Invalid);
        }
        match s.release() {
            Ok(()) => response(StatusCode::NO_CONTENT, vec![], None),
            Err(e) => err(e),
        }
    } else {
        bad(StatusCode::NOT_FOUND)
    }
}
/// Isolated local H2 server on one trusted preconfigured V-SMF session context.
/// No TLS/authentication here: listener must remain inside trusted local lab.
pub async fn serve(listener: TcpListener, state: Arc<Mutex<HomeSmf>>) -> Result<(), Error> {
    let addr = listener.local_addr().map_err(|_| Error::Transport)?;
    if !addr.ip().is_loopback() {
        return Err(Error::Denied);
    }
    let base = format!("http://{addr}");
    let slots = Arc::new(tokio::sync::Semaphore::new(4));
    loop {
        let (stream, remote) = listener.accept().await.map_err(|_| Error::Transport)?;
        if !remote.ip().is_loopback() {
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let (state, base) = (state.clone(), base.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let mut h = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
            h.max_concurrent_streams(4).max_header_list_size(8192);
            let _ = timeout(
                LIMIT * 4,
                h.serve_connection(
                    TokioIo::new(stream),
                    service_fn(move |r| {
                        let (s, b) = (state.clone(), base.clone());
                        async move { Ok::<_, Infallible>(handle(r, s, b).await) }
                    }),
                ),
            )
            .await;
        });
    }
}

/// Explicit local visiting-SMF HTTP/2 connection. A production implementation
/// would require authenticated SBI/SEPP transport, not this loopback channel.
pub struct VisitingClient {
    addr: std::net::SocketAddr,
    sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for VisitingClient {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl VisitingClient {
    pub async fn connect(
        addr: std::net::SocketAddr,
        registry: &Registry,
        request: &Request<'_>,
    ) -> Result<Self, Error> {
        if request.direction != Direction::Inbound
            || request.service != Service::N9
            || registry
                .authorize(request)
                .map_err(|_| Error::Denied)?
                .breakout
                != Breakout::HomeRouted
            || !addr.ip().is_loopback()
        {
            return Err(Error::Denied);
        }
        let stream = timeout(LIMIT, tokio::net::TcpStream::connect(addr))
            .await
            .map_err(|_| Error::Transport)?
            .map_err(|_| Error::Transport)?;
        let (sender, conn) = timeout(
            LIMIT,
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)),
        )
        .await
        .map_err(|_| Error::Transport)?
        .map_err(|_| Error::Transport)?;
        let task = tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(Self { addr, sender, task })
    }
    pub async fn post(
        &mut self,
        path: &str,
        body: Vec<u8>,
    ) -> Result<(StatusCode, Option<String>, Vec<u8>), Error> {
        if path != COLLECTION && !path.starts_with(&format!("{COLLECTION}/")) {
            return Err(Error::Invalid);
        }
        if body.len() > MAX_BODY {
            return Err(Error::Invalid);
        }
        let req = HttpRequest::post(format!("http://{}{path}", self.addr))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| Error::Invalid)?;
        let res = timeout(LIMIT, self.sender.send_request(req))
            .await
            .map_err(|_| Error::Transport)?
            .map_err(|_| Error::Transport)?;
        let status = res.status();
        let location = res
            .headers()
            .get(header::LOCATION)
            .map(|v| v.to_str().map(str::to_owned).map_err(|_| Error::Transport))
            .transpose()?;
        let body = timeout(LIMIT, Limited::new(res.into_body(), MAX_BODY).collect())
            .await
            .map_err(|_| Error::Transport)?
            .map_err(|_| Error::Transport)?
            .to_bytes();
        Ok((status, location, body.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Registry {
        Registry::from_json(r#"{
            "tenants":[{"id":"home","local_plmns":[{"mcc":"001","mnc":"01"}]},{"id":"visited","local_plmns":[{"mcc":"999","mnc":"001"}]}],
            "partners":[{"realm":"home.lab.invalid","plmns":[{"mcc":"001","mnc":"01"}]},{"realm":"visited.lab.invalid","plmns":[{"mcc":"999","mnc":"001"}]}],
            "agreements":[
                {"tenant":"home","direction":"outbound","home":{"mcc":"001","mnc":"01"},"visited":{"mcc":"999","mnc":"001"},"partner_realm":"visited.lab.invalid","services":["N9"],"breakout":"home_routed"},
                {"tenant":"visited","direction":"inbound","home":{"mcc":"001","mnc":"01"},"visited":{"mcc":"999","mnc":"001"},"partner_realm":"home.lab.invalid","services":["N9"],"breakout":"home_routed"}
            ]
        }"#).unwrap()
    }
    fn profile() -> Provision {
        Provision {
            tenant: "home".into(),
            home_plmn: Plmn::new("001", "01").unwrap(),
            visited_plmn: Plmn::new("999", "001").unwrap(),
            realm: "visited.lab.invalid".into(),
            supi: "imsi-001010000000001".into(),
            pdu_session_id: 1,
            dnn: "internet.mnc001.mcc001.gprs".into(),
            snssai: Snssai {
                sst: 1,
                sd: "010203".into(),
            },
            vsmf_id: "12345678-1234-1234-1234-123456789abc".into(),
            hsmf_id: "12345678-1234-1234-1234-123456789def".into(),
            callback_uri: "http://127.0.0.1:8081/nsmf-pdusession/v1/pdu-sessions/visited-77".into(),
            ambr: Ambr {
                uplink: "100 Mbps".into(),
                downlink: "100 Mbps".into(),
            },
            qos_rules: vec![1, 0, 6, 0x31, 0x30, 1, 1, 255, 9],
            binding: Binding {
                session_id: 77,
                ue_ipv4: Ipv4Addr::new(10, 0, 0, 1),
                data_peer_ipv4: Ipv4Addr::new(10, 1, 0, 1),
                visited: "127.0.0.1:33001".parse().unwrap(),
                home: "127.0.0.1:33002".parse().unwrap(),
                uplink_teid: 0x10203040,
                downlink_teid: 0x50607080,
                qfi: 9,
            },
        }
    }
    fn visited_req(p: &Provision) -> Request<'_> {
        Request {
            tenant: "visited",
            direction: Direction::Inbound,
            home: p.home_plmn.clone(),
            visited: p.visited_plmn.clone(),
            partner_realm: "home.lab.invalid",
            service: Service::N9,
        }
    }
    #[tokio::test]
    async fn h2_lifecycle_requires_exact_context_and_trusted_upfs() {
        let r = policy();
        let p = profile();
        let q = profile();
        let create = p.create_data();
        let update = p.modify_data();
        let binding = p.binding;
        let state = Arc::new(Mutex::new(HomeSmf::new(&r, p).unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut req = visited_req(&q);
        req.tenant = "unknown";
        assert!(matches!(
            VisitingClient::connect(addr, &r, &req).await,
            Err(Error::Denied)
        ));
        assert!(timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err());
        let server = tokio::spawn(serve(listener, state.clone()));
        let mut client = VisitingClient::connect(addr, &r, &visited_req(&q))
            .await
            .unwrap();
        let mut wrong = create.clone();
        wrong.dnn = "wrong.mnc001.mcc001.gprs".into();
        let (status, _, _) = client
            .post(COLLECTION, serde_json::to_vec(&wrong).unwrap())
            .await
            .unwrap();
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, location, body) = client
            .post(COLLECTION, serde_json::to_vec(&create).unwrap())
            .await
            .unwrap();
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            location.unwrap(),
            format!("http://{addr}{COLLECTION}/lab-77")
        );
        let decoded: CreatedData = serde_json::from_slice(&body).unwrap();
        assert_eq!(decoded.hcn_tunnel_info.gtp_teid, "10203040");
        assert_eq!(decoded, q.response());
        assert!(state.lock().unwrap().active_binding().is_none());
        let path = format!("{COLLECTION}/lab-77/modify");
        let (status, _, _) = client
            .post(&path, serde_json::to_vec(&update).unwrap())
            .await
            .unwrap();
        assert_eq!(status, StatusCode::CONFLICT);
        let mut wrong = binding;
        wrong.uplink_teid = 1;
        assert_eq!(
            state.lock().unwrap().confirm_upfs(wrong),
            Err(Error::Denied)
        );
        state.lock().unwrap().confirm_upfs(binding).unwrap();
        let mut wrong = update.clone();
        wrong.vcn_tunnel_info.gtp_teid = "00000001".into();
        assert_eq!(
            client
                .post(&path, serde_json::to_vec(&wrong).unwrap())
                .await
                .unwrap()
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .post(&path, serde_json::to_vec(&update).unwrap())
                .await
                .unwrap()
                .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(state.lock().unwrap().active_binding(), Some(binding));
        assert_eq!(
            client
                .post(&format!("{COLLECTION}/lab-77/release"), vec![])
                .await
                .unwrap()
                .0,
            StatusCode::NO_CONTENT
        );
        assert!(state.lock().unwrap().active_binding().is_none());
        assert_eq!(
            client
                .post(&path, serde_json::to_vec(&update).unwrap())
                .await
                .unwrap()
                .0,
            StatusCode::CONFLICT
        );
        server.abort();
        let _ = server.await;
    }
    #[test]
    fn policy_and_provisioning_denied() {
        let r = policy();
        let mut p = profile();
        p.tenant = "wrong".into();
        assert!(matches!(HomeSmf::new(&r, p), Err(Error::Denied)));
        let mut q = profile();
        q.binding.home = "192.0.2.1:1234".parse().unwrap();
        assert!(matches!(HomeSmf::new(&r, q), Err(Error::Invalid)));
    }
}
