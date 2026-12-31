//! HTTP/2 prior-knowledge, loopback-only NRF lab subset. No TLS or subscriber data.
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, header, server::conn::http2, service::service_fn, Method, Request, Response,
    StatusCode,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use icell_nrf::{Error, InstanceId, NfType, Profile, Registry, Service, ServiceName, Status};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};

const MANAGEMENT: &str = "/nnrf-nfm/v1/nf-instances/";
const DISCOVERY: &str = "/nnrf-disc/v1/nf-instances";
const MAX_BODY: usize = 16 * 1024;
const MAX_PROFILES: usize = 64;
const INTERVAL: u64 = 30;
const GRACE: u64 = 5;
type Reply = Response<Full<Bytes>>;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum WireType {
    Amf,
    Smf,
    Upf,
    Ausf,
    Udm,
    Udr,
    Pcf,
    Nrf,
    Nssf,
    Nef,
    Bsf,
    Smsf,
    Scp,
    Sepp,
}
impl From<WireType> for NfType {
    fn from(x: WireType) -> Self {
        match x {
            WireType::Amf => Self::Amf,
            WireType::Smf => Self::Smf,
            WireType::Upf => Self::Upf,
            WireType::Ausf => Self::Ausf,
            WireType::Udm => Self::Udm,
            WireType::Udr => Self::Udr,
            WireType::Pcf => Self::Pcf,
            WireType::Nrf => Self::Nrf,
            WireType::Nssf => Self::Nssf,
            WireType::Nef => Self::Nef,
            WireType::Bsf => Self::Bsf,
            WireType::Smsf => Self::Smsf,
            WireType::Scp => Self::Scp,
            WireType::Sepp => Self::Sepp,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum WireStatus {
    Registered,
    Suspended,
    Undiscoverable,
}
impl From<WireStatus> for Status {
    fn from(x: WireStatus) -> Self {
        match x {
            WireStatus::Registered => Self::Registered,
            WireStatus::Suspended => Self::Suspended,
            WireStatus::Undiscoverable => Self::Undiscoverable,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Version {
    api_version_in_uri: String,
    api_full_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireService {
    service_instance_id: String,
    service_name: String,
    versions: Vec<Version>,
    scheme: String,
    nf_service_status: WireStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireProfile {
    nf_instance_id: String,
    nf_type: WireType,
    nf_status: WireStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    heart_beat_timer: Option<u64>,
    #[serde(
        rename = "ipv4Addresses",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    ipv4_addresses: Vec<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    nf_services: Vec<WireService>,
}
impl WireProfile {
    fn to_profile(&self) -> Result<Profile, Error> {
        let id = InstanceId::parse(&self.nf_instance_id)?;
        if self.nf_services.len() > 32
            || self.ipv4_addresses.len() > 4
            || self.ipv4_addresses.iter().any(|ip| !ip.is_loopback())
        {
            return Err(Error::InvalidProfile);
        }
        let mut service_ids = BTreeSet::new();
        let mut services = Vec::new();
        for svc in &self.nf_services {
            if svc.service_instance_id.is_empty()
                || svc.service_instance_id.len() > 64
                || !svc
                    .service_instance_id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                || !service_ids.insert(&svc.service_instance_id)
                || svc.scheme != "http"
                || svc.versions.is_empty()
                || svc.versions.len() > 8
                || svc.versions.iter().any(|v| !version_valid(v))
            {
                return Err(Error::InvalidProfile);
            }
            services.push(Service {
                name: ServiceName::parse(&svc.service_name)?,
                status: svc.nf_service_status.into(),
            });
        }
        Ok(Profile {
            id,
            nf_type: self.nf_type.into(),
            status: self.nf_status.into(),
            services,
        })
    }
}
fn version_valid(v: &Version) -> bool {
    let major = v.api_version_in_uri.strip_prefix('v').unwrap_or("");
    let parts: Vec<_> = v.api_full_version.split('.').collect();
    !major.is_empty()
        && major.len() <= 3
        && major.bytes().all(|c| c.is_ascii_digit())
        && parts.len() == 3
        && parts[0] == major
        && parts
            .iter()
            .all(|s| !s.is_empty() && s.len() <= 3 && s.bytes().all(|c| c.is_ascii_digit()))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Patch {
    op: String,
    path: String,
    value: WireStatus,
}

struct State {
    registry: Registry,
    profiles: BTreeMap<InstanceId, WireProfile>,
    start: Instant,
}
impl State {
    fn new() -> Self {
        Self {
            registry: Registry::new(MAX_PROFILES, INTERVAL, GRACE)
                .expect("valid static configuration"),
            profiles: BTreeMap::new(),
            start: Instant::now(),
        }
    }
    fn seconds(&self) -> u64 {
        self.start.elapsed().as_secs()
    }
}
type Shared = Arc<Mutex<State>>;

fn response(code: StatusCode, content: Bytes, media: Option<&str>) -> Reply {
    let mut builder = Response::builder().status(code);
    if let Some(media) = media {
        builder = builder.header(header::CONTENT_TYPE, media);
    }
    builder
        .body(Full::new(content))
        .expect("static HTTP headers")
}
fn json<T: Serialize>(code: StatusCode, data: &T) -> Reply {
    match serde_json::to_vec(data) {
        Ok(body) => response(code, Bytes::from(body), Some("application/json")),
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, "serialization failed"),
    }
}
fn problem(code: StatusCode, detail: &str) -> Reply {
    response(
        code,
        Bytes::from(serde_json::json!({"status": code.as_u16(), "detail": detail}).to_string()),
        Some("application/problem+json"),
    )
}
fn empty() -> Reply {
    response(StatusCode::NO_CONTENT, Bytes::new(), None)
}
fn invalid(detail: &str) -> Reply {
    problem(StatusCode::BAD_REQUEST, detail)
}
fn registry_error(error: Error) -> Reply {
    match error {
        Error::NotFound => problem(StatusCode::NOT_FOUND, "NF not registered"),
        Error::Capacity => problem(StatusCode::SERVICE_UNAVAILABLE, "registry capacity reached"),
        Error::DuplicateInstance => problem(StatusCode::CONFLICT, "duplicate instance"),
        Error::TimeOverflow | Error::TimeReversed => {
            problem(StatusCode::INTERNAL_SERVER_ERROR, "invalid registry clock")
        }
        _ => invalid("invalid NF profile or operation"),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SearchResult {
    validity_period: u64,
    nf_instances: Vec<WireProfile>,
}

fn query(raw: Option<&str>) -> Result<(NfType, Vec<ServiceName>), ()> {
    let raw = raw.ok_or(())?;
    if raw.len() > 2048 {
        return Err(());
    }
    let pairs: Vec<(String, String)> = serde_urlencoded::from_str(raw).map_err(|_| ())?;
    let mut params = BTreeMap::new();
    for (k, v) in pairs {
        if !["target-nf-type", "requester-nf-type", "service-names"].contains(&k.as_str())
            || params.insert(k, v).is_some()
        {
            return Err(());
        }
    }
    let kind = |key: &str| -> Result<NfType, ()> {
        let value = params.get(key).ok_or(())?;
        serde_json::from_value::<WireType>(serde_json::Value::String(value.clone()))
            .map(NfType::from)
            .map_err(|_| ())
    };
    let target = kind("target-nf-type")?;
    let _requester = kind("requester-nf-type")?; // Syntax only, no authorization.
    let names = match params.get("service-names") {
        None => Vec::new(),
        Some(v) => v
            .split(',')
            .map(|s| ServiceName::parse(s).map_err(|_| ()))
            .collect::<Result<Vec<_>, _>>()?,
    };
    if names.len() > 32 {
        return Err(());
    }
    Ok((target, names))
}

fn route(
    state: &mut State,
    method: Method,
    path: &str,
    raw_query: Option<&str>,
    media: Option<&str>,
    body: Bytes,
) -> Reply {
    let now = state.seconds();
    if path == DISCOVERY && method == Method::GET {
        if !body.is_empty() {
            return invalid("unexpected request body");
        }
        let Ok((target, names)) = query(raw_query) else {
            return invalid("unsupported or malformed discovery query");
        };
        let matches = match state.registry.discover(target, &names, now) {
            Ok(p) => p,
            Err(e) => return registry_error(e),
        };
        let mut nf_instances = Vec::new();
        for p in matches {
            if let Some(stored) = state.profiles.get(&p.id) {
                let mut wire = stored.clone();
                wire.nf_services.retain(|svc| {
                    p.services
                        .iter()
                        .any(|s| s.name.as_str() == svc.service_name)
                });
                nf_instances.push(wire);
            }
        }
        return json(
            StatusCode::OK,
            &SearchResult {
                validity_period: 0,
                nf_instances,
            },
        );
    }
    let Some(path_id) = path.strip_prefix(MANAGEMENT) else {
        return problem(StatusCode::NOT_FOUND, "unknown URI");
    };
    let Ok(id) = InstanceId::parse(path_id) else {
        return invalid("invalid NF instance UUID");
    };
    if raw_query.is_some() {
        return invalid("unsupported management query");
    }
    match method {
        Method::PUT => {
            if media != Some("application/json") {
                return problem(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "expected application/json",
                );
            }
            let Ok(mut wire) = serde_json::from_slice::<WireProfile>(&body) else {
                return invalid("malformed or unsupported NFProfile");
            };
            let p = match wire.to_profile() {
                Ok(p) => p,
                Err(e) => return registry_error(e),
            };
            if p.id != id {
                return invalid("URI and body NF instance IDs differ");
            }
            wire.nf_instance_id = wire.nf_instance_id.to_ascii_lowercase();
            wire.heart_beat_timer = Some(INTERVAL);
            let exists = state.profiles.contains_key(&id);
            let result = if exists {
                state.registry.update(p, now)
            } else {
                state.registry.register(p, now)
            };
            if let Err(e) = result {
                return registry_error(e);
            }
            state.profiles.insert(id, wire.clone());
            let mut reply = json(
                if exists {
                    StatusCode::OK
                } else {
                    StatusCode::CREATED
                },
                &wire,
            );
            if !exists {
                let path = format!("{MANAGEMENT}{}", wire.nf_instance_id);
                if let Ok(value) = header::HeaderValue::from_str(&path) {
                    reply.headers_mut().insert(header::LOCATION, value);
                }
            }
            reply
        }
        Method::PATCH => {
            if media != Some("application/json-patch+json") {
                return problem(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "expected application/json-patch+json",
                );
            }
            let Ok(patches) = serde_json::from_slice::<Vec<Patch>>(&body) else {
                return invalid("malformed heartbeat patch");
            };
            let [patch] = patches.as_slice() else {
                return invalid("only a single status replacement is supported");
            };
            if patch.op != "replace" || patch.path != "/nfStatus" {
                return invalid("only nfStatus replacement is supported");
            }
            if let Err(e) = state.registry.heartbeat(id, patch.value.into(), now) {
                return registry_error(e);
            }
            if let Some(wire) = state.profiles.get_mut(&id) {
                wire.nf_status = patch.value;
            }
            empty()
        }
        Method::DELETE => {
            if !body.is_empty() {
                return invalid("unexpected request body");
            }
            if let Err(e) = state.registry.deregister(id, now) {
                return registry_error(e);
            }
            state.profiles.remove(&id);
            empty()
        }
        _ => problem(
            StatusCode::METHOD_NOT_ALLOWED,
            "unsupported management method",
        ),
    }
}

async fn request(state: Shared, req: Request<Incoming>) -> Result<Reply, Infallible> {
    if req.uri().path().len() > 512 || req.uri().query().is_some_and(|q| q.len() > 2048) {
        return Ok(problem(
            StatusCode::URI_TOO_LONG,
            "URI exceeds laboratory bound",
        ));
    }
    let (parts, body) = req.into_parts();
    let media = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(';').next().unwrap_or("").trim());
    let body = match timeout(
        Duration::from_secs(3),
        Limited::new(body, MAX_BODY).collect(),
    )
    .await
    {
        Ok(Ok(b)) => b.to_bytes(),
        Ok(Err(_)) => {
            return Ok(problem(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body limit exceeded or unreadable",
            ))
        }
        Err(_) => return Ok(problem(StatusCode::REQUEST_TIMEOUT, "request body timeout")),
    };
    let reply = match state.lock() {
        Ok(mut guard) => route(
            &mut guard,
            parts.method,
            parts.uri.path(),
            parts.uri.query(),
            media,
            body,
        ),
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, "registry unavailable"),
    };
    Ok(reply)
}

/// Only accepts an already-bound loopback listener. Limits to 16 live connections,
/// 8 concurrent HTTP/2 streams each and 60 seconds per connection.
pub async fn serve(listener: TcpListener) -> std::io::Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "NRF lab requires loopback",
        ));
    }
    let shared = Arc::new(Mutex::new(State::new()));
    let permits = Arc::new(Semaphore::new(16));
    loop {
        let (stream, peer) = listener.accept().await?;
        if !peer.ip().is_loopback() {
            continue;
        }
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let state = shared.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut builder = http2::Builder::new(TokioExecutor::new());
            builder.max_concurrent_streams(8).max_header_list_size(8192);
            let connection = builder.serve_connection(
                TokioIo::new(stream),
                service_fn(move |req| request(state.clone(), req)),
            );
            let _ = timeout(Duration::from_secs(60), connection).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::client::conn::http2;
    use tokio::net::TcpStream;
    const INSTANCE: &str = "00000000-0000-4000-8000-000000000001";
    fn profile() -> serde_json::Value {
        serde_json::json!({"nfInstanceId": INSTANCE, "nfType":"SMF", "nfStatus":"REGISTERED", "ipv4Addresses":["127.0.0.1"], "nfServices":[{"serviceInstanceId":"smf1","serviceName":"nsmf-pdusession","versions":[{"apiVersionInUri":"v1","apiFullVersion":"1.0.0"}],"scheme":"http","nfServiceStatus":"REGISTERED"}]})
    }
    async fn send(
        sender: &mut http2::SendRequest<Full<Bytes>>,
        method: Method,
        uri: &str,
        media: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Bytes) {
        let req = Request::builder()
            .method(method)
            .uri(format!("http://localhost{uri}"))
            .header(header::CONTENT_TYPE, media)
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let res = timeout(Duration::from_secs(4), sender.send_request(req))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(res.version(), hyper::Version::HTTP_2);
        let status = res.status();
        (status, res.into_body().collect().await.unwrap().to_bytes())
    }

    #[tokio::test]
    async fn real_loopback_h2_lifecycle_and_invalid_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener));
        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        let client = tokio::spawn(connection);
        let uri = format!("{MANAGEMENT}{INSTANCE}");
        let payload = serde_json::to_vec(&profile()).unwrap();
        let (code, body) = send(
            &mut sender,
            Method::PUT,
            &uri,
            "application/json",
            payload.clone(),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["heartBeatTimer"],
            INTERVAL
        );
        assert_eq!(
            send(
                &mut sender,
                Method::PUT,
                &uri,
                "application/json",
                payload.clone()
            )
            .await
            .0,
            StatusCode::OK
        );

        let query = format!(
            "{DISCOVERY}?target-nf-type=SMF&requester-nf-type=AMF&service-names=nsmf-pdusession"
        );
        let (code, body) = send(
            &mut sender,
            Method::GET,
            &query,
            "application/json",
            Vec::new(),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["nfInstances"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let unavailable =
            br#"[{"op":"replace","path":"/nfStatus","value":"UNDISCOVERABLE"}]"#.to_vec();
        assert_eq!(
            send(
                &mut sender,
                Method::PATCH,
                &uri,
                "application/json-patch+json",
                unavailable
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        let (_, body) = send(
            &mut sender,
            Method::GET,
            &query,
            "application/json",
            Vec::new(),
        )
        .await;
        assert!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["nfInstances"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let registered = br#"[{"op":"replace","path":"/nfStatus","value":"REGISTERED"}]"#.to_vec();
        assert_eq!(
            send(
                &mut sender,
                Method::PATCH,
                &uri,
                "application/json-patch+json",
                registered
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );

        assert_eq!(
            send(
                &mut sender,
                Method::PUT,
                &uri,
                "text/plain",
                payload.clone()
            )
            .await
            .0,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        assert_eq!(
            send(
                &mut sender,
                Method::PUT,
                &uri,
                "application/json",
                vec![b' '; MAX_BODY + 1]
            )
            .await
            .0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let bad = format!("{query}&unsupported=1");
        assert_eq!(
            send(
                &mut sender,
                Method::GET,
                &bad,
                "application/json",
                Vec::new()
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        let mut badip = profile();
        badip["ipv4Addresses"] = serde_json::json!(["192.0.2.1"]);
        assert_eq!(
            send(
                &mut sender,
                Method::PUT,
                &uri,
                "application/json",
                serde_json::to_vec(&badip).unwrap()
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(
                &mut sender,
                Method::DELETE,
                &uri,
                "application/json",
                Vec::new()
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(
                &mut sender,
                Method::DELETE,
                &uri,
                "application/json",
                Vec::new()
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        server.abort();
        client.abort();
    }

    #[tokio::test]
    async fn refuses_non_loopback_listener() {
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let result = serve(listener).await;
        assert_eq!(
            result.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }
}
