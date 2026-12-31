//! Original loopback-only CHF laboratory API; uses the independent iCell charging engine.
use bytes::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, header, server::conn::http2, service::service_fn, Method, Request, Response,
    StatusCode,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use icell_charging::{
    BackendError, CreditBackend, Decision, Engine, Error, Phase, Request as ChargeRequest, Unit,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, convert::Infallible, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Mutex, Semaphore},
    time::timeout,
};

pub const CHARGING_DATA: &str = "/nchf-convergedcharging/v1/chargingdata";
pub const LAB_SUBSCRIBER: &str = "imsi-001010000000001";
const MAX_BODY: usize = 8192;
const LIMIT: usize = 64;
const MAX_UNIT: u64 = 1_000_000_000;
type Reply = Response<Full<Bytes>>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct NfIdentification {
    #[serde(rename = "nodeFunctionality")]
    pub node_functionality: String,
    #[serde(rename = "nFName")]
    pub nf_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Units {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_volume: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_specific_units: Option<u64>,
}
impl Units {
    fn quantity(&self) -> Result<(Unit, u64), &'static str> {
        let (kind, amount) = match (self.total_volume, self.time, self.service_specific_units) {
            (Some(x), None, None) => (Unit::Octets, x),
            (None, Some(x), None) => (Unit::Seconds, x as u64),
            (None, None, Some(x)) => (Unit::Events, x),
            _ => return Err("exactly one unit type required"),
        };
        if amount > MAX_UNIT {
            return Err("unit quantity exceeds lab bound");
        }
        Ok((kind, amount))
    }
    fn grant(kind: Unit, amount: u64) -> Self {
        match kind {
            Unit::Octets => Self {
                total_volume: Some(amount),
                ..Self::default()
            },
            Unit::Seconds => Self {
                time: Some(amount as u32),
                ..Self::default()
            },
            Unit::Events => Self {
                service_specific_units: Some(amount),
                ..Self::default()
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UsedUnit {
    pub local_sequence_number: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_volume: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_specific_units: Option<u64>,
}
impl UsedUnit {
    fn quantity(&self) -> Result<(Unit, u64), &'static str> {
        Units {
            total_volume: self.total_volume,
            time: self.time,
            service_specific_units: self.service_specific_units,
        }
        .quantity()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MultipleUnitUsage {
    pub rating_group: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_unit: Option<Units>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub used_unit_container: Vec<UsedUnit>,
}

/// Restricted wire schema: one rating group, one unit kind, mandatory lab chargingId.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChargingDataRequest {
    pub subscriber_identifier: String,
    pub nf_consumer_identification: NfIdentification,
    #[serde(rename = "invocationTimeStamp")]
    pub invocation_timestamp: String,
    pub invocation_sequence_number: u32,
    pub charging_id: u32,
    pub multiple_unit_usage: Vec<MultipleUnitUsage>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub retransmission_indicator: bool,
}
fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MultipleUnitInformation {
    pub rating_group: u32,
    pub result_code: String,
    pub granted_unit: Units,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChargingDataResponse {
    #[serde(rename = "invocationTimeStamp")]
    pub invocation_timestamp: String,
    pub invocation_sequence_number: u32,
    pub multiple_unit_information: Vec<MultipleUnitInformation>,
}

fn valid_uuid(s: &str) -> bool {
    s.len() == 36
        && s.as_bytes().iter().enumerate().all(|(i, &c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
        && s != "00000000-0000-0000-0000-000000000000"
}
fn synthetic_subscriber(s: &str) -> bool {
    s.strip_prefix("imsi-").is_some_and(|digits| {
        digits.len() == 15
            && digits.bytes().all(|b| b.is_ascii_digit())
            && (digits.starts_with("001") || digits.starts_with("999"))
    })
}

#[derive(Debug, Clone)]
struct LabPlmn {
    prefix: String,
}
impl LabPlmn {
    fn new(mcc: &str, mnc: &str) -> Result<Self, Error> {
        if !["001", "999"].contains(&mcc)
            || ![2, 3].contains(&mnc.len())
            || !mnc.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Error::InvalidRequest);
        }
        Ok(Self {
            prefix: format!("imsi-{mcc}{mnc}"),
        })
    }
    fn permits(&self, subscriber: &str) -> bool {
        synthetic_subscriber(subscriber) && subscriber.starts_with(&self.prefix)
    }
}

/// Construct an exact 15-digit synthetic IMSI using the configured test PLMN.
/// MNC length is taken from configuration; IMSI digits alone cannot encode it.
pub fn lab_subscriber_for_plmn(mcc: &str, mnc: &str, msin: &str) -> Result<String, Error> {
    let plmn = LabPlmn::new(mcc, mnc)?;
    if msin.len() != 15 - mcc.len() - mnc.len() || !msin.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidRequest);
    }
    let subscriber = format!("{}{msin}", plmn.prefix);
    if !plmn.permits(&subscriber) {
        return Err(Error::InvalidRequest);
    }
    Ok(subscriber)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    subscriber: String,
    client: NfIdentification,
    charging_id: u32,
}
impl ChargingDataRequest {
    /// Validate and canonicalize a bounded subset without any network operation.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_BODY {
            return Err("request too large");
        }
        let mut value: Self =
            serde_json::from_slice(bytes).map_err(|_| "malformed or unsupported JSON")?;
        value
            .nf_consumer_identification
            .nf_name
            .make_ascii_lowercase();
        if !synthetic_subscriber(&value.subscriber_identifier) {
            return Err("only synthetic test-PLMN IMSIs accepted");
        }
        if !valid_uuid(&value.nf_consumer_identification.nf_name)
            || !["SMF", "AMF", "SMSF", "PGW_C_SMF", "IMS_Node", "NEF"]
                .contains(&value.nf_consumer_identification.node_functionality.as_str())
        {
            return Err("invalid or unsupported NF consumer");
        }
        if value.invocation_timestamp.len() > 40
            || DateTime::parse_from_rfc3339(&value.invocation_timestamp).is_err()
        {
            return Err("invalid invocationTimeStamp");
        }
        let [usage] = value.multiple_unit_usage.as_slice() else {
            return Err("one rating group required");
        };
        if usage.rating_group == 0 || usage.used_unit_container.len() > 1 {
            return Err("invalid rating group or used-unit count");
        }
        if let Some(requested) = &usage.requested_unit {
            requested.quantity()?;
        }
        if let Some(used) = usage.used_unit_container.first() {
            used.quantity()?;
        }
        Ok(value)
    }

    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        let data = serde_json::to_vec(self).map_err(|_| "serialization failed")?;
        Self::decode(&data)?;
        Ok(data)
    }

    fn key(&self) -> Key {
        Key {
            subscriber: self.subscriber_identifier.clone(),
            client: self.nf_consumer_identification.clone(),
            charging_id: self.charging_id,
        }
    }
    fn request(
        &self,
        id: &str,
        phase: Phase,
        base: u32,
        unit: Unit,
    ) -> Result<ChargeRequest, &'static str> {
        let number = self
            .invocation_sequence_number
            .checked_sub(base)
            .ok_or("invalid invocation sequence")?;
        let u = &self.multiple_unit_usage[0];
        let requested = match &u.requested_unit {
            Some(v) => {
                let (kind, n) = v.quantity()?;
                if kind != unit {
                    return Err("unit kind changed");
                }
                n
            }
            None => 0,
        };
        let used = match u.used_unit_container.first() {
            Some(v) => {
                let (kind, n) = v.quantity()?;
                if kind != unit || v.local_sequence_number != number {
                    return Err("unit kind or local sequence mismatch");
                }
                n
            }
            None => 0,
        };
        match phase {
            Phase::Initial if number != 0 || used != 0 || requested == 0 => {
                return Err("initial request requires first sequence, nonzero quota and zero usage")
            }
            Phase::Terminate if u.requested_unit.is_some() => {
                return Err("release cannot request further quota")
            }
            Phase::Update if requested == 0 && used == 0 => {
                return Err("update requires usage or quota")
            }
            _ => {}
        }
        Ok(ChargeRequest {
            session_id: id.to_owned(),
            subscriber: self.subscriber_identifier.clone(),
            rating_group: u.rating_group,
            unit,
            phase,
            number,
            used,
            requested,
        })
    }
}

#[derive(Clone)]
struct Resource {
    key: Key,
    base: u32,
    rating_group: u32,
    unit: Unit,
}
struct State<B: CreditBackend> {
    engine: B,
    root: String,
    plmn: LabPlmn,
    resources: BTreeMap<String, Resource>,
    keys: BTreeMap<Key, String>,
}
impl<B: CreditBackend> State<B> {
    fn new(engine: B, root: String, plmn: LabPlmn) -> Self {
        Self {
            engine,
            root,
            plmn,
            resources: BTreeMap::new(),
            keys: BTreeMap::new(),
        }
    }
}
type Shared<B> = Arc<Mutex<State<B>>>;

fn local_pg_config(connection: &str) -> std::io::Result<tokio_postgres::Config> {
    use std::{io, net::IpAddr};
    use tokio_postgres::config::{Host, SslMode};
    let mut config: tokio_postgres::Config = connection.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid PostgreSQL configuration",
        )
    })?;
    if config.get_hosts().is_empty()
        || config.get_hosts().iter().any(|host| match host {
            Host::Tcp(host) => !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()),
            #[cfg(unix)]
            Host::Unix(path) => !path.is_absolute(),
        })
        || config.get_hostaddrs().iter().any(|ip| !ip.is_loopback())
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "PostgreSQL host must be an explicit numeric loopback address or local absolute Unix socket"));
    }
    if config.get_ssl_mode() == SslMode::Require {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TLS-required PostgreSQL configuration not supported by this local-only lab",
        ));
    }
    config
        .ssl_mode(SslMode::Disable)
        .connect_timeout(Duration::from_secs(5));
    Ok(config)
}

/// Connect explicitly to a local PostgreSQL instance and apply idempotent
/// charging migrations. Never seed balances or tariffs in database mode.
pub async fn connect_postgres(connection: &str) -> std::io::Result<icell_charging_pg::PgEngine> {
    let config = local_pg_config(connection)?;
    let (client, connection) = config
        .connect(tokio_postgres::NoTls)
        .await
        .map_err(|_| std::io::Error::other("local PostgreSQL connection failed"))?;
    tokio::spawn(async move {
        if connection.await.is_err() {
            eprintln!("charging PostgreSQL connection closed with error");
        }
    });
    let mut engine = icell_charging_pg::PgEngine::new(client, 16, LIMIT);
    engine
        .migrate()
        .await
        .map_err(|_| std::io::Error::other("charging PostgreSQL migration failed"))?;
    Ok(engine)
}

// Stable, domain-separated reference for safe replay after a possibly committed
// backend write returns an uncertain result. Input fields have strict bounds.
fn reference(key: &Key) -> String {
    let mut hash = Sha256::new();
    hash.update(b"icell/chf/v1\0");
    for field in [
        &key.subscriber,
        &key.client.nf_name,
        &key.client.node_functionality,
    ] {
        hash.update((field.len() as u32).to_be_bytes());
        hash.update(field.as_bytes());
    }
    hash.update(key.charging_id.to_be_bytes());
    format!("chf-{:x}", hash.finalize())
}

fn reply(code: StatusCode, data: Bytes, media: Option<&str>) -> Reply {
    let mut b = Response::builder().status(code);
    if let Some(media) = media {
        b = b.header(header::CONTENT_TYPE, media);
    }
    b.body(Full::new(data))
        .expect("valid static status and headers")
}
fn problem(code: StatusCode, detail: &str) -> Reply {
    reply(
        code,
        Bytes::from(serde_json::json!({"status":code.as_u16(),"detail":detail}).to_string()),
        Some("application/problem+json"),
    )
}
fn invalid(detail: &str) -> Reply {
    problem(StatusCode::BAD_REQUEST, detail)
}
fn engine_error(error: Error) -> Reply {
    match error {
        Error::UnknownSubscriber | Error::UnknownSession => problem(
            StatusCode::NOT_FOUND,
            "unknown subscriber or charging resource",
        ),
        Error::UnknownTariff | Error::InvalidRequest | Error::UsageExceedsGrant => {
            invalid("unsupported tariff or invalid charging data")
        }
        Error::DuplicateConflict | Error::OutOfOrder | Error::Closed => {
            problem(StatusCode::CONFLICT, "charging invocation conflict")
        }
        Error::IdentityMismatch => problem(StatusCode::FORBIDDEN, "charging identity mismatch"),
        Error::InsufficientCredit => problem(StatusCode::FORBIDDEN, "insufficient credit"),
        Error::Capacity => problem(StatusCode::SERVICE_UNAVAILABLE, "charging capacity reached"),
        Error::Overflow => invalid("charging quantity overflow"),
        #[allow(unreachable_patterns)]
        _ => problem(StatusCode::INTERNAL_SERVER_ERROR, "unmapped charging error"),
    }
}
fn backend_error(error: BackendError) -> Reply {
    match error {
        BackendError::Domain(error) => engine_error(error),
        BackendError::Unavailable => problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "charging storage unavailable; retry the same invocation",
        ),
    }
}
fn data_response(
    code: StatusCode,
    input: &ChargingDataRequest,
    unit: Unit,
    request: u64,
    d: Decision,
    location: Option<String>,
) -> Reply {
    let response = ChargingDataResponse {
        invocation_timestamp: DateTime::<Utc>::from(std::time::SystemTime::now())
            .to_rfc3339_opts(SecondsFormat::Millis, true),
        invocation_sequence_number: input.invocation_sequence_number,
        multiple_unit_information: vec![MultipleUnitInformation {
            rating_group: input.multiple_unit_usage[0].rating_group,
            result_code: if request > 0 && d.granted == 0 {
                "QUOTA_LIMIT_REACHED"
            } else {
                "SUCCESS"
            }
            .into(),
            granted_unit: Units::grant(unit, d.granted),
        }],
    };
    let Ok(data) = serde_json::to_vec(&response) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "serialization failure");
    };
    let mut out = reply(code, Bytes::from(data), Some("application/json"));
    if let Some(loc) = location {
        match header::HeaderValue::from_str(&loc) {
            Ok(value) => {
                out.headers_mut().insert(header::LOCATION, value);
            }
            Err(_) => {
                return problem(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "invalid charging resource location",
                )
            }
        }
    }
    out
}
async fn route<B: CreditBackend>(
    state: &mut State<B>,
    path: &str,
    input: ChargingDataRequest,
) -> Reply {
    if !state.plmn.permits(&input.subscriber_identifier) {
        return problem(
            StatusCode::FORBIDDEN,
            "subscriber outside configured laboratory PLMN",
        );
    }
    let key = input.key();
    if path == CHARGING_DATA {
        if input.invocation_sequence_number > 1 {
            return invalid("initial sequence must be 0 or 1");
        }
        let base = input.invocation_sequence_number;
        let Some(requested) = &input.multiple_unit_usage[0].requested_unit else {
            return invalid("initial requestedUnit required");
        };
        let (unit, _) = match requested.quantity() {
            Ok(v) => v,
            Err(e) => return invalid(e),
        };
        let existing = state.keys.get(&key).cloned();
        if existing.is_none() && state.resources.len() >= LIMIT {
            return problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "charging resource capacity reached",
            );
        }
        let id = existing.clone().unwrap_or_else(|| reference(&key));
        if let Some(r) = state.resources.get(&id) {
            if r.key != key
                || r.base != base
                || r.rating_group != input.multiple_unit_usage[0].rating_group
                || r.unit != unit
            {
                return problem(StatusCode::CONFLICT, "conflicting create");
            }
        }
        let request = match input.request(&id, Phase::Initial, base, unit) {
            Ok(v) => v,
            Err(e) => return invalid(e),
        };
        let amount = request.requested;
        let result = match state.engine.submit(request).await {
            Ok(v) => v,
            Err(e) => return backend_error(e),
        };
        if existing.is_none() {
            let resource = Resource {
                key: key.clone(),
                base,
                rating_group: input.multiple_unit_usage[0].rating_group,
                unit,
            };
            state.resources.insert(id.clone(), resource);
            state.keys.insert(key, id.clone());
        }
        let location = format!("{}{CHARGING_DATA}/{id}", state.root);
        return data_response(
            StatusCode::CREATED,
            &input,
            unit,
            amount,
            result,
            Some(location),
        );
    }

    let Some(path) = path.strip_prefix(&format!("{CHARGING_DATA}/")) else {
        return problem(StatusCode::NOT_FOUND, "unknown resource");
    };
    let Some((id, op)) = path.split_once('/') else {
        return problem(StatusCode::NOT_FOUND, "unknown operation");
    };
    if !id.strip_prefix("chf-").is_some_and(|hash| {
        hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    }) {
        return invalid("invalid charging data reference");
    }
    let phase = match op {
        "update" => Phase::Update,
        "release" => Phase::Terminate,
        _ => return problem(StatusCode::NOT_FOUND, "unknown charging operation"),
    };
    let Some(resource) = state.resources.get(id).cloned() else {
        return problem(StatusCode::NOT_FOUND, "unknown charging resource");
    };
    if resource.key != key || resource.rating_group != input.multiple_unit_usage[0].rating_group {
        return problem(StatusCode::FORBIDDEN, "charging identity or group mismatch");
    }
    if input.invocation_sequence_number <= resource.base {
        return invalid("update or release requires later sequence");
    }
    let request = match input.request(id, phase, resource.base, resource.unit) {
        Ok(r) => r,
        Err(e) => return invalid(e),
    };
    let amount = request.requested;
    match state.engine.submit(request).await {
        Ok(_d) if op == "release" => reply(StatusCode::NO_CONTENT, Bytes::new(), None),
        Ok(d) => data_response(StatusCode::OK, &input, resource.unit, amount, d, None),
        Err(e) => backend_error(e),
    }
}
async fn request<B: CreditBackend>(
    state: Shared<B>,
    req: Request<Incoming>,
) -> Result<Reply, Infallible> {
    if req.method() != Method::POST {
        return Ok(problem(
            StatusCode::METHOD_NOT_ALLOWED,
            "only POST supported",
        ));
    }
    if req.uri().path().len() > 256 || req.uri().query().is_some() {
        return Ok(invalid("unsupported URI"));
    }
    if req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return Ok(problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "application/json required",
        ));
    }
    let (parts, body) = req.into_parts();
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
                "body exceeds bound or unreadable",
            ))
        }
        Err(_) => return Ok(problem(StatusCode::REQUEST_TIMEOUT, "request body timeout")),
    };
    let input = match ChargingDataRequest::decode(&body) {
        Ok(v) => v,
        Err(e) => return Ok(invalid(e)),
    };
    let mut guard = state.lock().await;
    let out = route(&mut guard, parts.uri.path(), input).await;
    Ok(out)
}
/// Serve HTTP/2 only on a previously-bound loopback address, default 001/01.
pub async fn serve<B: CreditBackend + 'static>(
    listener: TcpListener,
    engine: B,
) -> std::io::Result<()> {
    serve_with_plmn(listener, engine, "001", "01").await
}

/// Serve HTTP/2 on loopback for exactly one explicitly configured test PLMN.
pub async fn serve_with_plmn<B: CreditBackend + 'static>(
    listener: TcpListener,
    engine: B,
    mcc: &str,
    mnc: &str,
) -> std::io::Result<()> {
    let plmn = LabPlmn::new(mcc, mnc).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid synthetic laboratory PLMN",
        )
    })?;
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "CHF lab is loopback only",
        ));
    }
    let state = Arc::new(Mutex::new(State::new(
        engine,
        format!("http://{addr}"),
        plmn,
    )));
    let permits = Arc::new(Semaphore::new(16));
    loop {
        let (stream, peer) = listener.accept().await?;
        if !peer.ip().is_loopback() {
            continue;
        }
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let shared = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut builder = http2::Builder::new(TokioExecutor::new());
            builder.max_concurrent_streams(8).max_header_list_size(8192);
            let conn = builder.serve_connection(
                TokioIo::new(stream),
                service_fn(move |req| request(shared.clone(), req)),
            );
            let _ = timeout(Duration::from_secs(60), conn).await;
        });
    }
}
/// Isolated synthetic balance in integral lab credits, not actual currency.
pub fn demo_engine() -> Result<Engine, Error> {
    demo_engine_for_plmn("001", "01", "0000000001")
}

/// Explicit lab PLMN and MSIN; no real subscriber or currency.
pub fn demo_engine_for_plmn(mcc: &str, mnc: &str, msin: &str) -> Result<Engine, Error> {
    let subscriber = lab_subscriber_for_plmn(mcc, mnc, msin)?;
    let mut engine = Engine::new(16, LIMIT);
    engine.provision(&subscriber, 10_000)?;
    engine.tariff(10, Unit::Octets, 1)?;
    engine.tariff(20, Unit::Seconds, 1)?;
    engine.tariff(30, Unit::Events, 1)?;
    Ok(engine)
}
#[cfg(test)]
mod tests {
    use super::*;
    use hyper::client::conn::http2;
    use tokio::net::TcpStream;
    fn initial() -> ChargingDataRequest {
        ChargingDataRequest {
            subscriber_identifier: LAB_SUBSCRIBER.into(),
            nf_consumer_identification: NfIdentification {
                node_functionality: "SMF".into(),
                nf_name: "00000000-0000-4000-8000-000000000001".into(),
            },
            invocation_timestamp: "2026-12-31T00:00:00Z".into(),
            invocation_sequence_number: 1,
            charging_id: 99,
            multiple_unit_usage: vec![MultipleUnitUsage {
                rating_group: 10,
                requested_unit: Some(Units {
                    total_volume: Some(8000),
                    ..Units::default()
                }),
                used_unit_container: Vec::new(),
            }],
            retransmission_indicator: false,
        }
    }
    fn update(initial: &ChargingDataRequest) -> ChargingDataRequest {
        let mut value = initial.clone();
        value.invocation_sequence_number = 2;
        value.multiple_unit_usage[0].requested_unit = Some(Units {
            total_volume: Some(7000),
            ..Units::default()
        });
        value.multiple_unit_usage[0].used_unit_container = vec![UsedUnit {
            local_sequence_number: 1,
            total_volume: Some(4000),
            time: None,
            service_specific_units: None,
        }];
        value
    }
    async fn send(
        sender: &mut http2::SendRequest<Full<Bytes>>,
        uri: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Option<String>, Bytes) {
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let res = timeout(Duration::from_secs(4), sender.send_request(req))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(res.version(), hyper::Version::HTTP_2);
        let code = res.status();
        let location = res
            .headers()
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_owned());
        (
            code,
            location,
            res.into_body().collect().await.unwrap().to_bytes(),
        )
    }
    #[tokio::test]
    async fn real_h2_charging_quota_release_replay_and_conflicts() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, demo_engine().unwrap()));
        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        let client = tokio::spawn(conn);
        let create = format!("http://{addr}{CHARGING_DATA}");
        let start = initial();
        let encoded = start.encode().unwrap();
        let (code, loc, body) = send(&mut sender, &create, encoded.clone()).await;
        assert_eq!(code, StatusCode::CREATED);
        let loc = loc.expect("created resource location");
        let decoded: ChargingDataResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            decoded.multiple_unit_information[0]
                .granted_unit
                .total_volume,
            Some(8000)
        );
        let (code, duplicate_loc, _) = send(&mut sender, &create, encoded).await;
        assert_eq!(code, StatusCode::CREATED);
        assert_eq!(duplicate_loc, Some(loc.clone()));
        let mut other = start.clone();
        other.multiple_unit_usage[0]
            .requested_unit
            .as_mut()
            .unwrap()
            .total_volume = Some(7000);
        assert_eq!(
            send(&mut sender, &create, other.encode().unwrap()).await.0,
            StatusCode::CONFLICT
        );
        let change = update(&start);
        let update_uri = format!("{loc}/update");
        let (code, _, body) = send(&mut sender, &update_uri, change.encode().unwrap()).await;
        assert_eq!(code, StatusCode::OK);
        let decoded: ChargingDataResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            decoded.multiple_unit_information[0]
                .granted_unit
                .total_volume,
            Some(6000)
        );
        let (code, _, same) = send(&mut sender, &update_uri, change.encode().unwrap()).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<ChargingDataResponse>(&same)
                .unwrap()
                .multiple_unit_information,
            decoded.multiple_unit_information
        );
        let mut wrong = change.clone();
        wrong.nf_consumer_identification.nf_name = "00000000-0000-4000-8000-000000000002".into();
        assert_eq!(
            send(&mut sender, &update_uri, wrong.encode().unwrap())
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        let mut out_of_order = change.clone();
        out_of_order.invocation_sequence_number = 4;
        out_of_order.multiple_unit_usage[0].used_unit_container[0].local_sequence_number = 3;
        assert_eq!(
            send(&mut sender, &update_uri, out_of_order.encode().unwrap())
                .await
                .0,
            StatusCode::CONFLICT
        );
        let mut end = change;
        end.invocation_sequence_number = 3;
        end.multiple_unit_usage[0].requested_unit = None;
        end.multiple_unit_usage[0].used_unit_container[0].local_sequence_number = 2;
        end.multiple_unit_usage[0].used_unit_container[0].total_volume = Some(1000);
        let release = format!("{loc}/release");
        assert_eq!(
            send(&mut sender, &release, end.encode().unwrap()).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(&mut sender, &release, end.encode().unwrap()).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(&mut sender, &create, vec![b' '; MAX_BODY + 1]).await.0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        server.abort();
        client.abort();
    }
    #[test]
    fn codec_bounds_and_validates() {
        let original = initial();
        assert_eq!(
            ChargingDataRequest::decode(&original.encode().unwrap()).unwrap(),
            original
        );
        let mut bad = original.clone();
        bad.subscriber_identifier = "imsi-286010000000001".into();
        assert!(bad.encode().is_err());
        let mut bad = original.clone();
        bad.invocation_timestamp = "2026-99-31T00:00:00Z".into();
        assert!(bad.encode().is_err());
        let mut bad = original.clone();
        bad.multiple_unit_usage[0]
            .requested_unit
            .as_mut()
            .unwrap()
            .time = Some(1);
        assert!(bad.encode().is_err());
        let mut bad = serde_json::to_value(&original).unwrap();
        bad["unimplemented"] = serde_json::json!(true);
        assert!(ChargingDataRequest::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    // Simulate a committed database write followed by an unavailable result.
    // The second submission must use the exact same engine ref, not reserve twice.
    struct AmbiguousBackend {
        engine: Engine,
        fail_once: bool,
    }
    impl CreditBackend for AmbiguousBackend {
        async fn submit(&mut self, request: ChargeRequest) -> Result<Decision, BackendError> {
            let decision = self.engine.submit(request).await?;
            if self.fail_once {
                self.fail_once = false;
                Err(BackendError::Unavailable)
            } else {
                Ok(decision)
            }
        }
    }
    #[tokio::test]
    async fn committed_but_unavailable_create_retries_without_new_reservation() {
        let backend = AmbiguousBackend {
            engine: demo_engine().unwrap(),
            fail_once: true,
        };
        let mut state = State::new(
            backend,
            "http://127.0.0.1:7778".into(),
            LabPlmn::new("001", "01").unwrap(),
        );
        let start = initial();
        let expected = reference(&start.key());
        let first = route(&mut state, CHARGING_DATA, start.clone()).await;
        assert_eq!(first.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(state.keys.is_empty() && state.resources.is_empty());
        let second = route(&mut state, CHARGING_DATA, start.clone()).await;
        assert_eq!(second.status(), StatusCode::CREATED);
        assert!(second.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .ends_with(&expected));
        let body = second.into_body().collect().await.unwrap().to_bytes();
        let decoded: ChargingDataResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            decoded.multiple_unit_information[0]
                .granted_unit
                .total_volume,
            Some(8000)
        );
        let balance = state.engine.engine.balance(LAB_SUBSCRIBER).unwrap();
        assert_eq!(balance.reserved, 8000);
        assert_eq!(balance.available, 2000);
    }
    #[test]
    fn postgres_config_is_local_only() {
        assert!(local_pg_config("host=127.0.0.1 user=lab dbname=lab").is_ok());
        assert!(local_pg_config("host=::1 user=lab dbname=lab").is_ok());
        #[cfg(unix)]
        assert!(local_pg_config("host=/tmp user=lab dbname=lab").is_ok());
        assert!(local_pg_config("host=localhost user=lab").is_err());
        assert!(local_pg_config("host=192.0.2.1 user=lab").is_err());
        assert!(local_pg_config("host=127.0.0.1 hostaddr=192.0.2.1 user=lab").is_err());
        assert!(local_pg_config("user=lab dbname=lab").is_err());
        assert!(local_pg_config("host=127.0.0.1 user=lab sslmode=require").is_err());
    }
    #[tokio::test]
    #[ignore = "explicit disposable local PostgreSQL database required"]
    async fn real_postgres_h2_charging_integration() {
        // This is an opt-in, state-writing test for a disposable database only.
        let url = std::env::var("ICELL_CHARGING_PG_TEST_URL")
            .expect("explicit disposable database URL required");
        let mut backend = connect_postgres(&url).await.expect("local test database");
        backend
            .provision(LAB_SUBSCRIBER, 10_000)
            .await
            .expect("test account should be new");
        backend
            .tariff(10, Unit::Octets, 1)
            .await
            .expect("test tariff");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, backend));
        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        let client = tokio::spawn(conn);
        let create = format!("http://{addr}{CHARGING_DATA}");
        let start = initial();
        let (code, loc, body) = send(&mut sender, &create, start.encode().unwrap()).await;
        assert_eq!(code, StatusCode::CREATED);
        let loc = loc.expect("resource reference");
        let granted: ChargingDataResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            granted.multiple_unit_information[0]
                .granted_unit
                .total_volume,
            Some(8000)
        );
        let (code, replay, _) = send(&mut sender, &create, start.encode().unwrap()).await;
        assert_eq!(code, StatusCode::CREATED);
        assert_eq!(replay, Some(loc.clone()));
        let change = update(&start);
        let (code, _, body) = send(
            &mut sender,
            &format!("{loc}/update"),
            change.encode().unwrap(),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        let granted: ChargingDataResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            granted.multiple_unit_information[0]
                .granted_unit
                .total_volume,
            Some(6000)
        );
        let mut end = change;
        end.invocation_sequence_number = 3;
        end.multiple_unit_usage[0].requested_unit = None;
        end.multiple_unit_usage[0].used_unit_container[0].local_sequence_number = 2;
        end.multiple_unit_usage[0].used_unit_container[0].total_volume = Some(1000);
        let release = format!("{loc}/release");
        assert_eq!(
            send(&mut sender, &release, end.encode().unwrap()).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(&mut sender, &release, end.encode().unwrap()).await.0,
            StatusCode::NO_CONTENT
        );
        let reader = connect_postgres(&url)
            .await
            .expect("separate database connection");
        let balance = reader.balance(LAB_SUBSCRIBER).await.unwrap().unwrap();
        assert_eq!(
            (balance.available, balance.reserved, balance.debited),
            (5000, 0, 5000)
        );
        server.abort();
        client.abort();
    }

    #[test]
    fn exact_synthetic_plmn_and_msin_validation() {
        assert_eq!(
            lab_subscriber_for_plmn("001", "01", "0000000001").unwrap(),
            LAB_SUBSCRIBER
        );
        assert_eq!(
            lab_subscriber_for_plmn("999", "007", "000000001").unwrap(),
            "imsi-999007000000001"
        );
        for (mcc, mnc, msin) in [
            ("286", "01", "0000000001"),
            ("01", "01", "0000000001"),
            ("001", "1", "00000000001"),
            ("999", "0001", "00000001"),
            ("999", "0A7", "000000001"),
            ("999", "007", "0000000001"),
            ("999", "007", "00000000x"),
        ] {
            assert_eq!(
                lab_subscriber_for_plmn(mcc, mnc, msin),
                Err(Error::InvalidRequest)
            );
        }
    }

    #[tokio::test]
    async fn configured_3_digit_mnc_real_h2_and_wrong_plmn_denial() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut engine = demo_engine_for_plmn("999", "007", "000000001").unwrap();
        // Provision the wrong-PLMN account too: verify server rejects it before backend lookup.
        engine.provision(LAB_SUBSCRIBER, 10000).unwrap();
        let server = tokio::spawn(serve_with_plmn(listener, engine, "999", "007"));
        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        let client = tokio::spawn(connection);
        let create = format!("http://{addr}{CHARGING_DATA}");
        let mut start = initial();
        assert_eq!(
            send(&mut sender, &create, start.encode().unwrap()).await.0,
            StatusCode::FORBIDDEN
        );
        start.subscriber_identifier = "imsi-999008000000001".into();
        assert_eq!(
            send(&mut sender, &create, start.encode().unwrap()).await.0,
            StatusCode::FORBIDDEN
        );
        start.subscriber_identifier = lab_subscriber_for_plmn("999", "007", "000000001").unwrap();
        let (status, location, body) = send(&mut sender, &create, start.encode().unwrap()).await;
        assert_eq!(status, StatusCode::CREATED);
        let location = location.unwrap();
        assert_eq!(
            serde_json::from_slice::<ChargingDataResponse>(&body)
                .unwrap()
                .multiple_unit_information[0]
                .granted_unit
                .total_volume,
            Some(8000)
        );
        let mut end = update(&start);
        end.multiple_unit_usage[0].requested_unit = None;
        let release = format!("{location}/release");
        assert_eq!(
            send(&mut sender, &release, end.encode().unwrap()).await.0,
            StatusCode::NO_CONTENT
        );
        server.abort();
        client.abort();
    }

    #[tokio::test]
    async fn rejects_public_listener() {
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        assert_eq!(
            serve(listener, demo_engine().unwrap())
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }
}
