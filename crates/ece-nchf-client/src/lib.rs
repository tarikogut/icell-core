#![forbid(unsafe_code)]
//! Strict loopback-only Nchf quota consumer. Never invents a CHF ledger balance.
use bytes::Bytes;
use chrono::DateTime;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{client::conn::http2, header, Method, Request, StatusCode, Uri};
use hyper_util::rt::{TokioExecutor, TokioIo};
use icell_chf_sbi::{
    ChargingDataRequest, ChargingDataResponse, NfIdentification, Units, CHARGING_DATA,
};
use std::{collections::BTreeMap, net::SocketAddr, time::Duration};
use tokio::{net::TcpStream, task::JoinHandle, time::timeout};

const LIMIT: usize = 64;
const RESPONSE_LIMIT: usize = 16 * 1024;
const DEADLINE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    NonLocalEndpoint,
    Transport,
    Timeout,
    InvalidRequest,
    InvalidResponse,
    UnsafeLocation,
    HttpStatus(StatusCode),
    UnknownResource,
    Capacity,
    SequenceConflict,
    Closed,
}

/// Opaque server-created reference. No constructor that accepts an arbitrary URL.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SessionRef(String);
impl SessionRef {
    pub fn path(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaGrant {
    pub invocation_sequence_number: u32,
    pub rating_group: u32,
    pub result_code: String,
    pub granted_unit: Units,
    pub invocation_timestamp: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Octets,
    Seconds,
    Events,
}
fn quantity(unit: &Units) -> Result<(Kind, u64), Error> {
    match (unit.total_volume, unit.time, unit.service_specific_units) {
        (Some(x), None, None) => Ok((Kind::Octets, x)),
        (None, Some(x), None) => Ok((Kind::Seconds, x as u64)),
        (None, None, Some(x)) => Ok((Kind::Events, x)),
        _ => Err(Error::InvalidRequest),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Identity {
    subscriber: String,
    consumer: NfIdentification,
    charging_id: u32,
    group: u32,
}
fn identity(input: &ChargingDataRequest) -> Result<Identity, Error> {
    let [usage] = input.multiple_unit_usage.as_slice() else {
        return Err(Error::InvalidRequest);
    };
    let mut consumer = input.nf_consumer_identification.clone();
    consumer.nf_name.make_ascii_lowercase();
    Ok(Identity {
        subscriber: input.subscriber_identifier.clone(),
        consumer,
        charging_id: input.charging_id,
        group: usage.rating_group,
    })
}
fn same_invocation(a: &ChargingDataRequest, b: &ChargingDataRequest) -> bool {
    a.invocation_sequence_number == b.invocation_sequence_number
        && identity(a).ok() == identity(b).ok()
        && a.multiple_unit_usage == b.multiple_unit_usage
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operation {
    Create,
    Update,
    Release,
}
#[derive(Clone)]
struct Session {
    identity: Identity,
    kind: Kind,
    last: ChargingDataRequest,
    operation: Operation,
}
type Sender = http2::SendRequest<Full<Bytes>>;
pub struct NchfClient {
    addr: SocketAddr,
    sender: Sender,
    driver: JoinHandle<()>,
    sessions: BTreeMap<SessionRef, Session>,
}
impl Drop for NchfClient {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

async fn connection(addr: SocketAddr) -> Result<(Sender, JoinHandle<()>), Error> {
    if !addr.ip().is_loopback() {
        return Err(Error::NonLocalEndpoint);
    }
    let stream = timeout(DEADLINE, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder.max_header_list_size(8192);
    let (sender, conn) = timeout(DEADLINE, builder.handshake(TokioIo::new(stream)))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((sender, driver))
}
struct Reply {
    status: StatusCode,
    body: Bytes,
    location: Option<String>,
    json: bool,
}
fn location_path(addr: SocketAddr, location: &str) -> Result<SessionRef, Error> {
    if location.len() > 512 {
        return Err(Error::UnsafeLocation);
    }
    let uri: Uri = location.parse().map_err(|_| Error::UnsafeLocation)?;
    // Permit a path-only location or the exact connected HTTP origin.
    if uri.scheme().is_some() || uri.authority().is_some() {
        if uri.scheme_str() != Some("http")
            || uri.authority().map(|a| a.as_str()) != Some(addr.to_string().as_str())
        {
            return Err(Error::UnsafeLocation);
        }
    }
    if uri.query().is_some() {
        return Err(Error::UnsafeLocation);
    }
    let path = uri.path();
    let prefix = format!("{CHARGING_DATA}/");
    let Some(id) = path.strip_prefix(&prefix) else {
        return Err(Error::UnsafeLocation);
    };
    if id.is_empty()
        || id.len() > 128
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(Error::UnsafeLocation);
    }
    Ok(SessionRef(path.to_owned()))
}
fn grant(
    input: &ChargingDataRequest,
    expected_kind: Kind,
    reply: Reply,
) -> Result<QuotaGrant, Error> {
    if !reply.json {
        return Err(Error::InvalidResponse);
    }
    let response: ChargingDataResponse =
        serde_json::from_slice(&reply.body).map_err(|_| Error::InvalidResponse)?;
    let [info] = response.multiple_unit_information.as_slice() else {
        return Err(Error::InvalidResponse);
    };
    let [usage] = input.multiple_unit_usage.as_slice() else {
        return Err(Error::InvalidRequest);
    };
    let requested = match &usage.requested_unit {
        None => 0,
        Some(units) => {
            let (kind, amount) = quantity(units)?;
            if kind != expected_kind {
                return Err(Error::InvalidRequest);
            }
            amount
        }
    };
    let (kind, amount) = quantity(&info.granted_unit).map_err(|_| Error::InvalidResponse)?;
    if response.invocation_sequence_number != input.invocation_sequence_number
        || info.rating_group != usage.rating_group
        || kind != expected_kind
        || amount > requested
        || DateTime::parse_from_rfc3339(&response.invocation_timestamp).is_err()
        || ![
            "SUCCESS",
            "END_USER_SERVICE_DENIED",
            "QUOTA_LIMIT_REACHED",
            "END_USER_SERVICE_REJECTED",
            "RATING_FAILED",
        ]
        .contains(&info.result_code.as_str())
        || (info.result_code != "SUCCESS" && amount != 0)
    {
        return Err(Error::InvalidResponse);
    }
    Ok(QuotaGrant {
        invocation_sequence_number: response.invocation_sequence_number,
        rating_group: info.rating_group,
        result_code: info.result_code.clone(),
        granted_unit: info.granted_unit.clone(),
        invocation_timestamp: response.invocation_timestamp,
    })
}

impl NchfClient {
    /// Numeric loopback SocketAddr only; no URL credentials, DNS, proxy, redirects or TLS downgrade.
    pub async fn connect(addr: SocketAddr) -> Result<Self, Error> {
        let (sender, driver) = connection(addr).await?;
        Ok(Self {
            addr,
            sender,
            driver,
            sessions: BTreeMap::new(),
        })
    }
    /// Replace a lost connection without forgetting locally held session references.
    /// Callers may then explicitly resend the same invocation; no hidden retry occurs.
    pub async fn reconnect(&mut self) -> Result<(), Error> {
        let (sender, driver) = connection(self.addr).await?;
        self.driver.abort();
        self.sender = sender;
        self.driver = driver;
        Ok(())
    }
    async fn post(&mut self, path: &str, input: &ChargingDataRequest) -> Result<Reply, Error> {
        let data = input.encode().map_err(|_| Error::InvalidRequest)?;
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}{path}", self.addr))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, application/problem+json")
            .body(Full::new(Bytes::from(data)))
            .map_err(|_| Error::InvalidRequest)?;
        timeout(DEADLINE, async {
            self.sender.ready().await.map_err(|_| Error::Transport)?;
            let res = self
                .sender
                .send_request(req)
                .await
                .map_err(|_| Error::Transport)?;
            if res.version() != hyper::Version::HTTP_2 {
                return Err(Error::InvalidResponse);
            }
            let status = res.status();
            let location = res
                .headers()
                .get(header::LOCATION)
                .map(|v| {
                    v.to_str()
                        .map(str::to_owned)
                        .map_err(|_| Error::UnsafeLocation)
                })
                .transpose()?;
            let json = res
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                .map(str::trim)
                == Some("application/json");
            let body = Limited::new(res.into_body(), RESPONSE_LIMIT)
                .collect()
                .await
                .map_err(|_| Error::InvalidResponse)?
                .to_bytes();
            Ok(Reply {
                status,
                body,
                location,
                json,
            })
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
    /// Reserve initial quota; require HTTP 201 and safe Location.
    pub async fn create(
        &mut self,
        input: &ChargingDataRequest,
    ) -> Result<(SessionRef, QuotaGrant), Error> {
        let identity = identity(input)?;
        let usage = &input.multiple_unit_usage[0];
        let (kind, amount) = usage
            .requested_unit
            .as_ref()
            .ok_or(Error::InvalidRequest)
            .and_then(quantity)?;
        if input.invocation_sequence_number > 1
            || amount == 0
            || !usage.used_unit_container.is_empty()
        {
            return Err(Error::InvalidRequest);
        }
        let existing = self.sessions.iter().find(|(_, s)| s.identity == identity);
        if let Some((_, session)) = existing {
            if session.operation != Operation::Create
                || session.kind != kind
                || !same_invocation(&session.last, input)
            {
                return Err(Error::SequenceConflict);
            }
        } else if self.sessions.len() >= LIMIT {
            return Err(Error::Capacity);
        }
        let known_ref = existing.map(|(r, _)| r.clone());
        let reply = self.post(CHARGING_DATA, input).await?;
        if reply.status != StatusCode::CREATED {
            return Err(Error::HttpStatus(reply.status));
        }
        let resource = location_path(
            self.addr,
            reply.location.as_deref().ok_or(Error::UnsafeLocation)?,
        )?;
        if known_ref.as_ref().is_some_and(|known| known != &resource)
            || self
                .sessions
                .get(&resource)
                .is_some_and(|old| old.identity != identity)
        {
            return Err(Error::InvalidResponse);
        }
        let grant = grant(input, kind, reply)?;
        self.sessions.insert(
            resource.clone(),
            Session {
                identity,
                kind,
                last: input.clone(),
                operation: Operation::Create,
            },
        );
        Ok((resource, grant))
    }
    fn validate(
        &self,
        reference: &SessionRef,
        input: &ChargingDataRequest,
        op: Operation,
    ) -> Result<Session, Error> {
        let session = self.sessions.get(reference).ok_or(Error::UnknownResource)?;
        if identity(input)? != session.identity {
            return Err(Error::InvalidRequest);
        }
        let usage = &input.multiple_unit_usage[0];
        if let Some(units) = &usage.requested_unit {
            if quantity(units)?.0 != session.kind {
                return Err(Error::InvalidRequest);
            }
        }
        for used in &usage.used_unit_container {
            let units = Units {
                total_volume: used.total_volume,
                time: used.time,
                service_specific_units: used.service_specific_units,
            };
            if quantity(&units)?.0 != session.kind {
                return Err(Error::InvalidRequest);
            }
        }
        if op == Operation::Release && usage.requested_unit.is_some() {
            return Err(Error::InvalidRequest);
        }
        let number = input.invocation_sequence_number;
        let last = session.last.invocation_sequence_number;
        if number == last {
            if session.operation != op || !same_invocation(&session.last, input) {
                return Err(Error::SequenceConflict);
            }
        } else {
            if session.operation == Operation::Release {
                return Err(Error::Closed);
            }
            if last.checked_add(1) != Some(number) {
                return Err(Error::SequenceConflict);
            }
        }
        Ok(session.clone())
    }
    /// Intermediate usage + quota; preserve server-granted unit and result.
    pub async fn update(
        &mut self,
        reference: &SessionRef,
        input: &ChargingDataRequest,
    ) -> Result<QuotaGrant, Error> {
        let mut session = self.validate(reference, input, Operation::Update)?;
        let reply = self
            .post(&format!("{}/update", reference.path()), input)
            .await?;
        if reply.status != StatusCode::OK {
            return Err(Error::HttpStatus(reply.status));
        }
        let grant = grant(input, session.kind, reply)?;
        session.operation = Operation::Update;
        session.last = input.clone();
        self.sessions.insert(reference.clone(), session);
        Ok(grant)
    }
    /// Final delta usage; successful release is HTTP 204 with no response body.
    pub async fn release(
        &mut self,
        reference: &SessionRef,
        input: &ChargingDataRequest,
    ) -> Result<(), Error> {
        let mut session = self.validate(reference, input, Operation::Release)?;
        let reply = self
            .post(&format!("{}/release", reference.path()), input)
            .await?;
        if reply.status != StatusCode::NO_CONTENT {
            return Err(Error::HttpStatus(reply.status));
        }
        if !reply.body.is_empty() {
            return Err(Error::InvalidResponse);
        }
        session.operation = Operation::Release;
        session.last = input.clone();
        self.sessions.insert(reference.clone(), session);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use icell_chf_sbi::{demo_engine, serve, MultipleUnitUsage, UsedUnit, LAB_SUBSCRIBER};
    use tokio::net::TcpListener;

    fn initial() -> ChargingDataRequest {
        ChargingDataRequest {
            subscriber_identifier: LAB_SUBSCRIBER.into(),
            nf_consumer_identification: NfIdentification {
                node_functionality: "SMF".into(),
                nf_name: "00000000-0000-4000-8000-000000000099".into(),
            },
            invocation_timestamp: "2026-12-31T00:00:00Z".into(),
            invocation_sequence_number: 1,
            charging_id: 1001,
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

    #[tokio::test]
    async fn actual_h2_create_update_release_and_replay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, demo_engine().unwrap()));
        let mut client = NchfClient::connect(addr).await.unwrap();
        let start = initial();
        let (reference, initial) = client.create(&start).await.unwrap();
        assert_eq!(initial.granted_unit.total_volume, Some(8000));
        let mut duplicate = start.clone();
        duplicate.retransmission_indicator = true;
        let (same, grant) = client.create(&duplicate).await.unwrap();
        assert_eq!(same, reference);
        assert_eq!(grant.granted_unit.total_volume, Some(8000));
        client.reconnect().await.unwrap();
        let mut update = start.clone();
        update.invocation_sequence_number = 2;
        update.multiple_unit_usage[0].requested_unit = Some(Units {
            total_volume: Some(7000),
            ..Units::default()
        });
        update.multiple_unit_usage[0].used_unit_container = vec![UsedUnit {
            local_sequence_number: 1,
            total_volume: Some(4000),
            time: None,
            service_specific_units: None,
        }];
        let grant = client.update(&reference, &update).await.unwrap();
        assert_eq!(grant.granted_unit.total_volume, Some(6000));
        assert_eq!(
            client
                .update(&reference, &update)
                .await
                .unwrap()
                .granted_unit,
            grant.granted_unit
        );
        let mut conflict = update.clone();
        conflict.multiple_unit_usage[0]
            .requested_unit
            .as_mut()
            .unwrap()
            .total_volume = Some(123);
        assert_eq!(
            client.update(&reference, &conflict).await,
            Err(Error::SequenceConflict)
        );
        let mut release = update.clone();
        release.invocation_sequence_number = 3;
        release.multiple_unit_usage[0].requested_unit = None;
        release.multiple_unit_usage[0].used_unit_container[0].local_sequence_number = 2;
        release.multiple_unit_usage[0].used_unit_container[0].total_volume = Some(1000);
        client.release(&reference, &release).await.unwrap();
        client.release(&reference, &release).await.unwrap();
        let mut later = update;
        later.invocation_sequence_number = 4;
        assert_eq!(client.update(&reference, &later).await, Err(Error::Closed));
        drop(client);
        server.abort();
    }
    #[tokio::test]
    async fn refuses_nonlocal_and_conflicting_locations() {
        assert!(matches!(
            NchfClient::connect("192.0.2.1:7778".parse().unwrap()).await,
            Err(Error::NonLocalEndpoint)
        ));
        let addr = "127.0.0.1:7778".parse().unwrap();
        let valid = format!("{CHARGING_DATA}/chf-123");
        assert_eq!(location_path(addr, &valid).unwrap().path(), valid);
        assert_eq!(
            location_path(addr, &format!("http://127.0.0.1:7778{valid}"))
                .unwrap()
                .path(),
            valid
        );
        for wrong in [
            format!("https://127.0.0.1:7778{valid}"),
            format!("http://127.0.0.1:9999{valid}"),
            format!("http://192.0.2.1:7778{valid}"),
            format!("{CHARGING_DATA}/.."),
            format!("{CHARGING_DATA}/foo%2fbar"),
            format!("{valid}?x=1"),
        ] {
            assert_eq!(location_path(addr, &wrong), Err(Error::UnsafeLocation));
        }
    }
}
