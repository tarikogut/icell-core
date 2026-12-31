//! One authenticated-by-caller, exact loopback PFCP measurement binding.
//! Total-octet delta subset of TS 29.244 Session Report Request/Response.
#![forbid(unsafe_code)]
use icell_charging::{BackendError, CreditBackend, Decision, Phase, Request, Unit};
use icell_pfcp::Header;
use std::{net::SocketAddrV4, time::Duration};
use tokio::{net::UdpSocket, time::timeout};
#[derive(Debug)]
pub enum Error {
    Wire,
    Unauthorized,
    Invalid,
    Charging(BackendError),
    Io(std::io::Error),
    Timeout,
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
const MAX: u64 = 1_000_000_000;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub cp_seid: u64,
    pub sequence: u32,
    pub urr: u32,
    pub report_sequence: u32,
    pub start: u32,
    pub end: u32,
    pub octets: u64,
    pub quota_trigger: bool,
}
fn put(dst: &mut Vec<u8>, kind: u16, body: &[u8]) {
    dst.extend_from_slice(&kind.to_be_bytes());
    dst.extend_from_slice(&(body.len() as u16).to_be_bytes());
    dst.extend_from_slice(body);
}
fn get<'a>(data: &mut &'a [u8], kind: u16, n: Option<usize>) -> Result<&'a [u8], Error> {
    if data.len() < 4 {
        return Err(Error::Wire);
    }
    let k = u16::from_be_bytes([data[0], data[1]]);
    let l = u16::from_be_bytes([data[2], data[3]]) as usize;
    if k != kind || n.is_some_and(|x| x != l) || data.len() < 4 + l {
        return Err(Error::Wire);
    }
    let v = &data[4..4 + l];
    *data = &data[4 + l..];
    Ok(v)
}
fn u32v(x: &[u8]) -> u32 {
    u32::from_be_bytes(x.try_into().expect("fixed IE length"))
}
impl Report {
    fn valid(&self) -> bool {
        self.cp_seid != 0
            && self.urr != 0
            && self.report_sequence < u32::MAX
            && self.start <= self.end
            && self.start != 0
            && self.octets <= MAX
    }
    pub fn encode(self) -> Result<Vec<u8>, Error> {
        if !self.valid() {
            return Err(Error::Invalid);
        }
        let mut group = vec![];
        put(&mut group, 81, &self.urr.to_be_bytes());
        put(&mut group, 104, &self.report_sequence.to_be_bytes());
        put(
            &mut group,
            63,
            if self.quota_trigger {
                &[0, 1, 0]
            } else {
                &[1, 0, 0]
            },
        );
        put(&mut group, 75, &self.start.to_be_bytes());
        put(&mut group, 76, &self.end.to_be_bytes());
        let mut total = vec![1];
        total.extend_from_slice(&self.octets.to_be_bytes());
        put(&mut group, 66, &total);
        let mut body = vec![];
        put(&mut body, 39, &[2]);
        put(&mut body, 80, &group);
        Header {
            message_type: 56,
            seid: Some(self.cp_seid),
            sequence: self.sequence,
            priority: None,
        }
        .encode(&body)
        .map_err(|_| Error::Wire)
    }
    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        if wire.len() > 256 {
            return Err(Error::Wire);
        }
        let (h, mut body) = Header::decode(wire).map_err(|_| Error::Wire)?;
        if h.message_type != 56 || h.priority.is_some() || get(&mut body, 39, Some(1))? != [2] {
            return Err(Error::Wire);
        }
        let mut group = get(&mut body, 80, None)?;
        if !body.is_empty() {
            return Err(Error::Wire);
        }
        let urr = u32v(get(&mut group, 81, Some(4))?);
        let report_sequence = u32v(get(&mut group, 104, Some(4))?);
        let quota_trigger = match get(&mut group, 63, Some(3))? {
            [0, 1, 0] => true,
            [1, 0, 0] => false,
            _ => return Err(Error::Wire),
        };
        let start = u32v(get(&mut group, 75, Some(4))?);
        let end = u32v(get(&mut group, 76, Some(4))?);
        let v = get(&mut group, 66, Some(9))?;
        if v[0] != 1 || !group.is_empty() {
            return Err(Error::Wire);
        }
        let r = Self {
            cp_seid: h.seid.ok_or(Error::Wire)?,
            sequence: h.sequence,
            urr,
            report_sequence,
            start,
            end,
            octets: u64::from_be_bytes(v[1..].try_into().map_err(|_| Error::Wire)?),
            quota_trigger,
        };
        if !r.valid() || r.encode()? != wire {
            return Err(Error::Wire);
        }
        Ok(r)
    }
}
pub fn ack(wire: &[u8], up_seid: u64, sequence: u32) -> Result<bool, Error> {
    let (h, mut b) = Header::decode(wire).map_err(|_| Error::Wire)?;
    if h.message_type != 57
        || h.seid != Some(up_seid)
        || h.priority.is_some()
        || h.sequence != sequence
    {
        return Err(Error::Wire);
    }
    let cause = get(&mut b, 19, Some(1))?;
    if !b.is_empty() {
        return Err(Error::Wire);
    }
    match cause[0] {
        1 => Ok(true),
        64 => Ok(false),
        _ => Err(Error::Wire),
    }
}
fn response(up_seid: u64, sequence: u32, accepted: bool) -> Result<Vec<u8>, Error> {
    let mut b = vec![];
    put(&mut b, 19, &[if accepted { 1 } else { 64 }]);
    Header {
        message_type: 57,
        seid: Some(up_seid),
        sequence,
        priority: None,
    }
    .encode(&b)
    .map_err(|_| Error::Wire)
}
#[derive(Clone)]
pub struct Binding {
    pub peer: SocketAddrV4,
    pub cp_seid: u64,
    pub up_seid: u64,
    pub urr: u32,
    /// Stable trusted unique session epoch, persisted in caller's session profile.
    pub epoch: String,
    pub tenant: String,
    pub subscriber: String,
    pub rating_group: u32,
    pub quota: u64,
}
pub struct Bridge {
    b: Binding,
    id: String,
}
fn safe(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}
impl Bridge {
    pub fn new(b: Binding) -> Result<Self, Error> {
        if !b.peer.ip().is_loopback()
            || b.peer.port() == 0
            || b.cp_seid == 0
            || b.up_seid == 0
            || b.urr == 0
            || b.rating_group == 0
            || !(1..=MAX).contains(&b.quota)
            || !safe(&b.epoch, 64)
            || !safe(&b.tenant, 40)
            || !safe(&b.subscriber, 64)
        {
            return Err(Error::Invalid);
        }
        let id = format!(
            "pfcp:{}:{}:{}:{}:{}",
            b.tenant, b.epoch, b.cp_seid, b.up_seid, b.urr
        );
        Ok(Self { b, id })
    }
    fn credit(&self, phase: Phase, number: u32, used: u64, requested: u64) -> Request {
        Request {
            session_id: self.id.clone(),
            subscriber: self.b.subscriber.clone(),
            rating_group: self.b.rating_group,
            unit: Unit::Octets,
            phase,
            number,
            used,
            requested,
        }
    }
    pub async fn reserve<B: CreditBackend>(&self, backend: &mut B) -> Result<Decision, Error> {
        backend
            .submit(self.credit(Phase::Initial, 0, 0, self.b.quota))
            .await
            .map_err(Error::Charging)
    }
    /// No unsolicited termination mapping: final delta comes from trusted deletion
    /// procedure caller. Report UR-SEQN begins at zero; charging sequence begins at one.
    pub async fn finish<B: CreditBackend>(
        &self,
        backend: &mut B,
        report_sequence: u32,
        final_octets: u64,
    ) -> Result<Decision, Error> {
        let n = report_sequence.checked_add(1).ok_or(Error::Invalid)?;
        if final_octets > MAX {
            return Err(Error::Invalid);
        }
        backend
            .submit(self.credit(Phase::Terminate, n, final_octets, 0))
            .await
            .map_err(Error::Charging)
    }
    pub async fn apply<B: CreditBackend>(
        &self,
        backend: &mut B,
        peer: SocketAddrV4,
        report: Report,
    ) -> Result<Decision, Error> {
        if peer != self.b.peer || report.cp_seid != self.b.cp_seid || report.urr != self.b.urr {
            return Err(Error::Unauthorized);
        }
        if !report.valid() {
            return Err(Error::Invalid);
        }
        backend
            .submit(self.credit(
                Phase::Update,
                report.report_sequence + 1,
                report.octets,
                self.b.quota,
            ))
            .await
            .map_err(Error::Charging)
    }
    /// Reply only after atomic backend submit. A lost response is retried by the
    /// peer with identical measurement; PG deduplicates last sequence and delta.
    /// Return grant separately to local CP; standard PFCP ack carries only cause.
    pub async fn receive_once<B: CreditBackend>(
        &self,
        backend: &mut B,
        socket: &UdpSocket,
    ) -> Result<Decision, Error> {
        if !socket.local_addr()?.ip().is_loopback() {
            return Err(Error::Unauthorized);
        }
        let mut b = [0; 257];
        let (n, peer) = timeout(Duration::from_secs(2), socket.recv_from(&mut b))
            .await
            .map_err(|_| Error::Timeout)??;
        let std::net::SocketAddr::V4(peer) = peer else {
            return Err(Error::Unauthorized);
        };
        if peer != self.b.peer {
            return Err(Error::Unauthorized);
        }
        let report = Report::decode(&b[..n])?;
        let result = self.apply(backend, peer, report).await;
        let ack = response(self.b.up_seid, report.sequence, result.is_ok())?;
        socket.send_to(&ack, peer).await?;
        result
    }
}

/// Nchf interface does not return ledger balances. Keep the wire quota result
/// separate from direct PostgreSQL Decision and never synthesize money values.
pub mod sbi {
    use super::*;
    use icell_chf_sbi::{
        ChargingDataRequest, MultipleUnitUsage, NfIdentification, Units, UsedUnit,
    };
    use icell_nchf_client::{NchfClient, QuotaGrant, SessionRef};
    pub struct SbiBridge {
        bridge: Bridge,
        start: ChargingDataRequest,
        resource: SessionRef,
    }
    #[derive(Debug)]
    pub enum SbiError {
        Pfcp(Error),
        Nchf(icell_nchf_client::Error),
    }
    impl From<Error> for SbiError {
        fn from(e: Error) -> Self {
            Self::Pfcp(e)
        }
    }
    impl From<icell_nchf_client::Error> for SbiError {
        fn from(e: icell_nchf_client::Error) -> Self {
            Self::Nchf(e)
        }
    }
    fn timestamp(ntp: u32) -> String {
        // NTP era zero; lab timestamps only. No wall-clock or era inference.
        chrono::DateTime::from_timestamp(i64::from(ntp) - 2_208_988_800, 0)
            .expect("u32 NTP era 0 seconds")
            .to_rfc3339()
    }
    impl SbiBridge {
        pub async fn reserve(
            bridge: Bridge,
            client: &mut NchfClient,
            nf_uuid: &str,
            charging_id: u32,
            ntp: u32,
        ) -> Result<(Self, QuotaGrant), SbiError> {
            if ntp == 0 || charging_id == 0 {
                return Err(Error::Invalid.into());
            }
            let start = ChargingDataRequest {
                subscriber_identifier: bridge.b.subscriber.clone(),
                nf_consumer_identification: NfIdentification {
                    node_functionality: "SMF".into(),
                    nf_name: nf_uuid.into(),
                },
                invocation_timestamp: timestamp(ntp),
                invocation_sequence_number: 0,
                charging_id,
                multiple_unit_usage: vec![MultipleUnitUsage {
                    rating_group: bridge.b.rating_group,
                    requested_unit: Some(Units {
                        total_volume: Some(bridge.b.quota),
                        ..Units::default()
                    }),
                    used_unit_container: vec![],
                }],
                retransmission_indicator: false,
            };
            let (resource, grant) = client.create(&start).await?;
            Ok((
                Self {
                    bridge,
                    start,
                    resource,
                },
                grant,
            ))
        }
        fn input(
            &self,
            report_sequence: u32,
            octets: u64,
            ntp: u32,
            release: bool,
        ) -> Result<ChargingDataRequest, Error> {
            let n = report_sequence.checked_add(1).ok_or(Error::Invalid)?;
            if octets > MAX || ntp == 0 {
                return Err(Error::Invalid);
            }
            let mut next = self.start.clone();
            next.invocation_timestamp = timestamp(ntp);
            next.invocation_sequence_number = n;
            let u = &mut next.multiple_unit_usage[0];
            u.used_unit_container = vec![UsedUnit {
                local_sequence_number: n,
                total_volume: Some(octets),
                time: None,
                service_specific_units: None,
            }];
            if release {
                u.requested_unit = None
            }
            Ok(next)
        }
        pub async fn apply(
            &self,
            client: &mut NchfClient,
            peer: SocketAddrV4,
            report: Report,
        ) -> Result<QuotaGrant, SbiError> {
            if peer != self.bridge.b.peer
                || report.cp_seid != self.bridge.b.cp_seid
                || report.urr != self.bridge.b.urr
                || !report.valid()
            {
                return Err(Error::Unauthorized.into());
            }
            let req = self.input(report.report_sequence, report.octets, report.end, false)?;
            Ok(client.update(&self.resource, &req).await?)
        }
        pub async fn finish(
            &self,
            client: &mut NchfClient,
            report_sequence: u32,
            octets: u64,
            ntp: u32,
        ) -> Result<(), SbiError> {
            Ok(client
                .release(
                    &self.resource,
                    &self.input(report_sequence, octets, ntp, true)?,
                )
                .await?)
        }
        pub async fn receive_once(
            &self,
            client: &mut NchfClient,
            socket: &UdpSocket,
        ) -> Result<QuotaGrant, SbiError> {
            if !socket.local_addr().map_err(Error::Io)?.ip().is_loopback() {
                return Err(Error::Unauthorized.into());
            }
            let mut b = [0; 257];
            let (n, peer) = timeout(Duration::from_secs(2), socket.recv_from(&mut b))
                .await
                .map_err(|_| Error::Timeout)?
                .map_err(Error::Io)?;
            let std::net::SocketAddr::V4(peer) = peer else {
                return Err(Error::Unauthorized.into());
            };
            if peer != self.bridge.b.peer {
                return Err(Error::Unauthorized.into());
            }
            let report = Report::decode(&b[..n])?;
            let result = self.apply(client, peer, report).await;
            let ack = response(self.bridge.b.up_seid, report.sequence, result.is_ok())?;
            socket.send_to(&ack, peer).await.map_err(Error::Io)?;
            result
        }
    }
}
