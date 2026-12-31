//! Strict offline Diameter credit-control subset, RFC 8506.
//! No peer transport, commercial rating policy, or ECE interoperability claim.
use diameter::{parse_avps, Avp, Header, Message};

pub const APPLICATION: u32 = 4;
pub const COMMAND: u32 = 272;
const AUTH_APP: u32 = 258;
const SESSION: u32 = 263;
const ORIGIN_HOST: u32 = 264;
const ORIGIN_REALM: u32 = 296;
const DEST_REALM: u32 = 283;
const RESULT: u32 = 268;
const REQUEST_NUMBER: u32 = 415;
const REQUEST_TYPE: u32 = 416;
const SERVICE_CONTEXT: u32 = 461;
const MULTI_INDICATOR: u32 = 455;
const MSCC: u32 = 456;
const RATING_GROUP: u32 = 432;
const REQUESTED: u32 = 437;
const USED: u32 = 446;
const GRANTED: u32 = 431;
const SUBSCRIPTION: u32 = 443;
const SUBSCRIPTION_TYPE: u32 = 450;
const SUBSCRIPTION_DATA: u32 = 444;
const TOTAL_OCTETS: u32 = 421;
const TIME: u32 = 420;
const EVENTS: u32 = 417;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Wire(diameter::Error),
    Command,
    Missing(u32),
    Duplicate(u32),
    Value(u32),
    Unsupported(u32),
    Inconsistent,
}
impl From<diameter::Error> for Error {
    fn from(e: diameter::Error) -> Self {
        Self::Wire(e)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestType {
    Initial = 1,
    Update = 2,
    Termination = 3,
}
impl RequestType {
    fn decode(v: u32) -> Result<Self, Error> {
        match v {
            1 => Ok(Self::Initial),
            2 => Ok(Self::Update),
            3 => Ok(Self::Termination),
            _ => Err(Error::Value(REQUEST_TYPE)),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    Octets(u64),
    Seconds(u32),
    Events(u64),
}
impl Unit {
    fn same(self, other: Self) -> bool {
        std::mem::discriminant(&self) == std::mem::discriminant(&other)
    }
    fn encode(self) -> Vec<u8> {
        match self {
            Self::Octets(v) => encode_avps(vec![Owned::u64(TOTAL_OCTETS, v)]),
            Self::Seconds(v) => encode_avps(vec![Owned::u32(TIME, v)]),
            Self::Events(v) => encode_avps(vec![Owned::u64(EVENTS, v)]),
        }
    }
    fn decode(a: &Avp<'_>) -> Result<Self, Error> {
        let avps = parse_avps(a.data)?;
        strict(&avps, &[TOTAL_OCTETS, TIME, EVENTS])?;
        if avps.len() != 1 {
            return Err(Error::Inconsistent);
        }
        let unit = &avps[0];
        match unit.code {
            TOTAL_OCTETS => Ok(Self::Octets(u64::from_be_bytes(
                unit.data
                    .try_into()
                    .map_err(|_| Error::Value(TOTAL_OCTETS))?,
            ))),
            EVENTS => Ok(Self::Events(u64::from_be_bytes(
                unit.data.try_into().map_err(|_| Error::Value(EVENTS))?,
            ))),
            TIME => Ok(Self::Seconds(uint(unit)?)),
            _ => Err(Error::Unsupported(unit.code)),
        }
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Subscription {
    pub kind: u32,
    pub data: String,
}
impl Subscription {
    fn validate(&self) -> Result<(), Error> {
        // Only explicit IMSI or NAI identifier in this lab profile.
        if !matches!(self.kind, 1 | 3)
            || !valid_text(&self.data)
            || self.kind == 1
                && (!(5..=15).contains(&self.data.len())
                    || !self.data.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(Error::Value(SUBSCRIPTION_DATA));
        }
        Ok(())
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub hop_by_hop: u32,
    pub end_to_end: u32,
    pub retransmitted: bool,
    pub session_id: String,
    pub origin_host: String,
    pub origin_realm: String,
    pub destination_realm: String,
    pub service_context: String,
    pub request_type: RequestType,
    pub number: u32,
    pub subscription: Subscription,
    pub rating_group: u32,
    pub requested: Option<Unit>,
    pub used: Option<Unit>,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Answer {
    pub hop_by_hop: u32,
    pub end_to_end: u32,
    pub session_id: String,
    pub origin_host: String,
    pub origin_realm: String,
    pub request_type: RequestType,
    pub number: u32,
    pub result_code: u32,
    pub rating_group: u32,
    pub granted: Option<Unit>,
}
fn valid_text(v: &str) -> bool {
    !v.is_empty() && v.len() <= 512 && v.bytes().all(|b| b.is_ascii_graphic())
}
fn text(a: &Avp<'_>) -> Result<String, Error> {
    let s = std::str::from_utf8(a.data).map_err(|_| Error::Value(a.code))?;
    if !valid_text(s) {
        return Err(Error::Value(a.code));
    }
    Ok(s.into())
}
fn uint(a: &Avp<'_>) -> Result<u32, Error> {
    a.unsigned32().map_err(|_| Error::Value(a.code))
}
fn one<'a, 'b>(avps: &'a [Avp<'b>], code: u32) -> Result<&'a Avp<'b>, Error> {
    optional(avps, code)?.ok_or(Error::Missing(code))
}
fn optional<'a, 'b>(avps: &'a [Avp<'b>], code: u32) -> Result<Option<&'a Avp<'b>>, Error> {
    let mut i = avps.iter().filter(|a| a.code == code && a.vendor.is_none());
    let first = i.next();
    if i.next().is_some() {
        return Err(Error::Duplicate(code));
    }
    Ok(first)
}
// Deliberately reject all fields outside the supported profile, even if optional,
// to avoid silently ignoring fields affecting charging (tariff changes, pools).
fn strict(avps: &[Avp<'_>], allowed: &[u32]) -> Result<(), Error> {
    for a in avps {
        if a.vendor.is_some() || !allowed.contains(&a.code) {
            return Err(Error::Unsupported(a.code));
        }
        if !a.mandatory {
            return Err(Error::Value(a.code));
        }
        one(avps, a.code)?;
    }
    Ok(())
}
fn validate_header(h: &Header, request: bool) -> Result<(), Error> {
    if h.application != APPLICATION
        || h.command != COMMAND
        || h.request() != request
        || h.flags & 0x40 == 0
        || h.flags & 0x20 != 0
    {
        return Err(Error::Command);
    }
    Ok(())
}
fn valid_seq(t: RequestType, n: u32) -> bool {
    match t {
        RequestType::Initial => n == 0,
        _ => n != 0,
    }
}

struct Owned {
    code: u32,
    data: Vec<u8>,
}
impl Owned {
    fn u32(code: u32, v: u32) -> Self {
        Self {
            code,
            data: v.to_be_bytes().to_vec(),
        }
    }
    fn u64(code: u32, v: u64) -> Self {
        Self {
            code,
            data: v.to_be_bytes().to_vec(),
        }
    }
    fn text(code: u32, v: &str) -> Self {
        Self {
            code,
            data: v.as_bytes().to_vec(),
        }
    }
    fn group(code: u32, v: Vec<Owned>) -> Self {
        Self {
            code,
            data: encode_avps(v),
        }
    }
}
fn encode_avps(v: Vec<Owned>) -> Vec<u8> {
    let mut out = Vec::new();
    for a in v {
        let n = (8 + a.data.len()) as u32;
        out.extend_from_slice(&a.code.to_be_bytes());
        out.push(0x40);
        out.extend_from_slice(&n.to_be_bytes()[1..]);
        out.extend_from_slice(&a.data);
        out.resize((out.len() + 3) & !3, 0);
    }
    out
}
fn encode_message(h: Header, v: Vec<Owned>) -> Result<Vec<u8>, Error> {
    let m = Message {
        header: h,
        avps: v
            .iter()
            .map(|a| Avp {
                code: a.code,
                mandatory: true,
                vendor: None,
                data: &a.data,
            })
            .collect(),
    };
    Ok(m.encode()?)
}
fn fields(s: &str, host: &str, realm: &str, t: RequestType, n: u32) -> Result<Vec<Owned>, Error> {
    if !valid_text(s) || !valid_text(host) || !valid_text(realm) || !valid_seq(t, n) {
        return Err(Error::Inconsistent);
    }
    Ok(vec![
        Owned::text(SESSION, s),
        Owned::u32(AUTH_APP, APPLICATION),
        Owned::text(ORIGIN_HOST, host),
        Owned::text(ORIGIN_REALM, realm),
        Owned::u32(REQUEST_TYPE, t as u32),
        Owned::u32(REQUEST_NUMBER, n),
    ])
}

impl Request {
    fn validate(&self) -> Result<(), Error> {
        self.subscription.validate()?;
        if !valid_text(&self.destination_realm)
            || !valid_text(&self.service_context)
            || self.rating_group == 0
            || !valid_seq(self.request_type, self.number)
        {
            return Err(Error::Inconsistent);
        }
        match self.request_type {
            RequestType::Initial if self.requested.is_none() || self.used.is_some() => {
                return Err(Error::Inconsistent)
            }
            RequestType::Update if self.requested.is_none() || self.used.is_none() => {
                return Err(Error::Inconsistent)
            }
            RequestType::Termination if self.requested.is_some() || self.used.is_none() => {
                return Err(Error::Inconsistent)
            }
            _ => {}
        }
        if let (Some(a), Some(b)) = (self.requested, self.used) {
            if !a.same(b) {
                return Err(Error::Inconsistent);
            }
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut v = fields(
            &self.session_id,
            &self.origin_host,
            &self.origin_realm,
            self.request_type,
            self.number,
        )?;
        v.extend([
            Owned::text(DEST_REALM, &self.destination_realm),
            Owned::text(SERVICE_CONTEXT, &self.service_context),
            Owned::group(
                SUBSCRIPTION,
                vec![
                    Owned::u32(SUBSCRIPTION_TYPE, self.subscription.kind),
                    Owned::text(SUBSCRIPTION_DATA, &self.subscription.data),
                ],
            ),
        ]);
        if self.request_type == RequestType::Initial {
            v.push(Owned::u32(MULTI_INDICATOR, 1));
        }
        let mut m = vec![Owned::u32(RATING_GROUP, self.rating_group)];
        if let Some(q) = self.requested {
            m.push(Owned {
                code: REQUESTED,
                data: q.encode(),
            });
        }
        if let Some(q) = self.used {
            m.push(Owned {
                code: USED,
                data: q.encode(),
            });
        }
        v.push(Owned::group(MSCC, m));
        encode_message(
            Header {
                flags: 0xc0 | (if self.retransmitted { 0x10 } else { 0 }),
                command: COMMAND,
                application: APPLICATION,
                hop_by_hop: self.hop_by_hop,
                end_to_end: self.end_to_end,
            },
            v,
        )
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        let m = Message::parse(raw)?;
        validate_header(&m.header, true)?;
        let a = &m.avps;
        strict(
            a,
            &[
                SESSION,
                AUTH_APP,
                ORIGIN_HOST,
                ORIGIN_REALM,
                DEST_REALM,
                SERVICE_CONTEXT,
                REQUEST_TYPE,
                REQUEST_NUMBER,
                SUBSCRIPTION,
                MULTI_INDICATOR,
                MSCC,
            ],
        )?;
        if uint(one(a, AUTH_APP)?)? != APPLICATION {
            return Err(Error::Value(AUTH_APP));
        }
        let typ = RequestType::decode(uint(one(a, REQUEST_TYPE)?)?)?;
        let indicator = optional(a, MULTI_INDICATOR)?.map(uint).transpose()?;
        if indicator.is_some_and(|v| v != 1) || typ == RequestType::Initial && indicator != Some(1)
        {
            return Err(Error::Value(MULTI_INDICATOR));
        }
        let sub = parse_avps(one(a, SUBSCRIPTION)?.data)?;
        strict(&sub, &[SUBSCRIPTION_DATA, SUBSCRIPTION_TYPE])?;
        let mscc = parse_avps(one(a, MSCC)?.data)?;
        strict(&mscc, &[RATING_GROUP, USED, REQUESTED])?;
        let req = Self {
            hop_by_hop: m.header.hop_by_hop,
            end_to_end: m.header.end_to_end,
            retransmitted: m.header.flags & 0x10 != 0,
            session_id: text(one(a, SESSION)?)?,
            origin_host: text(one(a, ORIGIN_HOST)?)?,
            origin_realm: text(one(a, ORIGIN_REALM)?)?,
            destination_realm: text(one(a, DEST_REALM)?)?,
            service_context: text(one(a, SERVICE_CONTEXT)?)?,
            request_type: typ,
            number: uint(one(a, REQUEST_NUMBER)?)?,
            subscription: Subscription {
                kind: uint(one(&sub, SUBSCRIPTION_TYPE)?)?,
                data: text(one(&sub, SUBSCRIPTION_DATA)?)?,
            },
            rating_group: uint(one(&mscc, RATING_GROUP)?)?,
            requested: optional(&mscc, REQUESTED)?.map(Unit::decode).transpose()?,
            used: optional(&mscc, USED)?.map(Unit::decode).transpose()?,
        };
        req.validate()?;
        Ok(req)
    }
}
impl Answer {
    fn validate(&self) -> Result<(), Error> {
        if !(1000..6000).contains(&self.result_code)
            || self.rating_group == 0
            || self.result_code != 2001 && self.granted.is_some()
            || self.request_type == RequestType::Termination && self.granted.is_some()
        {
            return Err(Error::Inconsistent);
        }
        Ok(())
    }
    pub fn for_request(
        req: &Request,
        origin_host: &str,
        origin_realm: &str,
        result_code: u32,
        granted: Option<Unit>,
    ) -> Result<Self, Error> {
        req.validate()?;
        if let Some(g) = granted {
            if !req.requested.is_some_and(|q| q.same(g)) {
                return Err(Error::Inconsistent);
            }
        }
        let a = Self {
            hop_by_hop: req.hop_by_hop,
            end_to_end: req.end_to_end,
            session_id: req.session_id.clone(),
            origin_host: origin_host.into(),
            origin_realm: origin_realm.into(),
            request_type: req.request_type,
            number: req.number,
            result_code,
            rating_group: req.rating_group,
            granted,
        };
        a.validate()?;
        Ok(a)
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut v = fields(
            &self.session_id,
            &self.origin_host,
            &self.origin_realm,
            self.request_type,
            self.number,
        )?;
        v.push(Owned::u32(RESULT, self.result_code));
        let mut m = vec![Owned::u32(RATING_GROUP, self.rating_group)];
        if let Some(q) = self.granted {
            m.push(Owned {
                code: GRANTED,
                data: q.encode(),
            });
        }
        v.push(Owned::group(MSCC, m));
        encode_message(
            Header {
                flags: 0x40,
                command: COMMAND,
                application: APPLICATION,
                hop_by_hop: self.hop_by_hop,
                end_to_end: self.end_to_end,
            },
            v,
        )
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        let m = Message::parse(raw)?;
        validate_header(&m.header, false)?;
        let a = &m.avps;
        strict(
            a,
            &[
                SESSION,
                AUTH_APP,
                ORIGIN_HOST,
                ORIGIN_REALM,
                RESULT,
                REQUEST_TYPE,
                REQUEST_NUMBER,
                MSCC,
            ],
        )?;
        if uint(one(a, AUTH_APP)?)? != APPLICATION {
            return Err(Error::Value(AUTH_APP));
        }
        let mscc = parse_avps(one(a, MSCC)?.data)?;
        strict(&mscc, &[GRANTED, RATING_GROUP])?;
        let ans = Self {
            hop_by_hop: m.header.hop_by_hop,
            end_to_end: m.header.end_to_end,
            session_id: text(one(a, SESSION)?)?,
            origin_host: text(one(a, ORIGIN_HOST)?)?,
            origin_realm: text(one(a, ORIGIN_REALM)?)?,
            request_type: RequestType::decode(uint(one(a, REQUEST_TYPE)?)?)?,
            number: uint(one(a, REQUEST_NUMBER)?)?,
            result_code: uint(one(a, RESULT)?)?,
            rating_group: uint(one(&mscc, RATING_GROUP)?)?,
            granted: optional(&mscc, GRANTED)?.map(Unit::decode).transpose()?,
        };
        if !valid_seq(ans.request_type, ans.number) {
            return Err(Error::Inconsistent);
        }
        ans.validate()?;
        Ok(ans)
    }
}

pub mod adapter {
    //! In-process adapter. Identity, peer and rating context come from a trusted
    //! caller; a decoded CCR is not evidence of authorization.
    use super::*;
    use icell_charging as charging;
    pub const SUCCESS: u32 = 2001;
    pub const CREDIT_LIMIT: u32 = 4012;
    pub const UNKNOWN_USER: u32 = 5030;
    pub const SERVICE_DENIED: u32 = 4010;
    pub const UNABLE_TO_COMPLY: u32 = 5012;
    pub struct TrustedContext<'a> {
        pub origin_host: &'a str,
        pub origin_realm: &'a str,
        pub destination_realm: &'a str,
        pub service_context: &'a str,
        pub subscription_kind: u32,
        pub subscription_data: &'a str,
        pub account: &'a str,
        pub rating_group: u32,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AdapterError {
        Wire(Error),
        Unauthorized,
    }
    impl From<Error> for AdapterError {
        fn from(e: Error) -> Self {
            Self::Wire(e)
        }
    }
    fn units(q: Unit) -> (charging::Unit, u64) {
        match q {
            Unit::Octets(v) => (charging::Unit::Octets, v),
            Unit::Seconds(v) => (charging::Unit::Seconds, v.into()),
            Unit::Events(v) => (charging::Unit::Events, v),
        }
    }
    fn grant(q: Unit, value: u64) -> Result<Unit, Error> {
        match q {
            Unit::Octets(_) => Ok(Unit::Octets(value)),
            Unit::Seconds(_) => Ok(Unit::Seconds(
                value.try_into().map_err(|_| Error::Inconsistent)?,
            )),
            Unit::Events(_) => Ok(Unit::Events(value)),
        }
    }
    fn prepare(
        wire: &[u8],
        ctx: &TrustedContext<'_>,
        server_host: &str,
        server_realm: &str,
    ) -> Result<(Request, charging::Request), AdapterError> {
        let req = Request::decode(wire)?;
        if req.origin_host != ctx.origin_host
            || req.origin_realm != ctx.origin_realm
            || req.destination_realm != ctx.destination_realm
            || req.destination_realm != server_realm
            || req.service_context != ctx.service_context
            || req.subscription.kind != ctx.subscription_kind
            || req.subscription.data != ctx.subscription_data
            || req.rating_group != ctx.rating_group
            || ctx.account.is_empty()
        {
            return Err(AdapterError::Unauthorized);
        }
        // Prove that a response can be encoded before applying an irreversible charge.
        Answer::for_request(&req, server_host, server_realm, SERVICE_DENIED, None)?.encode()?;
        let q = req.requested.or(req.used).ok_or(Error::Inconsistent)?;
        let (unit, _) = units(q);
        let requested = req.requested.map(|x| units(x).1).unwrap_or(0);
        let used = req.used.map(|x| units(x).1).unwrap_or(0);
        // Origin-qualified session namespace; no ambiguity even with separators.
        let session_id = format!(
            "{}:{}{}",
            req.origin_host.len(),
            req.origin_host,
            req.session_id
        );
        let phase = match req.request_type {
            RequestType::Initial => charging::Phase::Initial,
            RequestType::Update => charging::Phase::Update,
            RequestType::Termination => charging::Phase::Terminate,
        };
        let charge = charging::Request {
            session_id,
            subscriber: ctx.account.to_owned(),
            rating_group: req.rating_group,
            unit,
            phase,
            number: req.number,
            used,
            requested,
        };
        Ok((req, charge))
    }
    fn finish(
        req: Request,
        charge: &charging::Request,
        result: Result<charging::Decision, charging::BackendError>,
        server_host: &str,
        server_realm: &str,
    ) -> Result<Vec<u8>, AdapterError> {
        let requested = charge.requested;
        let q = req.requested.or(req.used).ok_or(Error::Inconsistent)?;
        let (code, granted) = match result {
            Ok(d) => {
                if d.granted > requested {
                    return Err(Error::Inconsistent.into());
                }
                if req.request_type != RequestType::Termination && d.granted == 0 && d.exhausted {
                    (CREDIT_LIMIT, None)
                } else if req.request_type != RequestType::Termination && d.granted == 0 {
                    (SERVICE_DENIED, None)
                } else if req.request_type == RequestType::Termination {
                    (SUCCESS, None)
                } else {
                    (SUCCESS, Some(grant(q, d.granted)?))
                }
            }
            Err(charging::BackendError::Domain(charging::Error::InsufficientCredit)) => {
                (CREDIT_LIMIT, None)
            }
            Err(charging::BackendError::Domain(charging::Error::UnknownSubscriber)) => {
                (UNKNOWN_USER, None)
            }
            Err(charging::BackendError::Unavailable) => (UNABLE_TO_COMPLY, None),
            // A full RFC error answer with Failed-AVP and other detailed
            // diagnostics is outside this strict codec; fail safely with denial.
            Err(_) => (SERVICE_DENIED, None),
        };
        Ok(Answer::for_request(&req, server_host, server_realm, code, granted)?.encode()?)
    }
    /// Synchronous in-memory compatibility path.
    pub fn handle(
        engine: &mut charging::Engine,
        wire: &[u8],
        ctx: &TrustedContext<'_>,
        server_host: &str,
        server_realm: &str,
    ) -> Result<Vec<u8>, AdapterError> {
        let (req, charge) = prepare(wire, ctx, server_host, server_realm)?;
        let result = engine
            .apply(charge.clone())
            .map_err(charging::BackendError::Domain);
        finish(req, &charge, result, server_host, server_realm)
    }
    /// Async backend-neutral path. The caller establishes trusted origin and
    /// account policy out of band; no network authentication is performed.
    /// Unavailable/uncertain storage yields 5012, never insufficient credit.
    pub async fn handle_async<B: charging::CreditBackend>(
        engine: &mut B,
        wire: &[u8],
        ctx: &TrustedContext<'_>,
        server_host: &str,
        server_realm: &str,
    ) -> Result<Vec<u8>, AdapterError> {
        let (req, charge) = prepare(wire, ctx, server_host, server_realm)?;
        let result = engine.submit(charge.clone()).await;
        finish(req, &charge, result, server_host, server_realm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn initial() -> Request {
        Request {
            hop_by_hop: 0x12345678,
            end_to_end: 0x01020304,
            retransmitted: false,
            session_id: "client.invalid;1;1".into(),
            origin_host: "client.invalid".into(),
            origin_realm: "lab.invalid".into(),
            destination_realm: "ocs.invalid".into(),
            service_context: "lab@icell.invalid".into(),
            request_type: RequestType::Initial,
            number: 0,
            subscription: Subscription {
                kind: 1,
                data: "001010000000001".into(),
            },
            rating_group: 42,
            requested: Some(Unit::Octets(100)),
            used: None,
        }
    }
    #[test]
    fn independent_unit_fixture() {
        let data = [0, 0, 1, 165, 0x40, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0x01, 0x00];
        let group = Avp {
            code: REQUESTED,
            mandatory: true,
            vendor: None,
            data: &data,
        };
        assert_eq!(Unit::decode(&group), Ok(Unit::Octets(256)));
        assert_eq!(Unit::Octets(256).encode(), data);
    }
    #[test]
    fn roundtrip_initial_and_answer() {
        let r = initial();
        let wire = r.encode().unwrap();
        assert_eq!(&wire[4..12], &[0xc0, 0, 1, 16, 0, 0, 0, 4]);
        assert!(Request::decode(&wire).unwrap() == r);
        let a = Answer::for_request(
            &r,
            "ocs.invalid",
            "ocs.invalid",
            2001,
            Some(Unit::Octets(75)),
        )
        .unwrap();
        assert!(Answer::decode(&a.encode().unwrap()).unwrap() == a);
    }
    #[test]
    fn update_and_termination_and_seconds_events() {
        let mut r = initial();
        r.request_type = RequestType::Update;
        r.number = 1;
        r.requested = Some(Unit::Seconds(15));
        r.used = Some(Unit::Seconds(3));
        assert!(Request::decode(&r.encode().unwrap()).unwrap() == r);
        r.request_type = RequestType::Termination;
        r.number = 2;
        r.requested = None;
        r.used = Some(Unit::Events(1));
        assert!(Request::decode(&r.encode().unwrap()).unwrap() == r);
        assert!(Answer::for_request(&r, "ocs.invalid", "ocs.invalid", 2001, None).is_ok());
    }
    #[test]
    fn rejects_mixed_units_and_bad_seq_and_wrong_app() {
        let mut r = initial();
        r.number = 1;
        assert!(r.encode().is_err());
        r.number = 0;
        r.used = Some(Unit::Octets(2));
        assert!(r.encode().is_err());
        r.number = 1;
        r.request_type = RequestType::Update;
        r.used = Some(Unit::Seconds(2));
        assert!(r.encode().is_err());
        let mut raw = initial().encode().unwrap();
        raw[11] = 3;
        assert!(matches!(Request::decode(&raw), Err(Error::Command)));
    }
    #[test]
    fn rejects_truncation_and_extra_avps() {
        let wire = initial().encode().unwrap();
        for i in 0..wire.len() {
            assert!(Request::decode(&wire[..i]).is_err());
        }
        let mut m = Message::parse(&wire).unwrap();
        m.avps.push(Avp {
            code: SESSION,
            mandatory: true,
            vendor: None,
            data: b"duplicate",
        });
        assert!(matches!(
            Request::decode(&m.encode().unwrap()),
            Err(Error::Duplicate(SESSION))
        ));
        m.avps.pop();
        m.avps.push(Avp {
            code: 999,
            mandatory: false,
            vendor: None,
            data: b"unknown",
        });
        assert!(matches!(
            Request::decode(&m.encode().unwrap()),
            Err(Error::Unsupported(999))
        ));
    }
    #[test]
    fn rejects_failure_with_grant() {
        let req = initial();
        assert!(Answer::for_request(
            &req,
            "ocs.invalid",
            "ocs.invalid",
            4012,
            Some(Unit::Octets(1))
        )
        .is_err());
        assert!(Answer::for_request(
            &req,
            "ocs.invalid",
            "ocs.invalid",
            2001,
            Some(Unit::Seconds(1))
        )
        .is_err());
    }
    #[test]
    fn trusted_adapter_reservation_and_retransmission() {
        let mut engine = icell_charging::Engine::new(2, 8);
        engine.provision("test-account", 70).unwrap();
        engine.tariff(42, icell_charging::Unit::Octets, 1).unwrap();
        let mut r = initial();
        let ctx = adapter::TrustedContext {
            origin_host: "client.invalid",
            origin_realm: "lab.invalid",
            destination_realm: "ocs.invalid",
            service_context: "lab@icell.invalid",
            subscription_kind: 1,
            subscription_data: "001010000000001",
            account: "test-account",
            rating_group: 42,
        };
        let res = adapter::handle(
            &mut engine,
            &r.encode().unwrap(),
            &ctx,
            "ocs.invalid",
            "ocs.invalid",
        )
        .unwrap();
        let a = Answer::decode(&res).unwrap();
        assert_eq!(a.result_code, 2001);
        assert_eq!(a.granted, Some(Unit::Octets(70)));
        r.retransmitted = true;
        r.hop_by_hop = 1;
        let res = adapter::handle(
            &mut engine,
            &r.encode().unwrap(),
            &ctx,
            "ocs.invalid",
            "ocs.invalid",
        )
        .unwrap();
        let dup = Answer::decode(&res).unwrap();
        assert_eq!(dup.granted, a.granted);
        assert_eq!(dup.hop_by_hop, 1);
        r.request_type = RequestType::Termination;
        r.number = 1;
        r.requested = None;
        r.used = Some(Unit::Octets(50));
        let res = adapter::handle(
            &mut engine,
            &r.encode().unwrap(),
            &ctx,
            "ocs.invalid",
            "ocs.invalid",
        )
        .unwrap();
        assert_eq!(Answer::decode(&res).unwrap().result_code, 2001);
    }
    #[test]
    fn untrusted_input_does_not_touch_engine() {
        let mut engine = icell_charging::Engine::new(2, 8);
        engine.provision("test-account", 100).unwrap();
        engine.tariff(42, icell_charging::Unit::Octets, 1).unwrap();
        let mut r = initial();
        r.origin_host = "untrusted.invalid".into();
        let ctx = adapter::TrustedContext {
            origin_host: "client.invalid",
            origin_realm: "lab.invalid",
            destination_realm: "ocs.invalid",
            service_context: "lab@icell.invalid",
            subscription_kind: 1,
            subscription_data: "001010000000001",
            account: "test-account",
            rating_group: 42,
        };
        assert_eq!(
            adapter::handle(
                &mut engine,
                &r.encode().unwrap(),
                &ctx,
                "ocs.invalid",
                "ocs.invalid"
            ),
            Err(adapter::AdapterError::Unauthorized)
        );
        r.origin_host = "client.invalid".into();
        let res = adapter::handle(
            &mut engine,
            &r.encode().unwrap(),
            &ctx,
            "ocs.invalid",
            "ocs.invalid",
        )
        .unwrap();
        assert_eq!(
            Answer::decode(&res).unwrap().granted,
            Some(Unit::Octets(100))
        );
    }
}
pub mod transport;
