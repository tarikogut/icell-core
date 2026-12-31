//! S6a/Cx request and response codecs for an isolated synthetic subscriber lab.
//! Caller must authenticate and authorize the transport peer; AVP identity is
//! not peer authentication. No transport, key storage, or replay protection here.
#![forbid(unsafe_code)]
use diameter::{Avp, Header, Message, APP_CX, VENDOR_3GPP};
use std::fmt;
pub mod transport;

const V: Option<u32> = Some(VENDOR_3GPP);
const B: Option<u32> = None;
const SESSION: u32 = 263;
const APP_ID: u32 = 260;
const HOST: u32 = 264;
const REALM: u32 = 296;
const DEST_HOST: u32 = 293;
const DEST_REALM: u32 = 283;
const STATE: u32 = 277;
const USER: u32 = 1;
const RESULT: u32 = 268;
const EXP_RESULT: u32 = 297;
const SUCCESS: u32 = 2001;
const REJECTED: u32 = 5003;
const UNABLE: u32 = 5012;
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum Error {
    Wire(diameter::Error),
    Missing(u32),
    Duplicate(u32),
    Invalid(u32),
    Unsupported(u32),
    PeerDenied,
    BadConfiguration,
}
impl From<diameter::Error> for Error {
    fn from(e: diameter::Error) -> Self {
        Self::Wire(e)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HSS Diameter: {self:?}")
    }
}
impl std::error::Error for Error {}

/// Configured trusted direct connection and a single authorized lab PLMN/IMS network.
/// The caller must bind PeerPolicy to the identity of an authenticated peer.
pub struct PeerPolicy<'a> {
    pub origin_host: &'a str,
    pub origin_realm: &'a str,
    pub hss_host: &'a str,
    pub hss_realm: &'a str,
    pub mcc: &'a str,
    pub mnc: &'a str,
    pub ims_visited_network: &'a str,
    pub scscf: &'a str,
}
#[derive(Clone, Copy)]
pub struct Plmn {
    mcc: [u8; 3],
    mnc: [u8; 3],
    mnc_len: usize,
}
impl Plmn {
    /// TS 24.008 PLMN TBCD, digit 3 of MNC = 0xf for two-digit MNC.
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        let [a, b, c]: [u8; 3] = data.try_into().map_err(|_| Error::Invalid(1407))?;
        let mcc = [a & 15, a >> 4, b & 15];
        let mnc = [c & 15, c >> 4, b >> 4];
        let mnc_len = if mnc[2] == 15 { 2 } else { 3 };
        if mcc.iter().chain(mnc[..mnc_len].iter()).any(|x| *x > 9) {
            return Err(Error::Invalid(1407));
        }
        Ok(Self {
            mcc: mcc.map(|x| x + b'0'),
            mnc: mnc.map(|x| x + b'0'),
            mnc_len,
        })
    }
    pub fn mcc(&self) -> &str {
        std::str::from_utf8(&self.mcc).expect("validated digits")
    }
    pub fn mnc(&self) -> &str {
        std::str::from_utf8(&self.mnc[..self.mnc_len]).expect("validated digits")
    }
}

#[derive(Clone, Copy)]
pub enum RequestKind<'a> {
    Air {
        imsi: &'a str,
        plmn: Plmn,
        number: u32,
    },
    Ulr {
        imsi: &'a str,
        plmn: Plmn,
        skip_subscription: bool,
    },
    Uar {
        private: &'a str,
        public: &'a str,
    },
    Mar {
        private: &'a str,
        public: &'a str,
        number: u32,
    },
    Sar {
        private: &'a str,
        public: &'a str,
        already_available: bool,
    },
}
pub struct Request<'a> {
    pub header: Header,
    pub session: &'a [u8],
    pub kind: RequestKind<'a>,
}

fn opt<'a>(avps: &[Avp<'a>], vendor: Option<u32>, code: u32) -> Result<Option<&'a [u8]>, Error> {
    let mut set = avps.iter().filter(|a| a.vendor == vendor && a.code == code);
    let first = set.next().map(|a| a.data);
    if set.next().is_some() {
        return Err(Error::Duplicate(code));
    }
    Ok(first)
}
fn req<'a>(avps: &[Avp<'a>], vendor: Option<u32>, code: u32) -> Result<&'a [u8], Error> {
    opt(avps, vendor, code)?.ok_or(Error::Missing(code))
}
fn integer(data: &[u8], code: u32) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(
        data.try_into().map_err(|_| Error::Invalid(code))?,
    ))
}
fn uint(avps: &[Avp], vendor: Option<u32>, code: u32) -> Result<u32, Error> {
    integer(req(avps, vendor, code)?, code)
}
fn uint_opt(avps: &[Avp], vendor: Option<u32>, code: u32) -> Result<Option<u32>, Error> {
    opt(avps, vendor, code)?
        .map(|v| integer(v, code))
        .transpose()
}
fn string(data: &[u8], code: u32) -> Result<&str, Error> {
    if !(1..=253).contains(&data.len()) || !data.iter().all(u8::is_ascii_graphic) {
        return Err(Error::Invalid(code));
    }
    std::str::from_utf8(data).map_err(|_| Error::Invalid(code))
}
fn check(avps: &[Avp], base: &[u32], vendor: &[u32]) -> Result<(), Error> {
    // Fail closed even on optional unfamiliar AVPs for this direct-connection lab subset.
    for a in avps {
        if !(a.vendor == B && base.contains(&a.code) || a.vendor == V && vendor.contains(&a.code)) {
            return Err(Error::Unsupported(a.code));
        }
    }
    // Reject duplicates in this schema, including optional fields.
    for a in avps {
        opt(avps, a.vendor, a.code)?;
    }
    Ok(())
}
fn ims_ids<'a>(avps: &[Avp<'a>]) -> Result<(&'a str, &'a str), Error> {
    let private = string(req(avps, B, USER)?, USER)?;
    let public = string(req(avps, V, 601)?, 601)?;
    if !private.contains('@') || !(public.starts_with("sip:") || public.starts_with("tel:")) {
        return Err(Error::Invalid(601));
    }
    Ok((private, public))
}
fn validate_peer(p: &PeerPolicy) -> Result<(), Error> {
    for v in [
        p.origin_host,
        p.origin_realm,
        p.hss_host,
        p.hss_realm,
        p.ims_visited_network,
        p.scscf,
    ] {
        string(v.as_bytes(), 0).map_err(|_| Error::BadConfiguration)?;
    }
    if p.mcc.len() != 3
        || !(2..=3).contains(&p.mnc.len())
        || !p
            .mcc
            .bytes()
            .chain(p.mnc.bytes())
            .all(|b| b.is_ascii_digit())
        || !p.scscf.starts_with("sip:")
    {
        return Err(Error::BadConfiguration);
    }
    Ok(())
}

pub fn decode<'a>(wire: &'a [u8], p: &PeerPolicy) -> Result<Request<'a>, Error> {
    validate_peer(p)?;
    let m = Message::parse(wire)?;
    if !m.header.request() {
        return Err(Error::Invalid(0));
    }
    let command = m.header.dispatch()?;
    let a = &m.avps;
    let common = &[
        SESSION, APP_ID, HOST, REALM, DEST_HOST, DEST_REALM, STATE, USER,
    ];
    let vendor = match command {
        diameter::Command::S6aAuthenticationInfo => &[1407, 1408][..],
        diameter::Command::S6aUpdateLocation => &[1407, 1405, 1032][..],
        diameter::Command::CxAuthorization => &[600, 601, 623][..],
        diameter::Command::CxMultimediaAuth => &[601, 602, 607, 612][..],
        diameter::Command::CxServerAssignment => &[601, 602, 614, 624][..],
        _ => return Err(Error::Unsupported(m.header.command)),
    };
    check(a, common, vendor)?;
    let session = req(a, B, SESSION)?;
    string(session, SESSION)?;
    if req(a, B, HOST)? != p.origin_host.as_bytes()
        || req(a, B, REALM)? != p.origin_realm.as_bytes()
        || req(a, B, DEST_REALM)? != p.hss_realm.as_bytes()
        || opt(a, B, DEST_HOST)?.is_some_and(|v| v != p.hss_host.as_bytes())
    {
        return Err(Error::PeerDenied);
    }
    if uint(a, B, STATE)? != 1 {
        return Err(Error::Invalid(STATE));
    }
    if let Some(g) = opt(a, B, APP_ID)? {
        let x = diameter::parse_avps(g)?;
        check(&x, &[266, 258], &[])?;
        if uint(&x, B, 266)? != VENDOR_3GPP || uint(&x, B, 258)? != m.header.application {
            return Err(Error::Invalid(APP_ID));
        }
    } else if m.header.application == APP_CX {
        return Err(Error::Missing(APP_ID));
    }
    use diameter::Command::*;
    let kind = match command {
        S6aAuthenticationInfo | S6aUpdateLocation => {
            let imsi = string(req(a, B, USER)?, USER)?;
            if !(6..=15).contains(&imsi.len()) || !imsi.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Invalid(USER));
            }
            let plmn = Plmn::decode(req(a, V, 1407)?)?;
            if plmn.mcc() != p.mcc || plmn.mnc() != p.mnc {
                return Err(Error::PeerDenied);
            }
            if command == S6aAuthenticationInfo {
                let g = diameter::parse_avps(req(a, V, 1408)?)?;
                check(&g, &[], &[1410, 1412])?; // AUTS resync and other RAT requests unsupported.
                let number = uint(&g, V, 1410)?;
                if !(1..=5).contains(&number) || uint_opt(&g, V, 1412)?.is_some_and(|v| v != 0) {
                    return Err(Error::Invalid(1410));
                }
                RequestKind::Air { imsi, plmn, number }
            } else {
                let flags = uint(a, V, 1405)?;
                // S6a indicator bit 1; common single-registration, initial-attach, skip data.
                if flags & 2 == 0 || flags & !0x27 != 0 || uint(a, V, 1032)? != 1004 {
                    return Err(Error::Unsupported(1405));
                }
                RequestKind::Ulr {
                    imsi,
                    plmn,
                    skip_subscription: flags & 4 != 0,
                }
            }
        }
        CxAuthorization => {
            let (private, public) = ims_ids(a)?;
            if req(a, V, 600)? != p.ims_visited_network.as_bytes() {
                return Err(Error::PeerDenied);
            }
            if uint_opt(a, V, 623)?.unwrap_or(0) != 0 {
                return Err(Error::Unsupported(623));
            }
            RequestKind::Uar { private, public }
        }
        CxMultimediaAuth => {
            let (private, public) = ims_ids(a)?;
            if req(a, V, 602)? != p.scscf.as_bytes() {
                return Err(Error::PeerDenied);
            }
            let number = uint(a, V, 607)?;
            let g = diameter::parse_avps(req(a, V, 612)?)?;
            check(&g, &[], &[608])?;
            if req(&g, V, 608)? != b"Digest-AKAv1-MD5" || !(1..=5).contains(&number) {
                return Err(Error::Unsupported(608));
            }
            RequestKind::Mar {
                private,
                public,
                number,
            }
        }
        CxServerAssignment => {
            let (private, public) = ims_ids(a)?;
            if req(a, V, 602)? != p.scscf.as_bytes() {
                return Err(Error::PeerDenied);
            }
            if !matches!(uint(a, V, 614)?, 1 | 2) {
                return Err(Error::Unsupported(614));
            }
            let available = uint(a, V, 624)?;
            if available > 1 {
                return Err(Error::Invalid(624));
            }
            RequestKind::Sar {
                private,
                public,
                already_available: available == 1,
            }
        }
        _ => unreachable!(),
    };
    Ok(Request {
        header: m.header,
        session,
        kind,
    })
}

// The backend supplies actual vector bytes and subscription data. No test vector
// generation is available in the real handler.
pub struct EpsVector {
    pub rand: [u8; 16],
    pub xres: [u8; 8],
    pub autn: [u8; 16],
    pub kasme: [u8; 32],
}
pub struct ImsVector {
    pub rand: [u8; 16],
    pub xres: [u8; 8],
    pub autn: [u8; 16],
    pub ck: [u8; 16],
    pub ik: [u8; 16],
}
pub struct Profile {
    pub apn: String,
    pub ambr_up: u64,
    pub ambr_down: u64,
    pub private: String,
    pub public: String,
    pub scscf: Option<String>,
}
#[derive(Debug, Clone, Copy)]
pub enum BackendError {
    Denied,
    Unavailable,
}
#[allow(async_fn_in_trait)]
pub trait Backend {
    async fn eps_vector(&self, imsi: &str, mcc: &str, mnc: &str)
        -> Result<EpsVector, BackendError>;
    async fn update_location(
        &self,
        imsi: &str,
        mcc: &str,
        mnc: &str,
        host: &str,
    ) -> Result<Profile, BackendError>;
    async fn ims_lookup(&self, private: &str, public: &str) -> Result<Profile, BackendError>;
    async fn ims_vector(&self, private: &str, public: &str) -> Result<ImsVector, BackendError>;
    async fn assign_server(
        &self,
        private: &str,
        public: &str,
        server: &str,
    ) -> Result<Profile, BackendError>;
}

struct Owned {
    vendor: Option<u32>,
    code: u32,
    data: Vec<u8>,
}
fn oct(vendor: Option<u32>, code: u32, data: impl AsRef<[u8]>) -> Owned {
    Owned {
        vendor,
        code,
        data: data.as_ref().to_vec(),
    }
}
fn num(vendor: Option<u32>, code: u32, n: u32) -> Owned {
    oct(vendor, code, n.to_be_bytes())
}
fn borrowed(avps: &[Owned]) -> Vec<Avp<'_>> {
    avps.iter()
        .map(|a| Avp {
            code: a.code,
            vendor: a.vendor,
            mandatory: true,
            data: &a.data,
        })
        .collect()
}
fn group(vendor: Option<u32>, code: u32, avps: Vec<Owned>) -> Result<Owned, Error> {
    // Reuse bounded RFC6733 encoder for the concatenation of child AVPs.
    let bytes = Message {
        header: Header {
            flags: 0,
            command: 1,
            application: 0,
            hop_by_hop: 0,
            end_to_end: 0,
        },
        avps: borrowed(&avps),
    }
    .encode()?;
    Ok(oct(vendor, code, &bytes[20..]))
}
fn base(req: &Request, p: &PeerPolicy) -> Result<Vec<Owned>, Error> {
    Ok(vec![
        oct(B, SESSION, req.session),
        group(
            B,
            APP_ID,
            vec![
                num(B, 266, VENDOR_3GPP),
                num(B, 258, req.header.application),
            ],
        )?,
        num(B, STATE, 1),
        oct(B, HOST, p.hss_host),
        oct(B, REALM, p.hss_realm),
    ])
}
fn wire(req: &Request, items: &[Owned]) -> Result<Vec<u8>, Error> {
    let header = Header {
        flags: 0x40,
        ..req.header
    };
    Ok(Message {
        header,
        avps: borrowed(items),
    }
    .encode()?)
}
fn eps_item(index: u32, v: EpsVector) -> Result<Owned, Error> {
    group(
        V,
        1414,
        vec![
            num(V, 1419, index),
            oct(V, 1447, v.rand),
            oct(V, 1448, v.xres),
            oct(V, 1449, v.autn),
            oct(V, 1450, v.kasme),
        ],
    )
}
fn ims_item(index: u32, v: ImsVector) -> Result<Owned, Error> {
    let mut challenge = Vec::from(v.rand);
    challenge.extend(v.autn);
    group(
        V,
        612,
        vec![
            num(V, 613, index),
            oct(V, 608, b"Digest-AKAv1-MD5"),
            oct(V, 609, challenge),
            oct(V, 610, v.xres),
            oct(V, 625, v.ck),
            oct(V, 626, v.ik),
        ],
    )
}
fn subscription(profile: &Profile) -> Result<Owned, Error> {
    let up = u32::try_from(profile.ambr_up).map_err(|_| Error::Invalid(516))?;
    let down = u32::try_from(profile.ambr_down).map_err(|_| Error::Invalid(515))?;
    if up == 0
        || down == 0
        || profile.apn.is_empty()
        || profile.apn.len() > 100
        || !profile
            .apn
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || x == b'.' || x == b'-')
    {
        return Err(Error::Invalid(493));
    }
    let ambr = || group(V, 1435, vec![num(V, 516, up), num(V, 515, down)]);
    // Fixed lab PDN IPv4 / QCI 9 / ARP 8; rates and APN come from subscriber profile.
    let arp = group(
        V,
        1034,
        vec![num(V, 1046, 8), num(V, 1047, 1), num(V, 1048, 0)],
    )?;
    let qos = group(V, 1431, vec![num(V, 1028, 9), arp])?;
    let apn = group(
        V,
        1430,
        vec![
            num(V, 1423, 1),
            num(V, 1456, 0),
            oct(B, 493, &profile.apn),
            qos,
            ambr()?,
        ],
    )?;
    let apns = group(V, 1429, vec![num(V, 1423, 1), num(V, 1428, 0), apn])?;
    group(
        V,
        1400,
        vec![num(V, 1424, 0), num(V, 1417, 0), ambr()?, apns],
    )
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn user_data(p: &Profile) -> String {
    format!("<IMSSubscription><PrivateID>{}</PrivateID><ServiceProfile><PublicIdentity><BarringIndication>0</BarringIndication><Identity>{}</Identity></PublicIdentity></ServiceProfile></IMSSubscription>",escape(&p.private),escape(&p.public))
}

pub async fn handle<Bk: Backend>(
    wire_bytes: &[u8],
    p: &PeerPolicy<'_>,
    backend: &Bk,
) -> Result<Vec<u8>, Error> {
    let req = decode(wire_bytes, p)?;
    let mut a = base(&req, p)?;
    let outcome: Result<Vec<Owned>, BackendError> = async {
        use RequestKind::*;
        match req.kind {
            Air { imsi, plmn, number } => {
                let mut vectors = Vec::new();
                for i in 1..=number {
                    let v = backend.eps_vector(imsi, plmn.mcc(), plmn.mnc()).await?;
                    vectors.push(eps_item(i, v).map_err(|_| BackendError::Unavailable)?);
                }
                Ok(vec![
                    group(V, 1413, vectors).map_err(|_| BackendError::Unavailable)?
                ])
            }
            Ulr {
                imsi,
                plmn,
                skip_subscription,
            } => {
                let profile = backend
                    .update_location(imsi, plmn.mcc(), plmn.mnc(), p.origin_host)
                    .await?;
                let mut result = vec![num(V, 1406, 0)];
                if !skip_subscription {
                    result.push(subscription(&profile).map_err(|_| BackendError::Unavailable)?);
                }
                Ok(result)
            }
            Uar { private, public } => {
                let profile = backend.ims_lookup(private, public).await?;
                if profile.scscf.as_ref().is_some_and(|s| s != p.scscf) {
                    return Err(BackendError::Denied);
                }
                // Experimental first/subsequent registration result in 3GPP namespace.
                let code = if profile.scscf.is_some() { 2002 } else { 2001 };
                Ok(vec![
                    group(
                        B,
                        EXP_RESULT,
                        vec![num(B, 266, VENDOR_3GPP), num(B, 298, code)],
                    )
                    .map_err(|_| BackendError::Unavailable)?,
                    oct(V, 602, p.scscf),
                ])
            }
            Mar {
                private,
                public,
                number,
            } => {
                let mut result = vec![
                    oct(B, USER, private),
                    oct(V, 601, public),
                    num(V, 607, number),
                ];
                for i in 1..=number {
                    result.push(
                        ims_item(i, backend.ims_vector(private, public).await?)
                            .map_err(|_| BackendError::Unavailable)?,
                    );
                }
                Ok(result)
            }
            Sar {
                private,
                public,
                already_available,
            } => {
                let profile = backend.assign_server(private, public, p.scscf).await?;
                let mut result = vec![oct(B, USER, private)];
                if !already_available {
                    result.push(oct(V, 606, user_data(&profile)));
                }
                Ok(result)
            }
        }
    }
    .await;
    match outcome {
        Ok(mut result) => {
            if !result.iter().any(|v| v.vendor == B && v.code == EXP_RESULT) {
                a.push(num(B, RESULT, SUCCESS));
            }
            a.append(&mut result);
        }
        Err(BackendError::Denied) => a.push(num(B, RESULT, REJECTED)),
        Err(BackendError::Unavailable) => a.push(num(B, RESULT, UNABLE)),
    }
    wire(&req, &a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use diameter::APP_S6A;
    use std::{
        future::Future,
        sync::Arc,
        task::{Context, Poll, Wake, Waker},
    };
    struct Noop;
    impl Wake for Noop {
        fn wake(self: Arc<Self>) {}
    }
    fn run<F: Future>(f: F) -> F::Output {
        let w = Waker::from(Arc::new(Noop));
        let mut cx = Context::from_waker(&w);
        let mut f = std::pin::pin!(f);
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("unexpected async wait"),
        }
    }
    fn peer() -> PeerPolicy<'static> {
        PeerPolicy {
            origin_host: "mme.lab.invalid",
            origin_realm: "lab.invalid",
            hss_host: "hss.lab.invalid",
            hss_realm: "lab.invalid",
            mcc: "001",
            mnc: "01",
            ims_visited_network: "lab.invalid",
            scscf: "sip:scscf.lab.invalid",
        }
    }
    fn request(app: u32, code: u32, user: &str, extras: Vec<Owned>) -> Vec<u8> {
        let p = peer();
        let mut items = vec![
            oct(B, SESSION, b"mme.lab.invalid;1"),
            group(B, APP_ID, vec![num(B, 266, VENDOR_3GPP), num(B, 258, app)]).unwrap(),
            num(B, STATE, 1),
            oct(B, HOST, p.origin_host),
            oct(B, REALM, p.origin_realm),
            oct(B, DEST_REALM, p.hss_realm),
            oct(B, USER, user),
        ];
        items.extend(extras);
        Message {
            header: Header {
                flags: 0xc0,
                command: code,
                application: app,
                hop_by_hop: 0x1234,
                end_to_end: 0x5678,
            },
            avps: borrowed(&items),
        }
        .encode()
        .unwrap()
    }
    fn air(group_items: Vec<Owned>) -> Vec<u8> {
        request(
            APP_S6A,
            318,
            "001010000000001",
            vec![
                oct(V, 1407, [0x00, 0xf1, 0x10]),
                group(V, 1408, group_items).unwrap(),
            ],
        )
    }
    struct Fixture {
        deny: bool,
    }
    fn profile() -> Profile {
        Profile {
            apn: "internet".into(),
            ambr_up: 1234,
            ambr_down: 5678,
            private: "001010000000001@lab.invalid".into(),
            public: "sip:alice@lab.invalid".into(),
            scscf: None,
        }
    }
    impl Backend for Fixture {
        async fn eps_vector(&self, _: &str, _: &str, _: &str) -> Result<EpsVector, BackendError> {
            if self.deny {
                return Err(BackendError::Denied);
            }
            Ok(EpsVector {
                rand: [1; 16],
                xres: [2; 8],
                autn: [3; 16],
                kasme: [4; 32],
            })
        }
        async fn update_location(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<Profile, BackendError> {
            Ok(profile())
        }
        async fn ims_lookup(&self, _: &str, _: &str) -> Result<Profile, BackendError> {
            Ok(profile())
        }
        async fn ims_vector(&self, _: &str, _: &str) -> Result<ImsVector, BackendError> {
            Ok(ImsVector {
                rand: [1; 16],
                xres: [2; 8],
                autn: [3; 16],
                ck: [4; 16],
                ik: [5; 16],
            })
        }
        async fn assign_server(&self, _: &str, _: &str, _: &str) -> Result<Profile, BackendError> {
            Ok(profile())
        }
    }
    #[test]
    fn air_and_aia() {
        let raw = air(vec![num(V, 1410, 1)]);
        let p = peer();
        let parsed = decode(&raw, &p).unwrap();
        let RequestKind::Air { imsi, plmn, number } = parsed.kind else {
            panic!()
        };
        assert_eq!(imsi, "001010000000001");
        assert_eq!((plmn.mcc(), plmn.mnc(), number), ("001", "01", 1));
        let reply = run(handle(&raw, &p, &Fixture { deny: false })).unwrap();
        let m = Message::parse(&reply).unwrap();
        assert!(!m.header.request());
        assert_eq!(
            (m.header.command, m.header.hop_by_hop, m.header.end_to_end),
            (318, 0x1234, 0x5678)
        );
        assert_eq!(uint(&m.avps, B, RESULT).unwrap(), 2001);
        let info = diameter::parse_avps(req(&m.avps, V, 1413).unwrap()).unwrap();
        let av = diameter::parse_avps(req(&info, V, 1414).unwrap()).unwrap();
        assert_eq!(req(&av, V, 1447).unwrap(), &[1; 16]);
        assert_eq!(req(&av, V, 1448).unwrap(), &[2; 8]);
        assert_eq!(req(&av, V, 1449).unwrap(), &[3; 16]);
        assert_eq!(req(&av, V, 1450).unwrap(), &[4; 32]);
    }
    #[test]
    fn ulr_and_ula() {
        let raw = request(
            APP_S6A,
            316,
            "001010000000001",
            vec![
                oct(V, 1407, [0, 0xf1, 0x10]),
                num(V, 1405, 0x22),
                num(V, 1032, 1004),
            ],
        );
        let reply = run(handle(&raw, &peer(), &Fixture { deny: false })).unwrap();
        let m = Message::parse(&reply).unwrap();
        let sub = diameter::parse_avps(req(&m.avps, V, 1400).unwrap()).unwrap();
        let apns = diameter::parse_avps(req(&sub, V, 1429).unwrap()).unwrap();
        let apn = diameter::parse_avps(req(&apns, V, 1430).unwrap()).unwrap();
        let ambr = diameter::parse_avps(req(&apn, V, 1435).unwrap()).unwrap();
        assert_eq!(req(&apn, B, 493).unwrap(), b"internet");
        assert_eq!(uint(&ambr, V, 516).unwrap(), 1234);
        assert_eq!(uint(&ambr, V, 515).unwrap(), 5678);
    }
    #[test]
    fn cx_uar_mar_sar() {
        let p = peer();
        let f = Fixture { deny: false };
        let private = "001010000000001@lab.invalid";
        let public = "sip:alice@lab.invalid";
        let uar = request(
            APP_CX,
            300,
            private,
            vec![oct(V, 601, public), oct(V, 600, p.ims_visited_network)],
        );
        let reply = run(handle(&uar, &p, &f)).unwrap();
        let m = Message::parse(&reply).unwrap();
        assert_eq!(req(&m.avps, V, 602).unwrap(), p.scscf.as_bytes());
        let g = diameter::parse_avps(req(&m.avps, B, EXP_RESULT).unwrap()).unwrap();
        assert_eq!(uint(&g, B, 298).unwrap(), 2001);
        let mar = request(
            APP_CX,
            303,
            private,
            vec![
                oct(V, 601, public),
                oct(V, 602, p.scscf),
                num(V, 607, 1),
                group(V, 612, vec![oct(V, 608, b"Digest-AKAv1-MD5")]).unwrap(),
            ],
        );
        let reply = run(handle(&mar, &p, &f)).unwrap();
        let m = Message::parse(&reply).unwrap();
        let g = diameter::parse_avps(req(&m.avps, V, 612).unwrap()).unwrap();
        assert_eq!(req(&g, V, 609).unwrap(), [[1; 16], [3; 16]].concat());
        assert_eq!(req(&g, V, 610).unwrap(), &[2; 8]);
        assert_eq!(req(&g, V, 625).unwrap(), &[4; 16]);
        let sar = request(
            APP_CX,
            301,
            private,
            vec![
                oct(V, 601, public),
                oct(V, 602, p.scscf),
                num(V, 614, 1),
                num(V, 624, 0),
            ],
        );
        let reply = run(handle(&sar, &p, &f)).unwrap();
        let m = Message::parse(&reply).unwrap();
        assert!(std::str::from_utf8(req(&m.avps, V, 606).unwrap())
            .unwrap()
            .contains(public));
    }
    #[test]
    fn reject_malformed_and_restricted() {
        let raw = air(vec![num(V, 1410, 1)]);
        for len in 0..raw.len() {
            assert!(decode(&raw[..len], &peer()).is_err());
        }
        assert!(matches!(
            decode(&air(vec![num(V, 1410, 1), num(V, 1410, 2)]), &peer()),
            Err(Error::Duplicate(1410))
        ));
        assert!(matches!(
            decode(&air(vec![num(V, 1410, 6)]), &peer()),
            Err(Error::Invalid(1410))
        ));
        assert!(matches!(
            decode(&air(vec![num(V, 1410, 1), oct(V, 1411, [0; 30])]), &peer()),
            Err(Error::Unsupported(1411))
        ));
        let mut p = peer();
        p.origin_host = "wrong";
        assert!(matches!(decode(&raw, &p), Err(Error::PeerDenied)));
        let reply = run(handle(&raw, &peer(), &Fixture { deny: true })).unwrap();
        let m = Message::parse(&reply).unwrap();
        assert_eq!(uint(&m.avps, B, RESULT).unwrap(), REJECTED);
        assert!(opt(&m.avps, V, 1413).unwrap().is_none());
    }
    /// Dedicated disposable database only. This exercises the actual backend
    /// adapter, real PostgreSQL persistence, and the wire codec together.
    #[tokio::test]
    #[ignore = "requires explicit dedicated ICELL_HSS_WIRE_TEST_DSN (Unix socket)"]
    async fn postgres_wire_end_to_end() {
        use icell_aka::{autn, milenage};
        use icell_eps_security::derive_kasme;
        use icell_hss_pg::{HssRepository, SyntheticSubscriber};
        use tokio_postgres::{config::Host, Config, NoTls};

        let dsn = std::env::var("ICELL_HSS_WIRE_TEST_DSN").expect("dedicated DSN required");
        let cfg: Config = dsn.parse().expect("valid test DSN");
        assert_eq!(cfg.get_dbname(), Some("icell_hss_wire_test"));
        assert!(
            matches!(cfg.get_hosts(), [Host::Unix(path)] if path.to_string_lossy().starts_with("/tmp/icell-")),
            "private temporary unix socket only"
        );
        let (client, conn) = cfg.connect(NoTls).await.expect("dedicated connection");
        tokio::spawn(async move {
            conn.await.expect("test connection");
        });
        let row = client
            .query_one("SELECT current_database(), inet_server_addr() IS NULL", &[])
            .await
            .unwrap();
        assert_eq!(row.get::<_, &str>(0), "icell_hss_wire_test");
        assert!(row.get::<_, bool>(1));
        let backend = HssRepository::new(client);
        backend.migrate().await.unwrap();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let imsi = format!("00101{:010}", timestamp % 10_000_000_000);
        let private = format!("{imsi}@lab.invalid");
        let public = format!("sip:{private}");
        let subscriber = SyntheticSubscriber {
            imsi: imsi.clone(),
            k: [0x17; 16],
            opc: [0x29; 16],
            initial_sqn: 42,
            allowed_plmns: vec!["00101".into()],
            apn: "wiretest.lab.invalid".into(),
            ambr_up: 250_000,
            ambr_down: 750_000,
            ims_private_identity: private.clone(),
            ims_public_identity: public.clone(),
            ims_enabled: true,
        };
        backend
            .insert_synthetic_subscriber(&subscriber)
            .await
            .unwrap();
        let policy = peer();
        let air = request(
            APP_S6A,
            318,
            &imsi,
            vec![
                oct(V, 1407, [0x00, 0xf1, 0x10]),
                group(V, 1408, vec![num(V, 1410, 1)]).unwrap(),
            ],
        );
        let answer = handle(&air, &policy, &backend).await.unwrap();
        let m = Message::parse(&answer).unwrap();
        assert_eq!(uint(&m.avps, B, RESULT).unwrap(), 2001);
        let info = diameter::parse_avps(req(&m.avps, V, 1413).unwrap()).unwrap();
        let v = diameter::parse_avps(req(&info, V, 1414).unwrap()).unwrap();
        let rand: [u8; 16] = req(&v, V, 1447).unwrap().try_into().unwrap();
        let sqn = [0, 0, 0, 0, 0, 42];
        let amf = [0x80, 0];
        let expected = milenage(&subscriber.k, &subscriber.opc, &rand, &sqn, &amf);
        let autn_value = autn(&sqn, &amf, &expected);
        assert_eq!(req(&v, V, 1448).unwrap(), expected.res);
        assert_eq!(req(&v, V, 1449).unwrap(), autn_value);
        let kasme = derive_kasme(
            &expected.ck,
            &expected.ik,
            "001",
            "01",
            &autn_value[..6].try_into().unwrap(),
        )
        .unwrap();
        assert_eq!(req(&v, V, 1450).unwrap(), kasme);

        let ulr = request(
            APP_S6A,
            316,
            &imsi,
            vec![
                oct(V, 1407, [0, 0xf1, 0x10]),
                num(V, 1405, 0x22),
                num(V, 1032, 1004),
            ],
        );
        let answer = handle(&ulr, &policy, &backend).await.unwrap();
        let m = Message::parse(&answer).unwrap();
        assert_eq!(uint(&m.avps, B, RESULT).unwrap(), 2001);
        let sub = diameter::parse_avps(req(&m.avps, V, 1400).unwrap()).unwrap();
        let apns = diameter::parse_avps(req(&sub, V, 1429).unwrap()).unwrap();
        let apn = diameter::parse_avps(req(&apns, V, 1430).unwrap()).unwrap();
        let ambr = diameter::parse_avps(req(&apn, V, 1435).unwrap()).unwrap();
        assert_eq!(req(&apn, B, 493).unwrap(), subscriber.apn.as_bytes());
        assert_eq!(uint(&ambr, V, 516).unwrap(), 250_000);
        assert_eq!(uint(&ambr, V, 515).unwrap(), 750_000);
        assert_eq!(
            backend
                .lookup(&imsi, "001", "01")
                .await
                .unwrap()
                .unwrap()
                .serving_mme
                .as_deref(),
            Some(policy.origin_host)
        );

        let uar = request(
            APP_CX,
            300,
            &private,
            vec![
                oct(V, 601, &public),
                oct(V, 600, policy.ims_visited_network),
            ],
        );
        let answer = handle(&uar, &policy, &backend).await.unwrap();
        let m = Message::parse(&answer).unwrap();
        let result = diameter::parse_avps(req(&m.avps, B, EXP_RESULT).unwrap()).unwrap();
        assert_eq!(uint(&result, B, 298).unwrap(), 2001);
        let mar = request(
            APP_CX,
            303,
            &private,
            vec![
                oct(V, 601, &public),
                oct(V, 602, policy.scscf),
                num(V, 607, 1),
                group(V, 612, vec![oct(V, 608, b"Digest-AKAv1-MD5")]).unwrap(),
            ],
        );
        let answer = handle(&mar, &policy, &backend).await.unwrap();
        let m = Message::parse(&answer).unwrap();
        assert_eq!(uint(&m.avps, B, RESULT).unwrap(), 2001);
        let item = diameter::parse_avps(req(&m.avps, V, 612).unwrap()).unwrap();
        let challenge = req(&item, V, 609).unwrap();
        assert_eq!(challenge.len(), 32);
        let rand = challenge[..16].try_into().unwrap();
        let sqn = [0, 0, 0, 0, 0, 43]; // EPS and IMS share atomic SQN allocation
        let amf = [0, 0];
        let expected = milenage(&subscriber.k, &subscriber.opc, &rand, &sqn, &amf);
        assert_eq!(&challenge[16..], autn(&sqn, &amf, &expected));
        assert_eq!(req(&item, V, 610).unwrap(), expected.res);
        assert_eq!(req(&item, V, 625).unwrap(), expected.ck);
        assert_eq!(req(&item, V, 626).unwrap(), expected.ik);

        let sar = request(
            APP_CX,
            301,
            &private,
            vec![
                oct(V, 601, &public),
                oct(V, 602, policy.scscf),
                num(V, 614, 1),
                num(V, 624, 0),
            ],
        );
        let answer = handle(&sar, &policy, &backend).await.unwrap();
        let m = Message::parse(&answer).unwrap();
        assert_eq!(uint(&m.avps, B, RESULT).unwrap(), 2001);
        assert!(std::str::from_utf8(req(&m.avps, V, 606).unwrap())
            .unwrap()
            .contains(&public));
        let profile = backend
            .lookup_ims(&private, &public)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(profile.scscf.as_deref(), Some(policy.scscf));
        let answer = handle(&uar, &policy, &backend).await.unwrap();
        let m = Message::parse(&answer).unwrap();
        let result = diameter::parse_avps(req(&m.avps, B, EXP_RESULT).unwrap()).unwrap();
        assert_eq!(uint(&result, B, 298).unwrap(), 2002);

        let wrong_imsi = "001010000000000";
        let denied = request(
            APP_S6A,
            318,
            wrong_imsi,
            vec![
                oct(V, 1407, [0x00, 0xf1, 0x10]),
                group(V, 1408, vec![num(V, 1410, 1)]).unwrap(),
            ],
        );
        let answer = handle(&denied, &policy, &backend).await.unwrap();
        let m = Message::parse(&answer).unwrap();
        assert_eq!(uint(&m.avps, B, RESULT).unwrap(), REJECTED);
        assert!(opt(&m.avps, V, 1413).unwrap().is_none());
    }
}

mod pg;

impl Drop for EpsVector {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.xres.zeroize();
        self.kasme.zeroize();
    }
}
impl Drop for ImsVector {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.xres.zeroize();
        self.ck.zeroize();
        self.ik.zeroize();
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.data.zeroize();
    }
}
