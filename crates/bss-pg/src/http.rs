//! Local authenticated commercial API. The tenant and role come only from a
//! trusted fixed ACL, never a request parameter. No external binding.
use super::{Bss, Error, Role, Scope};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, header, service::service_fn, Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use icell_mvno_pg::TenantId;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{Mutex, Semaphore},
    time::timeout,
};
const MAX: usize = 16 * 1024;
type Reply = Response<Full<Bytes>>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    tenant: String,
    role: String,
    reseller: Option<String>,
    customer: Option<String>,
    sha256: String,
}
pub struct Acl(Vec<([u8; 32], Scope)>);
impl Acl {
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() > 64 * 1024 {
            return Err("ACL too large");
        }
        let rows: Vec<Entry> = serde_json::from_slice(data).map_err(|_| "invalid ACL")?;
        if rows.is_empty() || rows.len() > 128 {
            return Err("invalid ACL count");
        }
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for r in rows {
            let tenant = TenantId::new(&r.tenant).map_err(|_| "invalid tenant")?;
            let role = match (r.role.as_str(), r.reseller, r.customer) {
                ("operator", None, None) => Role::Operator,
                ("call-center", None, None) => Role::CallCenter,
                ("reseller", Some(v), None) => Role::Reseller(v),
                ("retail", None, Some(v)) => Role::Retail(v),
                _ => return Err("invalid role"),
            };
            let h = r.sha256;
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("invalid digest");
            }
            let mut d = [0u8; 32];
            for (i, x) in d.iter_mut().enumerate() {
                *x = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).map_err(|_| "invalid digest")?;
            }
            if !seen.insert(d) {
                return Err("duplicate digest");
            }
            out.push((
                d,
                Scope::from_authenticated(tenant, role).map_err(|_| "invalid scope")?,
            ));
        }
        Ok(Self(out))
    }
    fn identify(&self, req: &Request<Incoming>) -> Option<Scope> {
        let mut hs = req.headers().get_all(header::AUTHORIZATION).iter();
        let s = hs.next()?.to_str().ok()?.strip_prefix("Bearer ")?;
        if hs.next().is_some()
            || !(32..=256).contains(&s.len())
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        {
            return None;
        }
        let d: [u8; 32] = Sha256::digest(s.as_bytes()).into();
        let mut p = None;
        for (want, scope) in &self.0 {
            if bool::from(want.ct_eq(&d)) {
                p = Some(scope.clone());
            }
        }
        p
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Party {
    id: String,
    kind: String,
    parent: Option<String>,
    label: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stock {
    iccid: String,
    imsi: String,
    msisdn: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Order {
    id: String,
    customer: String,
    iccid: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rate {
    vendor: String,
    service: String,
    prefix: String,
    version: i32,
    buy: i64,
    sell: i64,
    currency: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cdr {
    id: String,
    customer: String,
    vendor: String,
    service: String,
    destination: String,
    units: i64,
    currency: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invoice {
    id: String,
    customer: String,
    currency: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Topup {
    id: String,
    customer: String,
    iccid: String,
    amount: i64,
}
fn reply(status: StatusCode, v: Value) -> Reply {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(serde_json::to_vec(&v).unwrap())))
        .unwrap()
}
fn err(status: StatusCode) -> Reply {
    reply(status, json!({"status":status.as_u16()}))
}
fn db_error(e: Error) -> Reply {
    err(match e {
        Error::Denied => StatusCode::FORBIDDEN,
        Error::Invalid => StatusCode::BAD_REQUEST,
        Error::Conflict => StatusCode::CONFLICT,
        Error::Missing => StatusCode::NOT_FOUND,
        Error::Db(_) => StatusCode::SERVICE_UNAVAILABLE,
    })
}
async fn dispatch(req: Request<Incoming>, db: Arc<Mutex<Bss>>, acl: Arc<Acl>) -> Reply {
    let Some(s) = acl.identify(&req) else {
        return err(StatusCode::UNAUTHORIZED);
    };
    if req.uri().query().is_some() {
        return err(StatusCode::BAD_REQUEST);
    }
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    if method == Method::GET && path == "/v1/me" {
        let (role, reseller) = match &s.role {
            Role::Operator => ("operator", None),
            Role::CallCenter => ("call-center", None),
            Role::Reseller(id) => ("reseller", Some(id.as_str())),
            Role::Retail(_) => ("retail", None),
        };
        return reply(
            StatusCode::OK,
            json!({"tenant":s.tenant(),"role":role,"reseller":reseller}),
        );
    }
    if method == Method::GET {
        if let Some((customer, iccid)) = path
            .strip_prefix("/v1/balance/")
            .and_then(|p| p.split_once('/'))
        {
            return match db.lock().await.balance(&s, customer, iccid).await {
                Ok(v) => reply(
                    StatusCode::OK,
                    json!({"available":v.available.to_string(),"reserved":v.reserved.to_string(),"debited":v.debited.to_string()}),
                ),
                Err(e) => db_error(e),
            };
        }
        if let Some(customer) = path.strip_prefix("/v1/inventory/") {
            let r = db.lock().await.customer_inventory(&s, customer).await;
            return match r {
                Ok(v) => reply(
                    StatusCode::OK,
                    json!({"items":v.into_iter().map(|x|json!({"iccid":x.iccid,"msisdn":x.msisdn,"assigned":x.assigned})).collect::<Vec<_>>()}),
                ),
                Err(e) => db_error(e),
            };
        }
        return err(StatusCode::NOT_FOUND);
    }
    if method != Method::POST {
        return err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/json")
    {
        return err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let Ok(Ok(body)) = timeout(
        Duration::from_secs(3),
        Limited::new(req.into_body(), MAX).collect(),
    )
    .await
    else {
        return err(StatusCode::PAYLOAD_TOO_LARGE);
    };
    let bytes = body.to_bytes();
    let mut db = db.lock().await;
    macro_rules! body {
        ($ty:ty) => {
            match serde_json::from_slice::<$ty>(&bytes) {
                Ok(v) => v,
                Err(_) => return err(StatusCode::BAD_REQUEST),
            }
        };
    }
    let result = match path.as_str() {
        "/v1/parties" => {
            let p = body!(Party);
            db.party(&s, &p.id, &p.kind, p.parent.as_deref(), &p.label)
                .await
                .map(|_| json!({"id":p.id}))
        }
        "/v1/sims" => {
            let p = body!(Stock);
            db.stock(&s, &p.iccid, &p.imsi, &p.msisdn)
                .await
                .map(|_| json!({"iccid":p.iccid}))
        }
        "/v1/orders" => {
            let p = body!(Order);
            db.assign(&s, &p.id, &p.customer, &p.iccid)
                .await
                .map(|_| json!({"id":p.id,"state":"completed"}))
        }
        "/v1/topups" => {
            let p = body!(Topup);
            db.topup(&s,&p.id,&p.customer,&p.iccid,p.amount).await.map(|v|json!({"id":p.id,"available_after":v.to_string(),"unit":"synthetic-credit"}))
        }
        "/v1/rates" => {
            let p = body!(Rate);
            db.rate(
                &s,
                &p.vendor,
                &p.service,
                &p.prefix,
                p.version,
                p.buy,
                p.sell,
                &p.currency,
            )
            .await
            .map(|_| json!({"version":p.version}))
        }
        "/v1/cdr" => {
            let p = body!(Cdr);
            db.rate_cdr(
                &s,
                &p.id,
                &p.customer,
                &p.vendor,
                &p.service,
                &p.destination,
                p.units,
                &p.currency,
            )
            .await
            .map(|r| json!({"id":p.id,"buy":r.cost,"sell":r.charge,"currency":r.currency}))
        }
        "/v1/invoices" => {
            let p = body!(Invoice);
            db.invoice(&s, &p.id, &p.customer, &p.currency)
                .await
                .map(|r| json!({"id":p.id,"total":r.total,"items":r.items,"currency":r.currency}))
        }
        _ => return err(StatusCode::NOT_FOUND),
    };
    match result {
        Ok(v) => reply(StatusCode::OK, v),
        Err(e) => db_error(e),
    }
}
pub async fn serve(listener: TcpListener, db: Bss, acl: Acl) -> Result<(), &'static str> {
    let addr: SocketAddr = listener.local_addr().map_err(|_| "listener failed")?;
    if !addr.ip().is_loopback() {
        return Err("local BSS API only");
    }
    let db = Arc::new(Mutex::new(db));
    let acl = Arc::new(acl);
    let slots = Arc::new(Semaphore::new(16));
    loop {
        let (sock, peer) = listener.accept().await.map_err(|_| "listener failed")?;
        if !peer.ip().is_loopback() {
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let db = db.clone();
        let acl = acl.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let mut server = hyper::server::conn::http1::Builder::new();
            server.keep_alive(false).max_buf_size(8192);
            let _ = timeout(
                Duration::from_secs(10),
                server.serve_connection(
                    TokioIo::new(sock),
                    service_fn(move |r| {
                        let db = db.clone();
                        let acl = acl.clone();
                        async move { Ok::<_, Infallible>(dispatch(r, db, acl).await) }
                    }),
                ),
            )
            .await;
        });
    }
}
