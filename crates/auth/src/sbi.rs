//! Authenticated loopback-only combined AUSF/UDM service. Narrow laboratory
//! API under Nausf-style routes; not a complete TS 29.509 interoperability claim.
use super::{
    pg::{Repository, Scope},
    *,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, client::conn::http2, server::conn::http2 as server, service::service_fn,
    Request, Response, StatusCode,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::{Deserialize, Serialize};
use std::{convert::Infallible, net::SocketAddr, sync::Arc};
use subtle::ConstantTimeEq;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Mutex, Semaphore},
    time::timeout,
};
use zeroize::Zeroizing;
const MAX_BODY: usize = 2048;
const ROOT: &str = "/nausf-auth/v1/ue-authentications";
const DEADLINE: Duration = Duration::from_secs(5);
pub struct Token(Zeroizing<String>);
impl Token {
    pub fn new(v: String) -> Result<Self, Error> {
        if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::BackendUnavailable);
        }
        Ok(Self(Zeroizing::new(v)))
    }
    pub fn from_file(path: &std::path::Path) -> Result<Self, Error> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::symlink_metadata(path).map_err(|_| Error::BackendUnavailable)?;
            if !m.is_file() || m.permissions().mode() & 0o077 != 0 || m.len() > 65 {
                return Err(Error::BackendUnavailable);
            }
        }
        let mut v =
            Zeroizing::new(std::fs::read_to_string(path).map_err(|_| Error::BackendUnavailable)?);
        if v.ends_with('\n') {
            v.pop();
        }
        Self::new(std::mem::take(&mut *v))
    }
    fn matches(&self, h: &str) -> bool {
        h.strip_prefix("Bearer ")
            .is_some_and(|v| v.len() == 64 && bool::from(self.0.as_bytes().ct_eq(v.as_bytes())))
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    suci: Vec<u8>,
    snn: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Issued {
    id: u64,
    rand: [u8; 16],
    autn: [u8; 16],
    hxres_star: [u8; 16],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    res_star: [u8; 16],
}
impl Drop for Confirm {
    fn drop(&mut self) {
        self.res_star.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Resync {
    rand: [u8; 16],
    auts: [u8; 14],
}
impl Drop for Resync {
    fn drop(&mut self) {
        self.auts.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmed {
    imsi: String,
    kseaf: [u8; 32],
}
impl Drop for Confirmed {
    fn drop(&mut self) {
        self.kseaf.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    dnn: String,
}
struct State {
    repo: Mutex<Repository>,
    scope: Scope,
    token: Token,
}
fn reply(status: StatusCode, bytes: Bytes) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .body(Full::new(bytes))
        .unwrap()
}
fn fail(status: StatusCode) -> Response<Full<Bytes>> {
    reply(status, Bytes::from_static(b"{}"))
}
fn json<T: Serialize>(v: &T) -> Response<Full<Bytes>> {
    match serde_json::to_vec(v) {
        Ok(body) => reply(StatusCode::OK, Bytes::from(body)),
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR),
    }
}
fn denied(e: Error) -> Response<Full<Bytes>> {
    fail(match e {
        Error::BackendUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        Error::AlreadyPending => StatusCode::CONFLICT,
        _ => StatusCode::FORBIDDEN,
    })
}
async fn handle(
    req: Request<Incoming>,
    state: Arc<State>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let response = async {
        if !req
            .headers()
            .get("authorization")
            .and_then(|h| h.to_str().ok())
            .is_some_and(|h| state.token.matches(h))
        {
            return fail(StatusCode::UNAUTHORIZED);
        }
        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        if req.uri().query().is_some() {
            return fail(StatusCode::BAD_REQUEST);
        }
        let Ok(Ok(raw)) =
            timeout(DEADLINE, Limited::new(req.into_body(), MAX_BODY).collect()).await
        else {
            return fail(StatusCode::BAD_REQUEST);
        };
        let body = Zeroizing::new(raw.to_bytes().to_vec());
        let mut repo = state.repo.lock().await;
        if method == hyper::Method::POST && path == ROOT {
            let Ok(v) = serde_json::from_slice::<Begin>(&body) else {
                return fail(StatusCode::BAD_REQUEST);
            };
            if v.suci.len() > 32 {
                return fail(StatusCode::BAD_REQUEST);
            }
            let Ok(s) = Suci::decode(&v.suci) else {
                return fail(StatusCode::BAD_REQUEST);
            };
            match repo.begin(&state.scope, &s, &v.snn).await {
                Ok(c) => json(&Issued {
                    id: c.id.0,
                    rand: c.rand,
                    autn: c.autn,
                    hxres_star: c.hxres_star,
                }),
                Err(e) => denied(e),
            }
        } else if let Some(id) = path.strip_prefix(ROOT).and_then(|v| v.strip_prefix('/')) {
            if method == hyper::Method::PUT && id.ends_with("/resynchronization") {
                let Some(cid) = id
                    .strip_suffix("/resynchronization")
                    .and_then(|s| s.parse::<u64>().ok())
                else {
                    return fail(StatusCode::BAD_REQUEST);
                };
                let Ok(v) = serde_json::from_slice::<Resync>(&body) else {
                    return fail(StatusCode::BAD_REQUEST);
                };
                match repo
                    .resync(&state.scope, ChallengeId(cid), &v.rand, &v.auts)
                    .await
                {
                    Ok(c) => json(&Issued {
                        id: c.id.0,
                        rand: c.rand,
                        autn: c.autn,
                        hxres_star: c.hxres_star,
                    }),
                    Err(e) => denied(e),
                }
            } else if method == hyper::Method::PUT {
                let Some(id) = id
                    .strip_suffix("/5g-aka-confirmation")
                    .and_then(|s| s.parse::<u64>().ok())
                else {
                    return fail(StatusCode::NOT_FOUND);
                };
                let Ok(v) = serde_json::from_slice::<Confirm>(&body) else {
                    return fail(StatusCode::BAD_REQUEST);
                };
                match repo
                    .finish(&state.scope, ChallengeId(id), &v.res_star)
                    .await
                {
                    Ok(a) => json(&Confirmed {
                        imsi: a.supi().imsi().into(),
                        kseaf: *a.kseaf(),
                    }),
                    Err(e) => denied(e),
                }
            } else if method == hyper::Method::DELETE && body.is_empty() {
                let Ok(id) = id.parse::<u64>() else {
                    return fail(StatusCode::BAD_REQUEST);
                };
                match repo.cancel(&state.scope, ChallengeId(id)).await {
                    Ok(true) => fail(StatusCode::OK),
                    Ok(false) => fail(StatusCode::FORBIDDEN),
                    Err(e) => denied(e),
                }
            } else {
                fail(StatusCode::NOT_FOUND)
            }
        } else if method == hyper::Method::GET && body.is_empty() {
            let Some(imsi) = path
                .strip_prefix("/nudm-sdm/v2/imsi-")
                .and_then(|s| s.strip_suffix("/sm-data"))
            else {
                return fail(StatusCode::NOT_FOUND);
            };
            let Ok(supi) = Supi::from_imsi(imsi) else {
                return fail(StatusCode::BAD_REQUEST);
            };
            match repo.profile(&state.scope, &supi).await {
                Ok(dnn) => json(&Profile { dnn }),
                Err(e) => denied(e),
            }
        } else {
            fail(StatusCode::NOT_FOUND)
        }
    }
    .await;
    Ok(response)
}
pub async fn serve(
    listener: TcpListener,
    repo: Repository,
    scope: Scope,
    token: Token,
) -> Result<(), Error> {
    if !listener
        .local_addr()
        .map_err(|_| Error::BackendUnavailable)?
        .ip()
        .is_loopback()
    {
        return Err(Error::BackendUnavailable);
    }
    let state = Arc::new(State {
        repo: Mutex::new(repo),
        scope,
        token,
    });
    let slots = Arc::new(Semaphore::new(16));
    loop {
        let (stream, peer) = listener
            .accept()
            .await
            .map_err(|_| Error::BackendUnavailable)?;
        if !peer.ip().is_loopback() {
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut builder = server::Builder::new(TokioExecutor::new());
            builder.max_concurrent_streams(4);
            let _ = timeout(
                Duration::from_secs(15),
                builder.serve_connection(
                    TokioIo::new(stream),
                    service_fn(move |req| handle(req, state.clone())),
                ),
            )
            .await;
        });
    }
}
pub struct RemoteAuth {
    addr: SocketAddr,
    token: Token,
    runtime: tokio::runtime::Runtime,
}
impl RemoteAuth {
    pub fn new(addr: SocketAddr, token: Token) -> Result<Self, Error> {
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err(Error::BackendUnavailable);
        }
        Ok(Self {
            addr,
            token,
            runtime: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .map_err(|_| Error::BackendUnavailable)?,
        })
    }
    fn exchange(
        &self,
        method: &str,
        path: &str,
        body: Vec<u8>,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(Error::BackendUnavailable);
        }
        self.runtime.block_on(async {
            timeout(DEADLINE, async {
                let stream = TcpStream::connect(self.addr)
                    .await
                    .map_err(|_| Error::BackendUnavailable)?;
                let (mut sender, conn) =
                    http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                        .await
                        .map_err(|_| Error::BackendUnavailable)?;
                let task = tokio::spawn(async move {
                    let _ = conn.await;
                });
                let out = async {
                    let req = Request::builder()
                        .method(method)
                        .uri(format!("http://{}{}", self.addr, path))
                        .header("authorization", format!("Bearer {}", self.token.0.as_str()))
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(body)))
                        .map_err(|_| Error::BackendUnavailable)?;
                    let response = sender
                        .send_request(req)
                        .await
                        .map_err(|_| Error::BackendUnavailable)?;
                    if response.status() != StatusCode::OK {
                        return Err(match response.status() {
                            StatusCode::CONFLICT => Error::AlreadyPending,
                            StatusCode::FORBIDDEN => Error::AuthenticationFailed,
                            _ => Error::BackendUnavailable,
                        });
                    }
                    let raw = Limited::new(response.into_body(), MAX_BODY)
                        .collect()
                        .await
                        .map_err(|_| Error::BackendUnavailable)?;
                    Ok(Zeroizing::new(raw.to_bytes().to_vec()))
                }
                .await;
                task.abort();
                out
            })
            .await
            .map_err(|_| Error::BackendUnavailable)?
        })
    }
    pub fn profile(&self, supi: &Supi) -> Result<String, Error> {
        let raw = self.exchange(
            "GET",
            &format!("/nudm-sdm/v2/imsi-{}/sm-data", supi.imsi()),
            vec![],
        )?;
        serde_json::from_slice::<Profile>(&raw)
            .map(|p| p.dnn)
            .map_err(|_| Error::BackendUnavailable)
    }
}
impl AuthBackend for RemoteAuth {
    fn begin(&mut self, suci: &Suci, snn: &str) -> Result<Challenge, Error> {
        let body = serde_json::to_vec(&Begin {
            suci: suci.encode(),
            snn: snn.into(),
        })
        .map_err(|_| Error::BackendUnavailable)?;
        let out = self.exchange("POST", ROOT, body)?;
        let v: Issued = serde_json::from_slice(&out).map_err(|_| Error::BackendUnavailable)?;
        if v.id == 0 {
            return Err(Error::BackendUnavailable);
        }
        Ok(Challenge {
            id: ChallengeId(v.id),
            rand: v.rand,
            autn: v.autn,
            hxres_star: v.hxres_star,
        })
    }
    fn resync(
        &mut self,
        id: ChallengeId,
        rand: &[u8; 16],
        auts: &[u8; 14],
    ) -> Result<Challenge, Error> {
        let body = serde_json::to_vec(&Resync {
            rand: *rand,
            auts: *auts,
        })
        .map_err(|_| Error::BackendUnavailable)?;
        let out = self.exchange("PUT", &format!("{ROOT}/{}/resynchronization", id.0), body)?;
        let v: Issued = serde_json::from_slice(&out).map_err(|_| Error::BackendUnavailable)?;
        if v.id == 0 || v.id == id.0 || v.rand == *rand {
            return Err(Error::ResyncDenied);
        }
        Ok(Challenge {
            id: ChallengeId(v.id),
            rand: v.rand,
            autn: v.autn,
            hxres_star: v.hxres_star,
        })
    }
    fn finish(&mut self, id: ChallengeId, res: &[u8; 16]) -> Result<Authenticated, Error> {
        let body = serde_json::to_vec(&Confirm { res_star: *res })
            .map_err(|_| Error::BackendUnavailable)?;
        let out = self.exchange("PUT", &format!("{ROOT}/{}/5g-aka-confirmation", id.0), body)?;
        let v: Confirmed = serde_json::from_slice(&out).map_err(|_| Error::BackendUnavailable)?;
        Ok(Authenticated {
            supi: Supi::from_imsi(&v.imsi).map_err(|_| Error::BackendUnavailable)?,
            kseaf: v.kseaf,
        })
    }
    fn cancel(&mut self, id: ChallengeId) -> bool {
        self.exchange("DELETE", &format!("{ROOT}/{}", id.0), vec![])
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use icell_identity::Plmn;
    const SNN: &str = "5G:mnc001.mcc001.3gppnetwork.org";
    const TOKEN: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const K: [u8; 16] = [0x11; 16];
    const OPC: [u8; 16] = [0x22; 16];
    fn suci() -> Suci {
        Suci::new_null(Plmn::new("001", "01").unwrap(), "0", "0000000001").unwrap()
    }
    fn expected(rand: &[u8; 16], n: u64) -> FiveGKeys {
        let sqn = n.to_be_bytes()[2..].try_into().unwrap();
        derive_5g(
            &milenage(&K, &OPC, rand, &sqn, &FIVE_G_AMF),
            rand,
            &sqn,
            SNN,
        )
        .unwrap()
    }
    fn auts(rand: &[u8; 16], sqn_ms: u64) -> [u8; 14] {
        let sqn = sqn_ms.to_be_bytes()[2..].try_into().unwrap();
        let m = milenage(&K, &OPC, rand, &sqn, &[0; 2]);
        let mut a = [0; 14];
        for i in 0..6 {
            a[i] = sqn[i] ^ m.ak_star[i];
        }
        a[6..].copy_from_slice(&m.mac_s);
        a
    }
    #[test]
    fn token_and_external_endpoint_rejected() {
        assert!(Token::new("short".into()).is_err());
        let token = Token::new(TOKEN.into()).unwrap();
        assert!(token.matches(&format!("Bearer {TOKEN}")));
        assert!(!token.matches(&format!("Bearer {}", "2".repeat(64))));
        assert!(RemoteAuth::new("192.0.2.1:8080".parse().unwrap(), token).is_err());
    }
    #[test]
    #[ignore = "requires new disposable PostgreSQL Unix-only cluster"]
    fn postgres_sbi_restart_and_scope() {
        let dsn = std::env::var("ICELL_5G_AUTH_TEST_DSN").unwrap();
        let cfg = dsn.parse::<tokio_postgres::Config>().unwrap();
        assert_eq!(cfg.get_dbname(), Some("icell_5g_auth_test"));
        assert!(
            matches!(cfg.get_hosts(),[tokio_postgres::config::Host::Unix(p)] if p.to_string_lossy().starts_with("/tmp/icell-"))
        );
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let scope = || Scope::trusted("tenant-a", "amf-a", SNN).unwrap();
        let (addr, task) = rt.block_on(async {
            let repo = Repository::connect_local(&dsn).await.unwrap();
            repo.migrate().await.unwrap();
            let sub = Subscriber::new(suci().resolve_null().unwrap(), K, OPC, 32, vec![SNN.into()])
                .unwrap();
            repo.provision("tenant-a", &sub, "internet").await.unwrap();
            assert!(matches!(
                repo.provision("tenant-b", &sub, "internet").await,
                Err(Error::DuplicateSubscriber)
            ));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(serve(
                listener,
                repo,
                scope(),
                Token::new(TOKEN.into()).unwrap(),
            ));
            (addr, task)
        });
        let mut client = RemoteAuth::new(addr, Token::new(TOKEN.into()).unwrap()).unwrap();
        let mut invalid = RemoteAuth::new(addr, Token::new("2".repeat(64)).unwrap()).unwrap();
        assert!(invalid.begin(&suci(), SNN).is_err());
        assert!(client
            .begin(&suci(), "5G:mnc002.mcc001.3gppnetwork.org")
            .is_err());
        assert_eq!(
            client.profile(&suci().resolve_null().unwrap()).unwrap(),
            "internet"
        );
        let first = client.begin(&suci(), SNN).unwrap();
        let exp = expected(&first.rand, 32);
        assert_eq!(exp.hxres_star, first.hxres_star);
        assert!(matches!(
            client.begin(&suci(), SNN),
            Err(Error::AlreadyPending)
        ));
        // Terminate server, independent DB connection and rebind same address.
        task.abort();
        rt.block_on(async {
            let _ = task.await;
        });
        let wrong = rt.block_on(async {
            let repo = Repository::connect_local(&dsn).await.unwrap();
            let wrong = Scope::trusted("tenant-b", "amf-b", SNN).unwrap();
            assert!(repo
                .profile(&wrong, &suci().resolve_null().unwrap())
                .await
                .is_err());
            assert!(repo.finish(&wrong, first.id, &exp.xres_star).await.is_err());
            let mut repo = repo;
            assert!(repo.begin(&wrong, &suci(), SNN).await.is_err());
            let listener = TcpListener::bind(addr).await.unwrap();
            tokio::spawn(serve(
                listener,
                repo,
                scope(),
                Token::new(TOKEN.into()).unwrap(),
            ))
        });
        let result = client.finish(first.id, &exp.xres_star).unwrap();
        assert_eq!(result.kseaf(), &exp.kseaf);
        assert!(client.finish(first.id, &exp.xres_star).is_err());
        let second = client.begin(&suci(), SNN).unwrap();
        assert_ne!(second.rand, first.rand);
        let exp = expected(&second.rand, 33);
        assert_eq!(second.hxres_star, exp.hxres_star);
        assert!(client.finish(second.id, &[0; 16]).is_err());
        assert!(client.finish(second.id, &exp.xres_star).is_err());
        let third = client.begin(&suci(), SNN).unwrap();
        assert_eq!(third.hxres_star, expected(&third.rand, 34).hxres_star);
        assert!(client.cancel(third.id));
        let bad = client.begin(&suci(), SNN).unwrap();
        assert_eq!(bad.hxres_star, expected(&bad.rand, 35).hxres_star);
        let mut token = auts(&bad.rand, 64);
        token[13] ^= 1;
        assert!(client.resync(bad.id, &bad.rand, &token).is_err());
        assert!(client
            .resync(bad.id, &bad.rand, &auts(&bad.rand, 64))
            .is_err());
        let original = client.begin(&suci(), SNN).unwrap();
        assert_eq!(original.hxres_star, expected(&original.rand, 36).hxres_star);
        let correct = auts(&original.rand, 64);
        assert!(invalid
            .resync(original.id, &original.rand, &correct)
            .is_err());
        wrong.abort();
        rt.block_on(async {
            let _ = wrong.await;
        });
        let server = rt.block_on(async {
            let mut repo = Repository::connect_local(&dsn).await.unwrap();
            let other = Scope::trusted("tenant-a", "amf-b", SNN).unwrap();
            assert!(repo
                .resync(&other, original.id, &original.rand, &correct)
                .await
                .is_err());
            let other = Scope::trusted("tenant-b", "amf-a", SNN).unwrap();
            assert!(repo
                .resync(&other, original.id, &original.rand, &correct)
                .await
                .is_err());
            let listener = TcpListener::bind(addr).await.unwrap();
            tokio::spawn(serve(
                listener,
                repo,
                scope(),
                Token::new(TOKEN.into()).unwrap(),
            ))
        });
        let replacement = client
            .resync(original.id, &original.rand, &correct)
            .unwrap();
        assert_ne!(replacement.rand, original.rand);
        assert_eq!(
            replacement.hxres_star,
            expected(&replacement.rand, 96).hxres_star
        );
        assert!(client
            .resync(original.id, &original.rand, &correct)
            .is_err());
        assert!(client
            .finish(original.id, &expected(&original.rand, 36).xres_star)
            .is_err());
        assert!(client
            .finish(replacement.id, &expected(&replacement.rand, 96).xres_star)
            .is_ok());
        let next = client.begin(&suci(), SNN).unwrap();
        assert_eq!(next.hxres_star, expected(&next.rand, 97).hxres_star);
        // wrong RAND consumes original correctly scoped challenge without SQN rewind.
        assert!(client.resync(next.id, &original.rand, &correct).is_err());
        assert!(client
            .finish(next.id, &expected(&next.rand, 97).xres_star)
            .is_err());
        let next = client.begin(&suci(), SNN).unwrap();
        assert_eq!(next.hxres_star, expected(&next.rand, 98).hxres_star);
        // Valid low SQN_MS must never roll back; by policy current next=99.
        let fresh = client
            .resync(next.id, &next.rand, &auts(&next.rand, 0))
            .unwrap();
        assert_eq!(fresh.hxres_star, expected(&fresh.rand, 99).hxres_star);
        // No successive resync within one primary attempt.
        assert!(client
            .resync(fresh.id, &fresh.rand, &auts(&fresh.rand, 100))
            .is_err());
        assert!(client
            .finish(fresh.id, &expected(&fresh.rand, 99).xres_star)
            .is_err());
        server.abort();
        rt.block_on(async {
            let _ = server.await;
        });
    }
}
