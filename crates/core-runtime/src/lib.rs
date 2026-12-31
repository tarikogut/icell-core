#![forbid(unsafe_code)]
//! Persistent integration-service lifecycle for independently implemented NFs.
//! The enabled subset is not a complete core or production deployment. Existing
//! NF adapters still require authenticated production transports and hardening.
use std::{
    io::{self, Read},
    path::PathBuf,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_postgres::Client;
pub mod telemetry;
/// Secret DSN can be supplied by a mounted file or an explicitly configured
/// environment variable. No sample passwords or implicit database fallback.
pub fn db_config() -> io::Result<tokio_postgres::Config> {
    let path = std::env::var_os("ICELL_DB_DSN_FILE");
    let env = std::env::var("ICELL_DB_DSN").ok();
    let dsn = match (path, env) {
        (Some(path), None) => {
            let mut buf = String::new();
            std::fs::File::open(path)?
                .take(8193)
                .read_to_string(&mut buf)?;
            if buf.len() > 8192 {
                return Err(io::Error::other("database secret too large"));
            }
            buf.trim_end().to_owned()
        }
        (None, Some(s)) => s,
        _ => {
            return Err(io::Error::other(
                "set exactly one ICELL_DB_DSN_FILE or ICELL_DB_DSN",
            ))
        }
    };
    let config = icell_config::local_pg_config(&dsn)?;
    if config.get_dbname().is_none() {
        return Err(io::Error::other(
            "explicit dedicated database name required",
        ));
    }
    Ok(config)
}
pub async fn connect(config: &tokio_postgres::Config) -> io::Result<Client> {
    let (client, connection) = timeout(
        Duration::from_secs(5),
        config.connect(tokio_postgres::NoTls),
    )
    .await
    .map_err(|_| io::Error::other("database connect timeout"))?
    .map_err(|_| io::Error::other("database connection failed"))?;
    tokio::spawn(async move {
        if connection.await.is_err() {
            eprintln!("iCell database transport closed");
        }
    });
    Ok(client)
}
/// Bound local readiness endpoint; never includes subscriber data or DSN.
/// Called only after all implemented service sockets are bound and migrations
/// have succeeded. 503 when the persistent DB probe fails. This is availability
/// of the enabled subset, NOT an operational mobile network certification.
pub async fn readiness(
    listener: TcpListener,
    db: &Client,
    store: &icell_config::ReloadStore,
    telemetry: &telemetry::Telemetry,
) -> io::Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(io::Error::other("integration health requires loopback"));
    }
    loop {
        let (mut socket, peer) = listener.accept().await?;
        if !peer.ip().is_loopback() {
            continue;
        }
        let mut buf = Vec::new();
        let request = timeout(Duration::from_secs(2), async {
            while buf.len() < 1024 && !buf.ends_with(b"\r\n\r\n") {
                let mut b = [0u8; 1];
                if socket.read(&mut b).await? == 0 {
                    break;
                }
                buf.push(b[0]);
            }
            Ok::<_, io::Error>(buf.ends_with(b"\r\n\r\n"))
        })
        .await;
        if !matches!(request, Ok(Ok(true))) {
            continue;
        }
        let line = buf.split(|b| *b == b'\n').next().unwrap_or(&[]);
        let ready_request = line == b"GET /readyz HTTP/1.1\r" || line == b"GET /readyz HTTP/1.0\r";
        let metrics_request =
            line == b"GET /metrics HTTP/1.1\r" || line == b"GET /metrics HTTP/1.0\r";
        let telemetry_request =
            line == b"GET /v1/telemetry HTTP/1.1\r" || line == b"GET /v1/telemetry HTTP/1.0\r";
        let ready = if ready_request || metrics_request || telemetry_request {
            let ready = matches!(
                timeout(Duration::from_secs(2), db.simple_query("SELECT 1")).await,
                Ok(Ok(_))
            );
            telemetry.probe(ready);
            ready
        } else {
            false
        };
        let (status, body) = if ready_request {
            let snapshot = store.snapshot()?;
            if ready {
                ("200 OK",format!("{{\"status\":\"ready\",\"scope\":\"configured-integration-services\",\"services\":[\"NRF\",\"CHF\",\"HSS-S6a\",\"HSS-Cx\",\"OCS\"],\"configHash\":\"{}\",\"configGeneration\":{}}}",snapshot.config_hash,snapshot.generation))
            } else {
                ("503 Service Unavailable",format!("{{\"status\":\"database-unavailable\",\"configHash\":\"{}\",\"configGeneration\":{}}}",snapshot.config_hash,snapshot.generation))
            }
        } else if metrics_request {
            ("200 OK", telemetry.metrics())
        } else if telemetry_request {
            ("200 OK", telemetry.json())
        } else if line == b"GET /healthz HTTP/1.1\r" || line == b"GET /healthz HTTP/1.0\r" {
            ("200 OK", "{\"status\":\"alive\"}".to_owned())
        } else {
            ("404 Not Found", "{\"status\":\"not-found\"}".to_owned())
        };
        let content_type = if metrics_request {
            "text/plain; version=0.0.4; charset=utf-8"
        } else {
            "application/json"
        };
        let response=format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
        let _ = timeout(
            Duration::from_secs(2),
            socket.write_all(response.as_bytes()),
        )
        .await;
    }
}
/// Poll the original file path (atomic rename supported). A changed byte hash
/// must be stable over two polls; invalid or immutable updates preserve the last
/// good version. No mutation API, no file contents or peer IDs in logs.
pub async fn watch_config(
    path: Option<PathBuf>,
    store: &icell_config::ReloadStore,
) -> io::Result<()> {
    let Some(path) = path else {
        return std::future::pending::<io::Result<()>>().await;
    };
    let mut interval = tokio::time::interval(Duration::from_millis(250));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut observed: Option<String> = None;
    let mut attempted: Option<String> = None;
    let mut file_error = false;
    loop {
        interval.tick().await;
        let bytes = match icell_config::read_bytes(&path) {
            Ok(v) => {
                file_error = false;
                v
            }
            Err(_) => {
                if !file_error {
                    eprintln!(
                        "iCell config reload file unavailable; retained last good configuration"
                    );
                    file_error = true;
                }
                observed = None;
                continue;
            }
        };
        let hash = icell_config::config_hash(&bytes);
        if hash == store.snapshot()?.config_hash {
            observed = None;
            attempted = None;
            continue;
        }
        if observed.as_ref() != Some(&hash) {
            observed = Some(hash);
            attempted = None;
            continue;
        }
        if attempted.as_ref() == Some(&hash) {
            continue;
        }
        attempted = Some(hash);
        match store.reload(&bytes) {
            Ok(true) => eprintln!(
                "iCell configuration reloaded (new connections only), generation {}",
                store.snapshot()?.generation
            ),
            Ok(false) => {}
            Err(_) => eprintln!("iCell config reload rejected; retained last good configuration"),
        }
    }
}

pub async fn shutdown() -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! { result=tokio::signal::ctrl_c()=>result, _=term.recv()=>Ok(()) }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use icell_config::{ConfigSnapshot, ReloadStore};

    #[tokio::test]
    async fn watcher_accepts_stable_atomic_update_and_retains_last_good() {
        let bytes = include_bytes!("../../../config/integration.json");
        let store = ReloadStore::new(ConfigSnapshot::parse(bytes).unwrap());
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("icell-watch-test-{}-{unique}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("active.json");
        let candidate = dir.join("candidate.json");
        std::fs::write(&path, bytes).unwrap();
        let watcher_store = store.clone();
        let watcher_path = path.clone();
        let task =
            tokio::spawn(async move { watch_config(Some(watcher_path), &watcher_store).await });
        let mut v: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        v["diameter"]["mme_host"] = serde_json::json!("new-mme.icell.invalid");
        let accepted = serde_json::to_vec(&v).unwrap();
        std::fs::write(&candidate, &accepted).unwrap();
        std::fs::rename(&candidate, &path).unwrap();
        let result = timeout(Duration::from_secs(3), async {
            loop {
                if store.snapshot().unwrap().generation == 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        let active = store.snapshot().unwrap();
        std::fs::write(&candidate, b"{invalid").unwrap();
        std::fs::rename(&candidate, &path).unwrap();
        tokio::time::sleep(Duration::from_millis(750)).await;
        let retained = store.snapshot().unwrap();
        task.abort();
        let _ = task.await;
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(result.is_ok());
        assert_eq!(active.config_hash, icell_config::config_hash(&accepted));
        assert_eq!(retained.generation, 2);
        assert_eq!(retained.config_hash, active.config_hash);
    }
}
