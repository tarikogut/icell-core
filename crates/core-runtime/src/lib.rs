#![forbid(unsafe_code)]
//! Persistent integration-service lifecycle for independently implemented NFs.
//! The enabled subset is not a complete core or production deployment. Existing
//! NF adapters still require authenticated production transports and hardening.
use std::{
    io::{self, Read},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_postgres::Client;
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
pub async fn readiness(listener: TcpListener, db: &Client) -> io::Result<()> {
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
        let (status, body) = if line == b"GET /readyz HTTP/1.1\r"
            || line == b"GET /readyz HTTP/1.0\r"
        {
            if matches!(
                timeout(Duration::from_secs(2), db.simple_query("SELECT 1")).await,
                Ok(Ok(_))
            ) {
                ("200 OK","{\"status\":\"ready\",\"scope\":\"configured-integration-services\",\"services\":[\"NRF\",\"CHF\",\"HSS-S6a\",\"HSS-Cx\",\"OCS\"]}")
            } else {
                (
                    "503 Service Unavailable",
                    "{\"status\":\"database-unavailable\"}",
                )
            }
        } else if line == b"GET /healthz HTTP/1.1\r" || line == b"GET /healthz HTTP/1.0\r" {
            ("200 OK", "{\"status\":\"alive\"}")
        } else {
            ("404 Not Found", "{\"status\":\"not-found\"}")
        };
        let response=format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
        let _ = timeout(
            Duration::from_secs(2),
            socket.write_all(response.as_bytes()),
        )
        .await;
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
