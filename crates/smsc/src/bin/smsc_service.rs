use icell_smpp::{bind_loopback, serve_next_with_sink, validate_policy, Policy};
use icell_smsc::Repository;
use serde::Deserialize;
use std::{
    io::{self, Read},
    net::{IpAddr, SocketAddrV4},
    path::PathBuf,
    time::Duration,
};
use tokio_postgres::config::{Host, SslMode};
use zeroize::Zeroizing;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddrV4,
    system_id: String,
    smsc_id: String,
    allowed_source: String,
    allowed_destination: String,
}
fn bad(s: &str) -> io::Error {
    io::Error::other(s)
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--config")) {
        return Err(bad(
            "usage: smsc_service --config file --credential-file file",
        ));
    }
    let config = PathBuf::from(args.next().ok_or_else(|| bad("missing config"))?);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--credential-file")) {
        return Err(bad("credential file required"));
    }
    let credentials = PathBuf::from(args.next().ok_or_else(|| bad("missing credentials"))?);
    if args.next().is_some() {
        return Err(bad("unexpected argument"));
    }
    let mut text = String::new();
    std::fs::File::open(config)?
        .take(4097)
        .read_to_string(&mut text)?;
    if text.len() > 4096 {
        return Err(bad("config too large"));
    }
    let config: Config = serde_json::from_str(&text).map_err(|_| bad("invalid SMSC config"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(&credentials)?;
        if !meta.file_type().is_file() || meta.permissions().mode() & 0o077 != 0 {
            return Err(bad("credential file must be a private regular file"));
        }
    }
    let mut password = Zeroizing::new(String::new());
    std::fs::File::open(credentials)?
        .take(16)
        .read_to_string(&mut password)?;
    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }
    let policy = Policy {
        system_id: config.system_id,
        password,
        allowed_source: config.allowed_source,
        allowed_destination: config.allowed_destination,
        smsc_id: config.smsc_id,
    };
    validate_policy(&policy, None).map_err(|_| bad("invalid SMSC policy"))?;
    if config.listen.port() < 1024 {
        return Err(bad("explicit nonprivileged loopback port required"));
    }
    let dsn = Zeroizing::new(
        std::env::var("ICELL_SMSC_PG_URL")
            .map_err(|_| bad("explicit local SMSC PostgreSQL required"))?,
    );
    let mut pg: tokio_postgres::Config = dsn
        .parse()
        .map_err(|_| bad("invalid PostgreSQL connection"))?;
    if pg.get_hosts().is_empty()
        || pg.get_hosts().iter().any(|h| match h {
            Host::Tcp(h) => !h.parse::<IpAddr>().is_ok_and(|a| a.is_loopback()),
            #[cfg(unix)]
            Host::Unix(p) => !p.is_absolute(),
        })
        || pg.get_hostaddrs().iter().any(|a| !a.is_loopback())
        || matches!(pg.get_ssl_mode(), SslMode::Require)
    {
        return Err(bad("SMSC PostgreSQL must be explicit local connection"));
    }
    pg.ssl_mode(SslMode::Disable);
    let (client, conn) = pg
        .connect(tokio_postgres::NoTls)
        .await
        .map_err(|_| bad("SMSC PostgreSQL unavailable"))?;
    let connection = tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut repo = Repository::new(client);
    repo.migrate()
        .await
        .map_err(|_| bad("SMSC migration failed"))?;
    let listener = bind_loopback(config.listen)
        .await
        .map_err(|_| bad("SMSC loopback bind failed"))?;
    eprintln!(
        "iCell durable SMSC synthetic SMPP {}",
        listener.local_addr()?
    );
    loop {
        if connection.is_finished() {
            return Err(bad("SMSC PostgreSQL unavailable"));
        }
        // Each connection has its own authorized submission namespace. SMPP
        // sequence alone is never reused as cross-connection idempotency key.
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| bad("SMSC entropy unavailable"))?;
        let reference: String = random.iter().map(|b| format!("{b:02x}")).collect();
        if let Ok(n) = serve_next_with_sink(&listener, &policy, None, &reference, &mut repo).await {
            eprintln!("SMSC connection complete, durable local accepted submissions: {n}");
        } else {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}
