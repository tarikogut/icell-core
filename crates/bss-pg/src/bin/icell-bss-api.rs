#![forbid(unsafe_code)]
use icell_bss_pg::{
    http::{serve, Acl},
    Bss,
};
use std::{fs, io::Read, net::SocketAddr, os::unix::fs::PermissionsExt, path::PathBuf};
use tokio::net::TcpListener;
use tokio_postgres::{config::Host, NoTls};
async fn run() -> Result<(), &'static str> {
    if std::env::var("ICELL_INTEGRATION_TEST").as_deref() != Ok("1") {
        return Err("explicit integration mode required");
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 2 || args[0] != "--bind" {
        return Err("usage: icell-bss-api --bind 127.0.0.1:port");
    }
    let addr: SocketAddr = args[1].parse().map_err(|_| "invalid address")?;
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return Err("loopback bind required");
    }
    let aclfile =
        PathBuf::from(std::env::var_os("ICELL_BSS_ACL_FILE").ok_or("fixed ACL file required")?);
    if !aclfile.is_absolute() {
        return Err("absolute ACL path required");
    }
    let m = fs::symlink_metadata(&aclfile).map_err(|_| "ACL unavailable")?;
    if !m.is_file() || m.permissions().mode() & 0o077 != 0 || m.len() > 65536 {
        return Err("private bounded ACL file required");
    }
    let mut bytes = Vec::new();
    fs::File::open(aclfile)
        .map_err(|_| "ACL unavailable")?
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| "ACL read failed")?;
    let acl = Acl::parse(&bytes)?;
    let dsn = std::env::var("ICELL_BSS_PG_DSN").map_err(|_| "dedicated local DSN required")?;
    let config: tokio_postgres::Config = dsn.parse().map_err(|_| "DSN invalid")?;
    if config.get_dbname().is_none()
        || config.get_hosts().is_empty()
        || !config
            .get_hosts()
            .iter()
            .all(|v| matches!(v,Host::Unix(p) if p.is_absolute()))
        || !config.get_hostaddrs().is_empty()
    {
        return Err("explicit Unix-socket database required");
    }
    let (db, conn) = config.connect(NoTls).await.map_err(|_| "DB unavailable")?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let b = Bss::new(db);
    b.migrate().await.map_err(|_| "BSS migration failed")?;
    let l = TcpListener::bind(addr).await.map_err(|_| "bind failed")?;
    println!("iCell local BSS API ready");
    serve(l, b, acl).await
}
#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
