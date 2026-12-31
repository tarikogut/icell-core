//! Config-driven synthetic SMPP endpoint; never binds a non-loopback address.
use icell_smpp::{bind_loopback, serve_next, validate_policy, Error, Policy};
use serde::Deserialize;
use std::{
    io::{self, Read},
    net::SocketAddrV4,
    path::PathBuf,
};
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
            "usage: smpp_service --config file --credential-file file",
        ));
    }
    let config = PathBuf::from(args.next().ok_or_else(|| bad("missing config path"))?);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--credential-file")) {
        return Err(bad("credential file required"));
    }
    let credentials = PathBuf::from(args.next().ok_or_else(|| bad("missing credential file"))?);
    if args.next().is_some() {
        return Err(bad("unexpected argument"));
    }
    let mut raw = String::new();
    std::fs::File::open(config)?
        .take(4097)
        .read_to_string(&mut raw)?;
    if raw.len() > 4096 {
        return Err(bad("config too large"));
    }
    let config: Config = serde_json::from_str(&raw).map_err(|_| bad("invalid SMPP config"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(&credentials)?;
        if !meta.file_type().is_file() || meta.permissions().mode() & 0o077 != 0 {
            return Err(bad("credential file must be a private regular file (0600)"));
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
    validate_policy(&policy, None).map_err(|_| bad("invalid SMPP policy"))?;
    if config.listen.port() < 1024 {
        return Err(bad("explicit nonprivileged loopback port required"));
    }
    let listener = bind_loopback(config.listen)
        .await
        .map_err(|_| bad("SMPP loopback bind failed"))?;
    eprintln!(
        "iCell SMPP synthetic HTTP-free TCP session {}",
        listener.local_addr()?
    );
    loop {
        match serve_next(&listener, &policy, None).await {
            Ok(n) => eprintln!("SMPP session ended; local submission acknowledgments: {n}"),
            Err(
                Error::Timeout
                | Error::Auth
                | Error::State
                | Error::Sequence
                | Error::Unsupported
                | Error::Length
                | Error::Truncated
                | Error::Field
                | Error::Command
                | Error::Status
                | Error::Mismatch
                | Error::Peer,
            ) => {}
            Err(Error::Io(_)) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
        }
    }
}
