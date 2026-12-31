//! Explicit local-only lab administrator utility, not a network API.
use icell_identity::{Plmn, Supi};
use icell_mvno_pg::{
    Dnn, OperatorId, PgRegistry, RegistryAdmin, TenantId, TenantPolicy, TrustedTenant,
};
use tokio_postgres::{config::Host, Config, NoTls};

const HELP: &str = "Usage: mvno-admin <command> [arguments]
Set ICELL_MVNO_DATABASE_URL to an explicit dedicated local database driver config.
Commands:
  migrate
  operator-add <operator> <mcc-mnc>
  tenant-add <tenant> <operator> <home-mcc-mnc> <imsi-prefix> <allowed-mcc-mnc,...> <dnn,...>
  subscriber-bind <tenant> <synthetic-imsi> <dnn>
  authorize <tenant> <synthetic-imsi> <serving-mcc-mnc> <dnn>
Only a trusted local lab administrator may use this utility.";

enum Command {
    Migrate,
    Operator(OperatorId, Plmn),
    Tenant(TenantPolicy),
    Bind(TrustedTenant, Supi, Dnn),
    Authorize(TrustedTenant, Supi, Plmn, Dnn),
}
fn scope(s: &str) -> std::result::Result<TrustedTenant, &'static str> {
    let tenant = TenantId::new(s).map_err(|_| "invalid tenant identifier")?;
    // Only the already trusted LOCAL CLI operator invokes this.
    Ok(TrustedTenant::from_authenticated_tenant(tenant))
}
fn plmn(s: &str) -> std::result::Result<Plmn, &'static str> {
    let (mcc, mnc) = s.split_once('-').ok_or("expected MCC-MNC")?;
    let result = Plmn::new(mcc, mnc).map_err(|_| "invalid PLMN")?;
    if !matches!(result.mcc(), "001" | "999") {
        return Err("non-lab PLMN refused");
    }
    Ok(result)
}
fn supi(s: &str) -> std::result::Result<Supi, &'static str> {
    if s.len() != 15 || !(s.starts_with("001") || s.starts_with("999")) {
        return Err("non-lab IMSI refused");
    }
    Supi::from_imsi(s).map_err(|_| "invalid synthetic IMSI")
}
fn dnn(s: &str) -> std::result::Result<Dnn, &'static str> {
    Dnn::new(s).map_err(|_| "invalid DNN")
}
fn parse(args: &[String]) -> std::result::Result<Command, &'static str> {
    let a = args.iter().map(String::as_str).collect::<Vec<_>>();
    match a.as_slice() {
        ["migrate"] => Ok(Command::Migrate),
        ["operator-add", operator, home] => Ok(Command::Operator(
            OperatorId::new(operator).map_err(|_| "invalid operator ID")?,
            plmn(home)?,
        )),
        ["tenant-add", tenant, host, home, prefix, allow, networks] => {
            if allow.len() > 512 || networks.len() > 4096 {
                return Err("too many policy fields");
            }
            Ok(Command::Tenant(TenantPolicy {
                tenant: TenantId::new(tenant).map_err(|_| "invalid tenant identifier")?,
                host: OperatorId::new(host).map_err(|_| "invalid operator ID")?,
                home_plmn: plmn(home)?,
                imsi_prefix: (*prefix).into(),
                allowed_serving: allow
                    .split(',')
                    .map(plmn)
                    .collect::<std::result::Result<_, _>>()?,
                allowed_dnns: networks
                    .split(',')
                    .map(dnn)
                    .collect::<std::result::Result<_, _>>()?,
            }))
        }
        ["subscriber-bind", tenant, imsi, net] => {
            Ok(Command::Bind(scope(tenant)?, supi(imsi)?, dnn(net)?))
        }
        ["authorize", tenant, imsi, serving, net] => Ok(Command::Authorize(
            scope(tenant)?,
            supi(imsi)?,
            plmn(serving)?,
            dnn(net)?,
        )),
        _ => Err("invalid command; use --help"),
    }
}
fn local_config(raw: &str) -> std::result::Result<Config, &'static str> {
    let cfg = raw
        .parse::<Config>()
        .map_err(|_| "invalid database configuration")?;
    if cfg.get_dbname().is_none_or(str::is_empty) || cfg.get_hosts().is_empty() {
        return Err("explicit database name and host are required");
    }
    if !cfg.get_hosts().iter().all(|h| match h {
        Host::Unix(path) => path.is_absolute(),
        Host::Tcp(ip) => ip
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
    }) || !cfg.get_hostaddrs().iter().all(|ip| ip.is_loopback())
    {
        return Err("only an explicit Unix socket or numeric loopback host is allowed");
    }
    Ok(cfg)
}
async fn run(cmd: Command) -> std::result::Result<(), String> {
    let raw = std::env::var("ICELL_MVNO_DATABASE_URL")
        .map_err(|_| "ICELL_MVNO_DATABASE_URL is required".to_owned())?;
    let cfg = local_config(&raw).map_err(str::to_owned)?;
    let (client, connection) = cfg
        .connect(NoTls)
        .await
        .map_err(|_| "database connection failed".to_owned())?;
    tokio::spawn(async move {
        if connection.await.is_err() {
            eprintln!("database connection ended");
        }
    });
    let mut registry = PgRegistry::new(client);
    let admin = RegistryAdmin::from_trusted_control_plane();
    match cmd {
        Command::Migrate => {
            registry.migrate().await.map_err(|e| e.to_string())?;
            println!("Migration complete.");
        }
        Command::Operator(id, p) => {
            registry
                .register_operator(&admin, id, p)
                .await
                .map_err(|e| e.to_string())?;
            println!("Operator added.");
        }
        Command::Tenant(policy) => {
            registry
                .register_tenant(&admin, policy)
                .await
                .map_err(|e| e.to_string())?;
            println!("Tenant added.");
        }
        Command::Bind(scope, imsi, net) => {
            registry
                .bind_subscriber(&scope, &imsi, &net)
                .await
                .map_err(|e| e.to_string())?;
            println!("Subscriber bound.");
        }
        Command::Authorize(scope, imsi, p, net) => {
            let r = registry
                .authorize(&scope, &imsi, &p, &net)
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "Authorized: home {}-{}, host {}-{}, serving {}-{}, roaming={}",
                r.home_plmn.mcc(),
                r.home_plmn.mnc(),
                r.host_plmn.mcc(),
                r.host_plmn.mnc(),
                r.serving_plmn.mcc(),
                r.serving_plmn.mnc(),
                r.roaming
            );
        }
    }
    Ok(())
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args == ["--help"] || args == ["-h"] {
        println!("{HELP}");
        return;
    }
    let result = match parse(&args) {
        Ok(cmd) => run(cmd).await,
        Err(e) => Err(e.to_owned()),
    };
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_implicit_or_nonlocal_db() {
        assert!(local_config("dbname=test").is_err());
        assert!(local_config("host=example.com dbname=test").is_err());
        assert!(local_config("host=127.0.0.1 hostaddr=192.0.2.1 dbname=test").is_err());
        assert!(local_config("host=/tmp/disposable dbname=test").is_ok());
        assert!(local_config("host=127.0.0.1 dbname=test").is_ok());
    }
    #[test]
    fn refuses_real_plmn_and_nondigit_imsi() {
        assert!(plmn("286-01").is_err());
        assert!(supi("00101x000000000").is_err());
        assert!(supi("286011000000001").is_err());
    }
}
