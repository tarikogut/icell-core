use icell_auth::{
    pg::{Repository, Scope},
    sbi::{serve, Token},
    Subscriber,
};
use icell_identity::Supi;
use zeroize::Zeroizing;
fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("missing {name}"))
}
fn credential(name: &str) -> Result<Zeroizing<[u8; 16]>, String> {
    let text = Zeroizing::new(env(name)?);
    if text.len() != 32 || !text.is_ascii() {
        return Err("invalid synthetic credential".into());
    }
    let mut out = Zeroizing::new([0; 16]);
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| "invalid synthetic credential")?
    }
    Ok(out)
}
#[tokio::main]
async fn main() -> Result<(), String> {
    let vars = std::env::args().collect::<Vec<_>>();
    if env("ICELL_INTEGRATION_TEST")? != "1" {
        return Err("synthetic lab only".into());
    }
    let dsn = Zeroizing::new(env("ICELL_5G_AUTH_PG_DSN")?);
    let repo = Repository::connect_local(&dsn)
        .await
        .map_err(|e| format!("{e:?}"))?;
    repo.migrate().await.map_err(|e| format!("{e:?}"))?;
    let tenant = env("ICELL_AUTH_TENANT")?;
    let snn = env("ICELL_AUTH_SNN")?;
    match vars.get(1).map(String::as_str) {
        Some("provision") => {
            let sub = Subscriber::new(
                Supi::from_imsi(&env("ICELL_AUTH_IMSI")?).map_err(|_| "invalid IMSI")?,
                *credential("ICELL_TEST_K")?,
                *credential("ICELL_TEST_OPC")?,
                env("ICELL_TEST_SQN")?.parse().map_err(|_| "invalid SQN")?,
                vec![snn],
            )
            .map_err(|e| format!("{e:?}"))?;
            repo.provision(&tenant, &sub, &env("ICELL_AUTH_DNN")?)
                .await
                .map_err(|e| format!("{e:?}"))?;
            println!("Synthetic subscription provisioned; duplicate provisioning refused.");
        }
        Some("serve") => {
            let scope = Scope::trusted(&tenant, &env("ICELL_AUTH_PEER")?, &snn)
                .map_err(|e| format!("{e:?}"))?;
            let token = Token::from_file(std::path::Path::new(&env("ICELL_AUTH_TOKEN_FILE")?))
                .map_err(|e| format!("{e:?}"))?;
            let addr: std::net::SocketAddr = env("ICELL_AUTH_BIND")?
                .parse()
                .map_err(|_| "invalid bind")?;
            if !addr.ip().is_loopback() {
                return Err("loopback required".into());
            }
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|_| "bind failed")?;
            println!(
                "Synthetic AUSF/UDM ready on {}",
                listener.local_addr().map_err(|_| "address failed")?
            );
            serve(listener, repo, scope, token)
                .await
                .map_err(|e| format!("{e:?}"))?;
        }
        _ => return Err("usage: icell-ausf provision|serve".into()),
    }
    Ok(())
}
