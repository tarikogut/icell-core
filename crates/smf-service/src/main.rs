use icell_smf_service::{Config, Service, Token};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("--config") {
        return Err("usage: icell-smf-service --config file.json".into());
    }
    let path = args.next().ok_or("missing config")?;
    if args.next().is_some() {
        return Err("unexpected argument".into());
    }
    let bytes = std::fs::read(path)?;
    if bytes.len() > 65536 {
        return Err("oversize config".into());
    }
    let config: Config = serde_json::from_slice(&bytes)?;
    let token = Token::from_file(std::path::Path::new(&std::env::var(
        "ICELL_SMF_TOKEN_FILE",
    )?))?;
    Service::new(config)?.serve(token)?;
    Ok(())
}
