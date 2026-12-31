//! Configuration checker only. Does not connect to or authorize a network peer.
use std::io::{self, Read};
fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = match args.next() {
        Some(flag) if flag == "--config" => args
            .next()
            .ok_or_else(|| io::Error::other("usage: icell-roaming-policy --config path.json"))?,
        _ => {
            return Err(io::Error::other(
                "usage: icell-roaming-policy --config path.json",
            ))
        }
    };
    if args.next().is_some() {
        return Err(io::Error::other("unexpected argument"));
    }
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(128 * 1024 + 1)
        .read_to_string(&mut text)?;
    icell_roaming_policy::Registry::from_json(&text)
        .map_err(|e| io::Error::other(format!("invalid roaming configuration: {e:?}")))?;
    println!("Roaming policy validated: tenant/partner PLMN, direction, service grants and routing modes. No partner connection opened.");
    Ok(())
}
