#![forbid(unsafe_code)]
use icell_upf::{Config, Daemon};
use std::io::{Read, Write};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut arg = std::env::args().skip(1);
    let path = arg.next().ok_or("config required")?;
    if arg.next().is_some() {
        return Err("unexpected argument".into());
    }
    let mut raw = vec![];
    std::fs::File::open(path)?
        .take(65537)
        .read_to_end(&mut raw)?;
    if raw.len() > 65536 {
        return Err("config too large".into());
    }
    let mut d = Daemon::bind(serde_json::from_slice::<Config>(&raw)?)?;
    let (n4, n3, dn) = d.addresses()?;
    println!("{n4} {n3} {dn}");
    std::io::stdout().flush()?;
    loop {
        if !d.poll()? {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
}
