use icell_config::{check_reload, read_bytes, ConfigSnapshot};
use std::{io, path::PathBuf};
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "usage: icell-config-reload-check --current PATH --candidate PATH",
    )
}
fn main() -> io::Result<()> {
    let (mut current, mut candidate): (Option<PathBuf>, Option<PathBuf>) = (None, None);
    let mut args = std::env::args_os().skip(1);
    while let Some(flag) = args.next() {
        let slot = if flag == "--current" {
            &mut current
        } else if flag == "--candidate" {
            &mut candidate
        } else {
            return Err(bad());
        };
        if slot.is_some() {
            return Err(bad());
        }
        *slot = Some(args.next().ok_or_else(bad)?.into());
    }
    let a = ConfigSnapshot::parse(&read_bytes(current.ok_or_else(bad)?)?)?;
    let b = ConfigSnapshot::parse(&read_bytes(candidate.ok_or_else(bad)?)?)?;
    check_reload(&a.config, &b.config)?;
    println!(
        "{{\"status\":\"accepted\",\"configHash\":\"{}\"}}",
        b.config_hash
    );
    Ok(())
}
