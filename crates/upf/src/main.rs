//! Independent persistent loopback UPF daemon. Config is explicit, no defaults.
use icell_upf::{Config, Daemon};
use std::{fs, time::Duration};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("--config") {
        return Err("usage: icell-upf --config config.json".into());
    }
    let path = args.next().ok_or("missing config path")?;
    if args.next().is_some() {
        return Err("unexpected argument".into());
    }
    let data = fs::read(path)?;
    if data.len() > 65536 {
        return Err("config too large".into());
    }
    let config: Config = serde_json::from_slice(&data)?;
    let mut daemon = Daemon::bind(config)?;
    let (n4, n3, dn) = daemon.addresses()?;
    println!("iCell independent UPF: N4 {n4}, N3 {n3}, isolated IP adapter {dn}");
    let mut prev = daemon.counters();
    loop {
        if daemon.poll()? {
            let counters = daemon.counters();
            if counters != prev {
                println!("UPF counters: N4 accepted {}, N4 rejected {}, active PFCP sessions {}, N3 uplink {}, N3 downlink {}, data rejected {}",
                    counters.accepted_n4,counters.rejected_n4,daemon.session_count(),counters.uplink,counters.downlink,counters.rejected_data);
                prev = counters;
            }
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
