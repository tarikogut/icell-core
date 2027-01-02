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
    let mut daemon = match std::env::var("ICELL_5GC_SIP_SIGNALING_TEST") {
        Ok(v) if v == "1" => {
            let daemon = Daemon::bind_private_sip_signaling(config)?;
            println!("UPF exact private SIP signaling only UDP5060; media excluded");
            daemon
        }
        Ok(_) => return Err("invalid private SIP signaling opt-in".into()),
        Err(std::env::VarError::NotPresent) => Daemon::bind(config)?,
        Err(_) => return Err("invalid private SIP signaling opt-in".into()),
    };
    let (n4, n3, dn) = daemon.addresses()?;
    println!("iCell independent UPF: N4 {n4}, N3 {n3}, isolated IP adapter {dn}");
    let mut prev = daemon.counters();
    loop {
        if daemon.poll()? {
            let counters = daemon.counters();
            if counters != prev {
                println!(
                    "UPF counters: N4 accepted {}, N4 rejected {}, active PFCP sessions {}, N3 uplink {}, N3 downlink {}, data rejected {}",
                    counters.accepted_n4,
                    counters.rejected_n4,
                    daemon.session_count(),
                    counters.uplink,
                    counters.downlink,
                    counters.rejected_data
                );
                let total =
                    daemon
                        .usage_snapshot()
                        .fold(icell_upf::Usage::default(), |mut sum, (_, u)| {
                            sum.uplink_bytes = sum.uplink_bytes.saturating_add(u.uplink_bytes);
                            sum.downlink_bytes =
                                sum.downlink_bytes.saturating_add(u.downlink_bytes);
                            sum.quota_denied = sum.quota_denied.saturating_add(u.quota_denied);
                            sum.rate_denied = sum.rate_denied.saturating_add(u.rate_denied);
                            sum
                        });
                println!(
                    "UPF local usage: UL octets {}, DL octets {}, quota denied {}, rate denied {}",
                    total.uplink_bytes, total.downlink_bytes, total.quota_denied, total.rate_denied
                );
                prev = counters;
            }
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
