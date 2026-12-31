//! Explicit one-association synthetic gateway. No default endpoints or routes.
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use icell_sigtran::{Route, serve_once};
    use ran_transport::{
        RanProtocol,
        linux::{Config, Listener},
    };
    use std::{net::SocketAddrV4, time::Duration};
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 4 {
        return Err(
            "usage: icell-sigtran LOOPBACK_IP:PORT ROUTING_CONTEXT LOCAL_PC PEER_PC".into(),
        );
    }
    let addr: SocketAddrV4 = args[0].parse()?;
    let route = Route::new(args[1].parse()?, args[2].parse()?, args[3].parse()?)?;
    let config = Config {
        max_record_bytes: 1024,
        timeout: Duration::from_secs(10),
        ..Config::new(RanProtocol::M3ua)
    };
    let listener = Listener::bind(addr, config)?;
    println!("Synthetic M3UA SCTP listener at {}", listener.local_addr()?);
    serve_once(&listener, route)?;
    println!("Verified ASPUP, ASPAC and local synthetic SCCP UDT echo");
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("SCTP demo requires Linux");
    std::process::exit(2);
}
