#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use icell_amf::{Amf, Status};
    use ran_transport::{
        RanProtocol,
        linux::{Config, Listener},
    };
    use std::time::Duration;
    use zeroize::Zeroizing;

    // Synthetic test-only provision; input values never printed. No defaults
    // and no real subscriber traffic accepted by this scoped server.
    fn credential(name: &str) -> Result<Zeroizing<[u8; 16]>, Box<dyn std::error::Error>> {
        let text = Zeroizing::new(
            std::env::var(name)
                .map_err(|_| format!("missing synthetic test credential: {name}"))?,
        );
        if text.len() != 32 || !text.is_ascii() {
            return Err(format!("invalid synthetic test credential: {name}").into());
        }
        let mut key = Zeroizing::new([0u8; 16]);
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
                .map_err(|_| format!("invalid synthetic test credential: {name}"))?;
        }
        Ok(key)
    }
    if std::env::var("ICELL_INTEGRATION_TEST").as_deref() != Ok("1") {
        return Err("bounded one-UE integration executable: set ICELL_INTEGRATION_TEST=1; production daemon not implemented".into());
    }
    let config = icell_config::Config::from_cli()?;
    let key = credential("ICELL_TEST_K")?;
    let opc = credential("ICELL_TEST_OPC")?;
    let sqn = std::env::var("ICELL_TEST_SQN")?.parse::<u64>()?;
    let mut amf = Amf::new(&config, *key, *opc, sqn)?;
    let n3 = if let Some((upf, ran)) = amf.n3_addresses() {
        let socket = std::net::UdpSocket::bind(upf)?;
        socket.set_read_timeout(Some(Duration::from_secs(30)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        println!("iCell UPF N3 listening on {upf} for configured peer {ran}");
        Some((socket, ran))
    } else {
        None
    };
    let listener = Listener::bind(
        config.listen.amf_ngap,
        Config {
            timeout: Duration::from_secs(20),
            ..Config::new(RanProtocol::Ngap)
        },
    )?;
    println!(
        "iCell AMF listening on {} for configured synthetic PLMN",
        listener.local_addr()?
    );
    let mut assoc = listener.accept()?;
    let mut access = amf.association();
    // Bounds on procedure messages; no unbounded transport/UE allocation.
    for _ in 0..24 {
        let record = assoc.recv()?;
        let result = access.handle(record.stream, &record.payload)?;
        if !result.payload.is_empty() {
            assoc.send(result.stream, &result.payload)?;
        }
        println!("AMF procedure: {:?}", result.status);
        if result.status == Status::Registered {
            if !access.registered() {
                return Err("registration confirmation invariant failed".into());
            }
            println!("Verified protected Registration Complete received");
            if n3.is_none() {
                std::thread::sleep(Duration::from_secs(3));
                return Ok(());
            }
        }
        if result.status == Status::SessionSetupRequested {
            println!(
                "N4 PFCP Session Establishment accepted (forwarding disabled until RAN confirmation)"
            );
        }
        if result.status == Status::SessionActive {
            println!(
                "N4 PFCP Session Modification accepted (matched RAN F-TEID/QFI, forwarding enabled)"
            );
            let manager = access.active_manager().ok_or("active session missing")?;
            let (socket, ran) = n3.as_ref().ok_or("N3 socket missing")?;
            for _ in 0..16 {
                match icell_upf_n3::serve_one(socket, manager, *ran) {
                    Ok(()) => {
                        println!("Verified session-bound N3 ICMP echo reply sent");
                        access.finish_data()?;
                        println!("N4 PFCP Session Deletion accepted; local session released");
                        std::thread::sleep(Duration::from_secs(3));
                        return Ok(());
                    }
                    Err(icell_upf_n3::Error::Io(e)) => return Err(e.into()),
                    Err(_) => eprintln!("Rejected non-gateway or unauthorized N3 datagram"),
                }
            }
            return Err("N3 transaction limit exhausted".into());
        }
    }
    Err("registration procedure limit exhausted".into())
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("iCell AMF SCTP endpoint requires Linux");
}
