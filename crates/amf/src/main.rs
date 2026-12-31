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
    let mut amf = if let Ok(addr) = std::env::var("ICELL_AUTH_ADDR") {
        let token_path = std::env::var("ICELL_AUTH_TOKEN_FILE")?;
        let token = icell_auth::sbi::Token::from_file(std::path::Path::new(&token_path))
            .map_err(|_| "invalid AUSF token file")?;
        let client = icell_auth::sbi::RemoteAuth::new(addr.parse()?, token)
            .map_err(|_| "invalid trusted AUSF endpoint")?;
        let supi =
            icell_identity::Supi::from_imsi(&config.imsi()).map_err(|_| "invalid lab IMSI")?;
        if client
            .profile(&supi)
            .map_err(|_| "AUSF/UDM subscriber lookup denied")?
            != config.subscriber.dnn
        {
            return Err("UDM subscription DNN differs from AMF lab policy".into());
        }
        Amf::new_with_auth(&config, Box::new(client))?
    } else {
        let key = credential("ICELL_TEST_K")?;
        let opc = credential("ICELL_TEST_OPC")?;
        let sqn = std::env::var("ICELL_TEST_SQN")?.parse::<u64>()?;
        Amf::new(&config, *key, *opc, sqn)?
    };
    let external_upf = amf.external_upf();
    let has_data = amf.n3_addresses().is_some();
    let n3 = if let Some((upf, ran)) = amf.n3_addresses().filter(|_| !external_upf) {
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
            if !has_data {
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
            if external_upf {
                if access.active_manager().is_none() {
                    return Err("external UPF activation missing".into());
                }
                println!(
                    "Independent PFCP UPF active; bounded integration window for external UE traffic"
                );
                // The external UPF and independent DN peer own the actual N3
                // datagrams. AMF cannot attest the ping; the runner checks both.
                for _ in 0..5 {
                    access.heartbeat_n4()?;
                    std::thread::sleep(Duration::from_secs(1));
                }
                access.finish_data()?;
                println!("Independent N4 PFCP Session Deletion and Association Release accepted");
                return Ok(());
            }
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
