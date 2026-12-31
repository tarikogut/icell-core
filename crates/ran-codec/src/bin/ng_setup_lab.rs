#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use ran_codec::{
        Criticality, Ie, SetupProtocol, encode_setup_response,
        ng::{LabProfile, validate_ng_setup_request},
    };
    use ran_transport::{
        RanProtocol,
        linux::{Config, Listener},
    };
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::time::Duration;
    fn hex(s: &str) -> Vec<u8> {
        s.trim()
            .as_bytes()
            .chunks_exact(2)
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect()
    }
    let profile = LabProfile {
        plmn: [0x99, 0xf9, 0x07],
        gnb_id: 1,
        gnb_id_bits: 32,
        tac: [0, 0, 1],
        sst: 1,
    };
    let listener = Listener::bind(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 38412),
        Config {
            timeout: Duration::from_secs(15),
            ..Config::new(RanProtocol::Ngap)
        },
    )?;
    println!("Listening for synthetic profile: PLMN 999-70, gNB 1, TAC 1, SST 1");
    let mut assoc = listener.accept()?;
    let record = assoc.recv()?;
    if record.stream != 0 {
        return Err("NG Setup requested on unsupported stream".into());
    }
    validate_ng_setup_request(&record.payload, &profile)
        .map_err(|e| format!("Rejected invalid setup: {e:?}"))?;
    let ies = vec![
        Ie {
            id: 1,
            criticality: Criticality::Reject,
            value: hex(include_str!("../../fixtures/lab-ng-ie-1.hex")).into(),
        },
        Ie {
            id: 96,
            criticality: Criticality::Reject,
            value: hex(include_str!("../../fixtures/lab-ng-ie-96.hex")).into(),
        },
        Ie {
            id: 86,
            criticality: Criticality::Ignore,
            value: hex(include_str!("../../fixtures/lab-ng-ie-86.hex")).into(),
        },
        Ie {
            id: 80,
            criticality: Criticality::Reject,
            value: hex(include_str!("../../fixtures/lab-ng-ie-80.hex")).into(),
        },
    ];
    let response = encode_setup_response(SetupProtocol::Ngap, ies)
        .map_err(|e| format!("Invalid response: {e:?}"))?;
    assoc.send(record.stream, &response)?;
    println!("NG Setup response sent (synthetic lab profile only).");
    std::thread::sleep(Duration::from_secs(3));
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This SCTP lab executable requires Linux.");
}
