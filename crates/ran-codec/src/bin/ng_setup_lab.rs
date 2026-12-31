#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use ran_codec::ng::{
        LabProfile, NgSetupResponseConfig, encode_ng_setup_response, validate_ng_setup_request,
    };
    use ran_transport::{
        RanProtocol,
        linux::{Config, Listener},
    };
    use std::time::Duration;
    let c = icell_config::Config::from_cli()?;
    let n = &c.network;
    let plmn = n.plmn()?.encode();
    let profile = LabProfile {
        plmn,
        gnb_id: c.ran.gnb_id,
        gnb_id_bits: usize::from(c.ran.gnb_id_bits),
        tac: n.tac_bytes(),
        sst: n.sst,
    };
    let response = encode_ng_setup_response(&NgSetupResponseConfig {
        plmn,
        amf_name: n.amf_name.clone(),
        amf_region_id: n.amf_region_id,
        amf_set_id: n.amf_set_id,
        amf_pointer: n.amf_pointer,
        relative_capacity: n.relative_capacity,
        sst: n.sst,
    })
    .map_err(|e| format!("invalid NG Setup response: {e:?}"))?;
    let listener = Listener::bind(
        c.listen.amf_ngap,
        Config {
            timeout: Duration::from_secs(15),
            ..Config::new(RanProtocol::Ngap)
        },
    )?;
    println!(
        "NG Setup lab {} PLMN {}-{}, gNB {}, TAC {}, SST {}",
        c.listen.amf_ngap, n.mcc, n.mnc, c.ran.gnb_id, n.tac, n.sst
    );
    let mut assoc = listener.accept()?;
    let record = assoc.recv()?;
    if record.stream != 0 {
        return Err("NG Setup requested on unsupported stream".into());
    }
    validate_ng_setup_request(&record.payload, &profile)
        .map_err(|e| format!("Rejected invalid setup: {e:?}"))?;
    assoc.send(record.stream, &response)?;
    println!("NG Setup response sent (configured lab profile).");
    std::thread::sleep(Duration::from_secs(3));
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This SCTP lab executable requires Linux.");
}
