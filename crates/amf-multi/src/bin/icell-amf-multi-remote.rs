#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use icell_amf_multi::remote::RemoteAmf;
    use icell_identity::Supi;
    use ran_transport::{
        RanProtocol,
        linux::{Config, Listener},
    };
    use std::time::Duration;
    use zeroize::Zeroizing;
    if std::env::var("ICELL_INTEGRATION_TEST").as_deref() != Ok("1") {
        return Err("bounded synthetic multi-UE integration endpoint only".into());
    }
    fn credential(name: &str) -> Result<Zeroizing<[u8; 16]>, Box<dyn std::error::Error>> {
        let text = Zeroizing::new(std::env::var(name)?);
        if text.len() != 32 || !text.is_ascii() {
            return Err("invalid synthetic key".into());
        }
        let mut key = Zeroizing::new([0u8; 16]);
        for (i, b) in key.iter_mut().enumerate() {
            *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)?;
        }
        Ok(key)
    }
    let config = icell_config::Config::from_cli()?;
    let file = std::env::var("ICELL_MULTI_SUBSCRIBERS_FILE")?;
    let bytes = std::fs::read(file)?;
    if bytes.len() > 8192 {
        return Err("oversize synthetic subscriber fixture".into());
    }
    let subscribers: Vec<String> = serde_json::from_slice(&bytes)?;
    let subscribers = subscribers
        .iter()
        .map(|s| Supi::from_imsi(s).map_err(|_| "invalid synthetic IMSI"))
        .collect::<Result<Vec<_>, _>>()?;
    let expected = subscribers.len();
    let sip_signaling = match std::env::var("ICELL_5GC_SIP_SIGNALING_TEST") {
        Ok(v) if v == "1" => true,
        Ok(_) => return Err("invalid private SIP signaling opt-in".into()),
        Err(std::env::VarError::NotPresent) => false,
        Err(_) => return Err("invalid private SIP signaling opt-in".into()),
    };
    // Fixed two-UE integration only; this is not an IMS or general 5GC
    // service flag. Keep the established existing Internet fixture unchanged.
    if sip_signaling
        && (expected != 2
            || config.subscriber.dnn != "ims"
            || std::env::var("ICELL_IMS_PCSCF_IPV4").as_deref() != Ok("10.45.1.1")
            || std::fs::read_to_string("/proc/net/route")?.lines().count() != 1)
    {
        return Err("private SIP signaling scope mismatch".into());
    }
    let four = match std::env::var("ICELL_5GC_FOUR_UE_TEST") {
        Ok(v) if v == "1" => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return Err("invalid four UE opt-in".into()),
    };
    let eight = match std::env::var("ICELL_5GC_EIGHT_UE_TEST") {
        Ok(v) if v == "1" => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return Err("invalid eight UE opt-in".into()),
    };
    let sixteen = match std::env::var("ICELL_5GC_SIXTEEN_UE_TEST") {
        Ok(v) if v == "1" => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return Err("invalid sixteen UE opt-in".into()),
    };
    if [four, eight, sixteen]
        .into_iter()
        .filter(|flag| *flag)
        .count()
        > 1
    {
        return Err("conflicting bounded UE profiles".into());
    }
    if four || eight || sixteen {
        let profile_count = if four {
            4
        } else if eight {
            8
        } else {
            16
        };
        let approved_ids = [
            "999701234567890",
            "999701234567891",
            "999701234567892",
            "999701234567893",
            "999701234567894",
            "999701234567895",
            "999701234567896",
            "999701234567897",
            "999701234567898",
            "999701234567899",
            "999701234567900",
            "999701234567901",
            "999701234567902",
            "999701234567903",
            "999701234567904",
            "999701234567905",
        ];
        if sip_signaling
            || expected != profile_count
            || config.subscriber.dnn != "internet"
            || std::env::var_os("ICELL_IMS_PCSCF_IPV4").is_some()
            || subscribers
                .iter()
                .map(|s| s.imsi())
                .collect::<std::collections::BTreeSet<_>>()
                != approved_ids[..profile_count].iter().copied().collect()
            || std::fs::read_to_string("/proc/net/route")?.lines().count() != 1
        {
            return Err("bounded UE synthetic profile mismatch".into());
        }
    }
    let k = credential("ICELL_TEST_K")?;
    let opc = credential("ICELL_TEST_OPC")?;
    let sqn = std::env::var("ICELL_TEST_SQN")?.parse::<u64>()?;
    let smf_addr = std::env::var("ICELL_SMF_ADDR")?.parse()?;
    let token = icell_smf_service::Token::from_file(std::path::Path::new(&std::env::var(
        "ICELL_SMF_TOKEN_FILE",
    )?))?;
    let smf = icell_smf_service::Client::new(smf_addr, token)?;
    let mut amf = RemoteAmf::new(&config, subscribers, *k, *opc, sqn, smf)?;
    if let Ok(pcscf) = std::env::var("ICELL_IMS_PCSCF_IPV4") {
        if config.subscriber.dnn != "ims" {
            return Err("P-CSCF requires the synthetic IMS DNN".into());
        }
        amf = amf.with_pcscf(pcscf.parse()?)?;
    }
    let listener = Listener::bind(
        config.listen.amf_ngap,
        Config {
            timeout: Duration::from_secs(15),
            ..Config::new(RanProtocol::Ngap)
        },
    )?;
    println!(
        "iCell multi-UE AMF with independent SMF ready on {} for {expected} synthetic subscribers",
        listener.local_addr()?
    );
    let mut assoc = listener.accept()?;
    for _ in 0..(expected * 16 + 4) {
        let record = assoc.recv()?;
        let output = amf.handle(record.stream, &record.payload)?;
        if !output.payload.is_empty() {
            assoc.send(output.stream, &output.payload)?;
        }
        println!(
            "AMF status {:?} UE {:?}; registered {} active {}",
            output.status,
            output.amf_ue_id,
            amf.registered_count(),
            amf.active_count()
        );
        if amf.active_count() == expected {
            if four {
                if !amf.distinct_confirmed_four() {
                    return Err("four UE committed ownership mismatch".into());
                }
                println!("ICELL_5GC_FOUR_CONFIRMED_OWNERS=4");
            }
            if eight {
                if !amf.distinct_confirmed_eight() {
                    return Err("eight UE committed ownership mismatch".into());
                }
                println!("ICELL_5GC_EIGHT_CONFIRMED_OWNERS=8");
            }
            if sixteen {
                if !amf.distinct_confirmed_sixteen() {
                    return Err("sixteen UE committed ownership mismatch".into());
                }
                println!("ICELL_5GC_SIXTEEN_CONFIRMED_OWNERS=16");
            }
            println!("All {expected} distinct UE sessions concurrently active");
            // Allow the independent source-bound SIP drivers a bounded longer
            // window without changing the standard two-UE echo gate.
            let window = if sip_signaling {
                45
            } else if sixteen {
                40
            } else if eight {
                24
            } else if four {
                16
            } else {
                8
            };
            for _ in 0..window {
                amf.heartbeat()?;
                std::thread::sleep(Duration::from_secs(1));
            }
            amf.finish_all()?;
            println!("All {expected} PFCP sessions deleted; association released");
            return Ok(());
        }
    }
    Err("multi-UE message limit exceeded".into())
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux SCTP required");
}
