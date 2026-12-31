#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use icell_mme::{
        bearer::{qualified_apn, UdpBearer},
        gateway::{Gateway, GatewayProfile},
        read_credential, Mme, Profile, Status,
    };
    use ran_transport::{
        linux::{Config, Listener},
        RanProtocol,
    };
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::time::Duration;
    let config = icell_config::Config::from_cli()?;
    let enb_id = std::env::var("ICELL_LTE_ENB_ID")?.parse::<u32>()?;
    let group = std::env::var("ICELL_LTE_MME_GROUP_ID")?.parse::<u16>()?;
    let code = std::env::var("ICELL_LTE_MME_CODE")?.parse::<u8>()?;
    let sqn = std::env::var("ICELL_TEST_SQN")?.parse::<u64>()?;
    let k = read_credential("ICELL_TEST_K")?;
    let opc = read_credential("ICELL_TEST_OPC")?;
    let profile = Profile::from_config(&config, enb_id, group, code)?;
    let address = *config
        .planned
        .get("mme_s1ap")
        .ok_or("explicit MME S1AP address required")?;
    let mut mme = Mme::new(profile.clone(), *k, *opc, sqn)?;
    let full = std::env::var("ICELL_LTE_FULL_ATTACH").ok().as_deref() == Some("1");
    let mut gateway_thread = None;
    if full {
        let enb: SocketAddrV4 = std::env::var("ICELL_LTE_ENB_GTPU")?.parse()?;
        let data_seconds = std::env::var("ICELL_LTE_DATA_SECONDS")
            .unwrap_or_else(|_| "10".into())
            .parse::<u64>()?;
        if data_seconds > 30 {
            return Err("LTE data window must be at most 30 seconds".into());
        }
        let pool = u32::from(config.subscriber.ue_pool);
        let gateway = Ipv4Addr::from(pool.checked_add(1).ok_or("invalid UE pool")?);
        let ue = Ipv4Addr::from(pool.checked_add(2).ok_or("invalid UE pool")?);
        let gw = Gateway::bind(GatewayProfile {
            imsi: profile.imsi.imsi().into(),
            apn: qualified_apn(&config.subscriber.dnn, &profile),
            mme_ip: Ipv4Addr::LOCALHOST,
            enb,
            s11: "127.0.0.3:2123".parse()?,
            pgw_s8c: "127.0.0.4:2123".parse()?,
            s1u: "127.0.0.3:2152".parse()?,
            sg_s8u: "127.0.0.5:2152".parse()?,
            pg_s8u: "127.0.0.4:2152".parse()?,
            ue,
            gateway,
        })?;
        let backend = UdpBearer::new(
            "127.0.0.1:0".parse()?,
            gw.profile().s11,
            *gw.profile().pgw_s8c.ip(),
        )?;
        mme.enable_full_attach(&config.subscriber.dnn, Box::new(backend))?;
        gateway_thread = Some((
            std::thread::spawn(move || gw.run(Duration::from_secs(120))),
            data_seconds,
        ));
    }
    let listener = Listener::bind(
        address,
        Config {
            timeout: Duration::from_secs(45),
            ..Config::new(RanProtocol::S1ap)
        },
    )?;
    println!(
        "iCell MME: SCTP S1AP listening at {}",
        listener.local_addr()?
    );
    let mut assoc = listener.accept()?;
    for _ in 0..12 {
        let record = assoc.recv()?;
        let result = mme.handle(record.stream, &record.payload)?;
        if !result.payload.is_empty() {
            assoc.send(result.stream, &result.payload)?;
        }
        println!("MME procedure: {:?}", result.status);
        if result.status == Status::Attached {
            if !mme.attached() {
                return Err("MME attachment invariant failed".into());
            }
            println!("Verified protected LTE Attach Complete, E-RAB response and accepted S11 Modify Bearer");
            let (gw, seconds) = gateway_thread.take().ok_or("gateway missing")?;
            std::thread::sleep(Duration::from_secs(seconds));
            mme.release()?;
            let stats = gw.join().map_err(|_| "gateway thread failed")??;
            if !stats.created || !stats.modified || !stats.deleted {
                return Err("EPC control lifecycle incomplete".into());
            }
            println!(
                "Verified S11/S8 Delete Session; ICMP replies forwarded: {}",
                stats.echoes
            );
            return Ok(());
        }
        if result.status == Status::SecurityVerified {
            if !mme.verified() {
                return Err("MME invariant failed".into());
            }
            println!("Verified LTE EPS AKA and protected Security Mode Complete; Attach Accept/E-RAB not enabled");
            std::thread::sleep(Duration::from_secs(3));
            return Ok(());
        }
    }
    Err("MME authorization milestone incomplete".into())
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("iCell MME SCTP endpoint requires Linux");
    std::process::exit(1);
}
