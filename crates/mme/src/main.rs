#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use icell_mme::{read_credential, Mme, Profile, Status};
    use ran_transport::{
        linux::{Config, Listener},
        RanProtocol,
    };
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
    let mut mme = Mme::new(profile, *k, *opc, sqn)?;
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
    for _ in 0..4 {
        let record = assoc.recv()?;
        let result = mme.handle(record.stream, &record.payload)?;
        if !result.payload.is_empty() {
            assoc.send(result.stream, &result.payload)?;
        }
        println!("MME procedure: {:?}", result.status);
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
