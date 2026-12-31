fn main() -> std::io::Result<()> {
    let c = icell_config::Config::from_cli()?;
    println!(
        "Valid lab config: MCC={} MNC={} TAC={} SST={} AMF={}",
        c.network.mcc, c.network.mnc, c.network.tac, c.network.sst, c.network.amf_name
    );
    println!(
        "UE subnet: {}/{} DNN={}",
        c.subscriber.ue_pool, c.subscriber.ue_prefix, c.subscriber.dnn
    );
    for (k, v) in c.listen.all() {
        println!("implemented lab entry point {k}: {v}");
    }
    for (k, v) in &c.planned {
        println!("planned only {k}: {v}");
    }
    Ok(())
}
