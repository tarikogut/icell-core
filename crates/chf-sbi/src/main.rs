#[tokio::main]
async fn main() -> std::io::Result<()> {
    let c = icell_config::Config::from_cli()?;
    c.ensure_synthetic_subscriber()?;
    let listener = tokio::net::TcpListener::bind(c.listen.chf_sbi).await?;
    let connection =
        std::env::var("ICELL_CHARGING_PG_URL").or_else(|_| std::env::var("DATABASE_URL"));
    let (mcc, mnc) = (&c.network.mcc, &c.network.mnc);
    match connection {
        Ok(url) => {
            let engine = icell_chf_sbi::connect_postgres(&url).await?;
            eprintln!(
                "CHF {} PLMN {}-{} (local PostgreSQL; no automatic funding)",
                listener.local_addr()?,
                mcc,
                mnc
            );
            icell_chf_sbi::serve_with_plmn(listener, engine, mcc, mnc).await
        }
        Err(_) => {
            let engine = icell_chf_sbi::demo_engine_for_plmn(mcc, mnc, &c.subscriber.msin)
                .map_err(|_| std::io::Error::other("demo charging configuration failed"))?;
            eprintln!(
                "CHF {} PLMN {}-{} (ephemeral synthetic account)",
                listener.local_addr()?,
                mcc,
                mnc
            );
            icell_chf_sbi::serve_with_plmn(listener, engine, mcc, mnc).await
        }
    }
}
