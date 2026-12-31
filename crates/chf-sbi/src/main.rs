#[tokio::main]
async fn main() -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:7778").await?;
    let connection =
        std::env::var("ICELL_CHARGING_PG_URL").or_else(|_| std::env::var("DATABASE_URL"));
    match connection {
        Ok(url) => {
            let engine = icell_chf_sbi::connect_postgres(&url).await?;
            eprintln!("CHF laboratory HTTP/2 on 127.0.0.1:7778 (local PostgreSQL charging; no automatic balances)");
            icell_chf_sbi::serve(listener, engine).await
        }
        Err(_) => {
            let engine = icell_chf_sbi::demo_engine()
                .map_err(|_| std::io::Error::other("demo charging configuration failed"))?;
            eprintln!("CHF laboratory HTTP/2 on 127.0.0.1:7778 (ephemeral synthetic account)");
            icell_chf_sbi::serve(listener, engine).await
        }
    }
}
