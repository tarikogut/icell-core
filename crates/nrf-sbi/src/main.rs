#[tokio::main]
async fn main() -> std::io::Result<()> {
    let config = icell_config::Config::from_cli()?;
    let listener = tokio::net::TcpListener::bind(config.listen.nrf_sbi).await?;
    eprintln!(
        "NRF lab {} (HTTP/2 prior knowledge only)",
        listener.local_addr()?
    );
    icell_nrf_sbi::serve(listener).await
}
