#[tokio::main]
async fn main() -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:7777").await?;
    eprintln!("NRF lab listening on 127.0.0.1:7777 (HTTP/2 prior knowledge only)");
    icell_nrf_sbi::serve(listener).await
}
