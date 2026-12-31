use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;
fn main() -> io::Result<()> {
    let c = icell_config::Config::from_cli()?;
    let mut s =
        TcpStream::connect_timeout(&c.listen.runtime_health.into(), Duration::from_secs(3))?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.set_write_timeout(Some(Duration::from_secs(3)))?;
    s.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut body = Vec::new();
    s.take(4096).read_to_end(&mut body)?;
    if body.starts_with(b"HTTP/1.1 200 OK\r\n") {
        println!("iCell enabled integration services ready");
        Ok(())
    } else {
        Err(io::Error::other("iCell enabled services are not ready"))
    }
}
