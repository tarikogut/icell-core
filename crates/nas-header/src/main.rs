use icell_nas_header::Header;
use std::process::ExitCode;

fn hex_bytes(input: &str) -> Result<Vec<u8>, &'static str> {
    let s: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if s.len() % 2 != 0 || !s.is_ascii() {
        return Err("expected even-length ASCII hexadecimal");
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).map_err(|_| "invalid hexadecimal")?;
            u8::from_str_radix(text, 16).map_err(|_| "invalid hexadecimal")
        })
        .collect()
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let first = args
        .next()
        .ok_or("usage: icell-nas-header [--registration] <hexadecimal>")?;
    let registration = first == "--registration";
    let text = if registration {
        args.next().ok_or("a Registration Request is required")?
    } else {
        first
    };
    if args.next().is_some() {
        return Err("provide one hexadecimal argument".into());
    }
    let packet = hex_bytes(&text)?;
    if registration {
        let request = icell_nas_header::registration::RegistrationRequest::decode(&packet)
            .map_err(|e| format!("{e:?}"))?;
        println!(
            "{request:?}; optional_ie_count={}",
            request.optional_ies().count()
        );
        return Ok(());
    }
    let (header, rest) = Header::decode(&packet).map_err(|e| format!("{e:?}"))?;
    println!("{header:?}; opaque_payload_bytes={}", rest.len());
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_hex() {
        assert_eq!(hex_bytes("7e 00 41"), Ok(vec![0x7e, 0, 0x41]));
    }
    #[test]
    fn invalid_hex() {
        for value in ["7e0", "xx", "é"] {
            assert!(hex_bytes(value).is_err());
        }
    }
}
