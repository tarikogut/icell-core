#![forbid(unsafe_code)]
//! Deterministic malformed input regression checks, not coverage-guided fuzzing.
#[cfg(test)]
mod tests {
    fn exercise(b: &[u8]) {
        let _ = diameter::Message::parse(b);
        let _ = ims_sip::Message::parse(b);
        let _ = icell_smpp::Pdu::decode(b);
        let _ = icell_msrp::Send::decode(b);
        let _ = icell_msrp::Cpim::decode(b);
        let _ = icell_gtpv2c::Packet::decode(b);
        let _ = icell_gtpu::Packet::decode(b);
        let _ = icell_pfcp::Header::decode(b);
        let _ = icell_nas_session::SessionMessage::decode_with_epco(b);
    }
    #[test]
    fn bounded_deterministic_random_corpus_does_not_panic() {
        let mut state: u32 = 0x29ac1825;
        for n in 0..=512 {
            for _ in 0..8 {
                let b: Vec<u8> = (0..n)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 17;
                        state ^= state << 5;
                        state as u8
                    })
                    .collect();
                exercise(&b);
            }
        }
    }
    #[test]
    fn oversized_inputs_fail_before_parsing() {
        let b = vec![0x41; diameter::MAX_FRAME + 1];
        assert!(diameter::Message::parse(&b).is_err());
        assert!(ims_sip::Message::parse(&b).is_err());
        assert!(icell_smpp::Pdu::decode(&b).is_err());
        assert!(icell_msrp::Send::decode(&b).is_err());
        assert!(icell_msrp::Cpim::decode(&b).is_err());
        assert!(icell_gtpv2c::Packet::decode(&b).is_err());
        assert!(icell_gtpu::Packet::decode(&b).is_err());
        assert!(icell_pfcp::Header::decode(&b).is_err());
        assert!(icell_nas_session::SessionMessage::decode_with_epco(&b).is_err());
    }
    #[test]
    fn structured_prefix_truncations_and_single_byte_mutations_do_not_panic() {
        let examples: &[&[u8]]=&[
            b"OPTIONS sip:user@ims.invalid SIP/2.0\r\nVia: SIP/2.0/TCP 127.0.0.1;branch=z9hG4bK-r\r\nFrom: <sip:a@ims.invalid>;tag=t\r\nTo: <sip:b@ims.invalid>\r\nCall-ID: example\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 10\r\nContent-Length: 0\r\n\r\n",
            &[1,0,0,20,0x80,0,1,1,0,0,0,0,0,0,0,1,0,0,0,2],
            &[0,0,0,16,0,0,0,0x15,0,0,0,0,0,0,0,1],
            &[0x30,0xff,0,1,0,0,0,1,0x45],
            &[0x40,32,0,4,0,0,1,0],
            &[0x20,1,0,4,0,0,1,0],
        ];
        for example in examples {
            for i in 0..example.len() {
                exercise(&example[..i]);
                for value in [0, 0xff, 0x0a, 0x0d] {
                    let mut modified = example.to_vec();
                    modified[i] = value;
                    exercise(&modified);
                }
            }
        }
    }
}
