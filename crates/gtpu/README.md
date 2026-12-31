# GTPv1-U laboratory codec

Original Rust implementation of a bounded subset of GTPv1-U:
- exact packet length after the first 8 octets, version/PT bits, TEID, G-PDU opaque T-PDU;
- S/PN/E optional fields and bounded extension chains (16 maximum; 65535-byte integration limit);
- Echo Request/Response basic profile (TEID zero and sequence; mandatory Recovery encoded as zero, obsolete receiver counter ignored);
- minimal PDU Session Container (0x85), uplink/downlink QFI and downlink RQI, without extra timing/PPP/sequence fields.

Unknown comprehension-required extensions are rejected. Low-class opaque extensions are preserved as bytes; reserved CP-only extensions are rejected. Full forwarding rules, supported-extension notifications, optional echo IEs, advanced containers and error/end-marker messages are not implemented. This is an endpoint-lab subset, not broad conformance. No sockets, tunnel allocation, peer validation, sequence/replay detection, retransmission/echo timers, QoS enforcement, payload IP validation, or routing. A codec field such as QFI is metadata, not a QoS guarantee. Synthetic test payloads are not real user traffic.

References:
- [3GPP TS 29.281 v18.4.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129281/18.04.00_60/ts_129281v180400p.pdf), §§5.1, 5.2, 7.2 and 8.2.
- [3GPP TS 38.415 v17.1.0](https://www.etsi.org/deliver/etsi_ts/138400_138499/138415/17.01.00_60/ts_138415v170100p.pdf), §5.5.2–5.5.3.
