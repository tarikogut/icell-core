# N9 home-routed laboratory transport

This crate provides an explicitly configured, bidirectional GTP-U data path between visited and home UPF endpoints using real UDP. A successful roaming-policy authorization for N9 and HomeRouted is required before installing either direction of a session. The scope is isolated IPv4 testing, not production user-plane forwarding or a complete UPF.

## API / integration boundary

- `Endpoint::bind(Role::{Visited,Home}, SocketAddrV4)`: IPv4 loopback only, explicit binding, bounded socket timeouts. `local_addr` returns the bound address; conventional GTP-U port is 2152. Ephemeral ports are useful for tests. Linux supports distinct 127/8 addresses on the same conventional port; other OSes may require configured loopback aliases or distinct ports.
- `provision(&mut self, &Registry, &Request, SessionSpec)`: explicit local authenticated-policy context, N9 service and appropriate visited/inbound or home/outbound direction, HomeRouted anchor. SessionSpec contains trusted session ID, UE IPv4, fixture data-peer IPv4, home and visited socket addresses, separate receiver-allocated uplink/downlink TEIDs and QFI. Mapping control-plane N16/PFCP bindings into this API is a caller responsibility.
- `send(session_id, inner_ipv4)` and `recv()`: genuine GTPv1-U G-PDU with minimal UL/DL PDU Session Container, checked direction and QFI. Receiver authenticates only the provisioned local source tuple and session fields; this **is not cryptographic authentication**.
- `remove(session_id)` and `session_count()`: explicit lifecycle. Max 128 local sessions, checked duplicate IDs, TEIDs and UE addresses. Revocation, dynamic policy refresh and cross-process persistent control-plane reconciliation are integration responsibilities.
- Receive rejects non-provisioned source IP/port, TEID, QFI, direction, malformed GTP headers, unsupported extensions, noncanonical packets, excessive length, wrong inner source/destination, malformed IPv4 header/checksum, options/fragments and TTL zero. Inner UE IPv4 private; fixture data peer private or RFC 5737 documentation ranges. Neither inner addresses nor arbitrary incoming data cause host routing activity. No kernel forwarding, NAT, TUN/TAP, public ports, external socket destinations or Internet forwarding.

## Tests and independent fixtures

The Python-standard-library generator in `fixtures/generate.py` constructs synthetic IPv4/UDP inner packet checksums and GTP-U wire headers independently; byte-for-byte fixture equality is tested in Rust. The test additionally sends real UDP G-PDUs in each direction between two distinct sockets, not just roundtripping a codec. Adversarial tests use a separate socket and malformed packets from an authorized source. The policy fixture has explicit inbound/outbound home-routed N9 agreements between synthetic PLMNs 999-70 and 999-71.

- Native macOS: 4/4 passed.
- ARM64 Linux Docker (network disabled, no published ports): 5/5 passed, including two conventional-port IPv4 loopback aliases.
- No container or server was left running after the test.

```sh
python3 fixtures/generate.py
cargo test -p icell-n9
```

## Standards and limits

- [3GPP TS 23.501](https://www.3gpp.org/dynareport/23501.htm) defines the 5G System architecture and N9 between UPFs.
- [3GPP TS 29.281 v18.4.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129281/18.04.00_60/ts_129281v180400p.pdf) defines GTPv1-U, G-PDU and UDP transport.
- [3GPP TS 38.415](https://www.3gpp.org/dynareport/38415.htm) defines the PDU Session user plane protocol, including the PDU Session Container.
- [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) IPv4 documentation blocks.

The module does not implement PFCP establishment/modification/recovery, inter-UPF network security, tunnel persistence, real packet routing, IPv6, GTP control notifications, sequence/reordering, QoS scheduling/charging, handover, or production NF operation. N16/PFCP lifecycle and security require separate integration tests. Do not treat the loopback fixture as evidence of live roaming or subscriber traffic.
