# iCell independent UPF

A persistent, independent loopback UDP service consuming real PFCP and GTP-U messages. Strict synthetic test profile, not production UPF or arbitrary network forwarding.

## Service and client

- `icell-upf --config <json>` binds three explicit IPv4 loopback sockets: N4 PFCP, N3 GTP-U and an isolated local IP-packet adapter. Config selects exact trusted CP, RAN and data-network peer IPv4/UDP tuples, private UE allowlist, single private/documentation data peer IP, configured session/transaction limits and recovery epoch. No defaults, wildcard sockets or external IPs. It runs until terminated.
- `icell_upf::client::Client` opens actual UDP PFCP Association Setup and heartbeat, establishes/modifies/deletes distinctly correlated sessions and releases the association. Mandatory IPv4 Node ID, Cause and Recovery Timestamp use standard TS 29.244 root IE encodings. Optional features/resource advertisements, multi-peer association and cryptographic transport protection are unsupported.
- UPF association replacement or peer recovery change/heartbeat lease expiry clears rules and disables data. Client detecting changed UP Recovery Timestamp invalidates all local session references and requires new association. The stored timestamp is explicit fixture input; persistent recovery reconciliation across production outages is not implemented.
- The independent UPF maintains the trusted PFCP SessionTable, not an AMF-local copy. Two directional PDR/FAR match for each private UE. DROP before RAN confirmation; forwarding requires correct source tuple, TEID, QFI, UE IP, data IP and FAR action. Unknown/invalid data is discarded.
- The data adapter carries a complete inner IPv4 packet in a single UDP datagram to a separate trusted local process; it is **not** the standardized N6 IP interface, Ethernet or a public routed network. No raw sockets, host routing or NAT. A separate `icell-dn-echo` binary exists for synthetic ICMP request/reply on the adapter only.

## Verification

`cargo test -p icell-upf` independently constructs PFCP Association Setup wire fixture and launches the persistent UPF as a separate child process. The test SMF uses its own real UDP N4 client. Two simultaneous UE sessions install unique PDRs, UL/DL TEID/QFI/IP; real N3 datagrams pass through to a distinct UDP data-network peer and return with correct UE and tunnel metadata. Before activation and after deletion data is rejected. Spoofed source UE/QFI rejected while other UE remains active. Restarting the separate process with changed UP Recovery Timestamp invalidates client sessions.

Native macOS and isolated ARM64 Linux tests passed. See `crates/amf/run-ueransim-external-upf.sh` for the separate-process actual UERANSIM one-UE integration profile. Independent two-session UPF verification does **not** establish two independent UERANSIM UE registrations; multi-UE AMF/SMF lifecycle remains separate.

References: [ETSI TS 129 244 V15.9.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129244/15.09.00_60/ts_129244v150900p.pdf), [3GPP TS 29.281](https://www.3gpp.org/dynareport/29281.htm), [3GPP TS 38.415](https://www.3gpp.org/dynareport/38415.htm).
