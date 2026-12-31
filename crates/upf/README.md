# iCell independent UPF

A persistent, independent loopback UDP service consuming real PFCP and GTP-U messages. Strict synthetic test profile, not production UPF or arbitrary network forwarding.

## Service and client

- `icell-upf --config <json>` binds three explicit IPv4 loopback sockets: N4 PFCP, N3 GTP-U and an isolated local IP-packet adapter. Config selects exact trusted CP, RAN and data-network peer IPv4/UDP tuples, private UE allowlist, single private/documentation data peer IP, configured session/transaction limits and recovery epoch. No defaults, wildcard sockets or external IPs. It runs until terminated.
- `icell_upf::client::Client` opens actual UDP PFCP Association Setup and heartbeat, establishes/modifies/deletes distinctly correlated sessions and releases the association. Mandatory IPv4 Node ID, Cause and Recovery Timestamp use standard TS 29.244 root IE encodings. Optional features/resource advertisements, multi-peer association and cryptographic transport protection are unsupported.
- UPF association replacement or peer recovery change/heartbeat lease expiry clears rules and disables data. Client detecting changed UP Recovery Timestamp invalidates all local session references and requires new association. The stored timestamp is explicit fixture input; persistent recovery reconciliation across production outages is not implemented.
- The independent UPF maintains the trusted PFCP SessionTable, not an AMF-local copy. Two directional PDR/FAR match for each private UE. DROP before RAN confirmation; forwarding requires correct source tuple, TEID, QFI, UE IP, data IP and FAR action. Unknown/invalid data is discarded.
- The data adapter carries a complete inner IPv4 packet in a single UDP datagram to a separate trusted local process; it is **not** the standardized N6 IP interface, Ethernet or a public routed network. No raw sockets, host routing or NAT. A separate `icell-dn-echo` binary exists for synthetic ICMP request/reply on the adapter only.

## Optional local usage/rate enforcement

`local_limits` is an optional array in the independent UPF JSON config. Each entry is exactly one authorized UE IPv4 address and positive `quota_bytes`, `bytes_per_second`, `burst_bytes`. The shared bidirectional budget counts successfully forwarded **inner IPv4 octets**, not UDP/GTP headers. A monotonic fractional token bucket limits shared UL/DL throughput and caps burst; valid routed packets that cannot fit the remaining quota or bucket are dropped without forwarding. Untrusted packets fail existing N3/N4/DN checks before quota processing. Config rejects duplicate or unknown UE entries and out-of-range limits. UEs without an explicit entry retain prior unlimited forwarding behavior with usage measured.

Counters are bounded by the explicitly allowed UE list (maximum 4096), with per-UE packets/octets and quota/rate-denied packet totals accessible via `Daemon::usage` and `usage_snapshot`. Aggregate byte/denial totals appear in the process log. Usage persists across PFCP delete, recovery/association replacement and timeout within this daemon's process lifetime; restart of the daemon loses in-memory meter state. This is a trusted local implementation, **not standardized QER, URR, Nchf, durable billing, live budget renewal, per-flow QoS or production quota**. Native raw forwarding-validation methods `uplink` and `downlink` are pure validation/encoding helpers; policy and accounting are applied in the actual daemon socket dispatch (`poll`).

The external process test `local_quota_and_rate_gate_actual_independent_udp` verifies a UE's exact 58-octet shared quota blocks both directions after one round trip, another UE can send independently but its own rate bucket rejects return traffic, and PFCP release/re-association/new TEID cannot restore exhausted quota. The monotonic clock unit test independently verifies fractional refill and exact usage counters. The UERANSIM runner accepts `ICELL_UPF_CONFIG` to select an explicit alternative policy profile, including `crates/amf/fixtures/independent-upf-metered.json`; default fixture remains unchanged. The metered profile was independently verified with UERANSIM 3.4.0 in isolated ARM64 Linux: first ICMP echo succeeds (84 inner bytes UL + 84 DL), a second echo is dropped after quota exhaustion, local quota-denied counter is exactly 1, and PFCP deletion/association release succeeds. Evidence: `crates/amf/fixtures/verified-metered-upf-data.log`. From workspace root, using explicitly synthetic test credentials:

```sh
ICELL_TEST_K=11111111111111111111111111111111 \
ICELL_TEST_OPC=22222222222222222222222222222222 \
ICELL_TEST_SQN=32 \
ICELL_UPF_CONFIG="$PWD/crates/amf/fixtures/independent-upf-metered.json" \
ICELL_EXPECT_QUOTA_DROP=1 crates/amf/run-ueransim-external-upf.sh
```

## Verification

`cargo test -p icell-upf` independently constructs PFCP Association Setup wire fixture and launches the persistent UPF as a separate child process. The test SMF uses its own real UDP N4 client. Two simultaneous UE sessions install unique PDRs, UL/DL TEID/QFI/IP; real N3 datagrams pass through to a distinct UDP data-network peer and return with correct UE and tunnel metadata. Before activation and after deletion data is rejected. Spoofed source UE/QFI rejected while other UE remains active. Restarting the separate process with changed UP Recovery Timestamp invalidates client sessions.

Native macOS and isolated ARM64 Linux tests passed. See `crates/amf/run-ueransim-external-upf.sh` for the separate-process actual UERANSIM one-UE integration profile. Independent two-session UPF verification does **not** establish two independent UERANSIM UE registrations; multi-UE AMF/SMF lifecycle remains separate.

References: [ETSI TS 129 244 V15.9.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129244/15.09.00_60/ts_129244v150900p.pdf), [3GPP TS 29.281](https://www.3gpp.org/dynareport/29281.htm), [3GPP TS 38.415](https://www.3gpp.org/dynareport/38415.htm).
