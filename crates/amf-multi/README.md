# iCell multi-UE AMF integration

A separate executable that retains multiple independently authenticated synthetic UE contexts on a single configured gNB SCTP association. It uses one shared subscriber authentication backend, one bounded SMF Manager and one persistent independent PFCP client association to the separate `icell-upf` daemon. The existing one-UE executable and runner remain available.

## Actual independent two-UE result

2026-12-31 05:35 UTC: the UERANSIM v3.4.0 gNB and two UE instances (explicit synthetic IMSIs 999701234567890 and 999701234567891) established concurrent independent 5G SA registrations and PDU sessions. AMF allocated distinct UE identifiers 1/2, replay-verified NAS security contexts, temporary GUTIs and two independently authorized UE IPs. Each received an actual protected Registration Accept and PDU Session Establishment Accept, and both independent sessions became active under the same PFCP association to the separate UPF.

- Actual TUN addresses: uesimtun0 10.45.0.2 and uesimtun1 10.45.0.3.
- Actual traffic: each TUN pinged the distinct documentation/test IP 192.0.2.5 using only an explicit /32 route in the disposable isolated namespace, never public routing. 1/1 replies for both, zero loss, measured RTTs 4.488 ms and 4.066 ms.
- Independent UPF counted active PFCP sessions 2, legitimate N3 uplink 2/downlink 2, N4 accepted 17/rejected 0; both sessions deleted, count 2 to 1 to 0, association released. Separate data-network echo process verified both frame replies.
- AMF and runner exit codes 0. Synthetic runtime transcript: `fixtures/verified-two-ue.log`. Native correlation and DROP-rule tests passed 2/2.

## Reproduce

Requires Linux Docker, trusted existing UERANSIM v3.4.0 image, official Rust 1.95.0 image, container-local TUN. Build may reach the public Cargo registry; runtime **network none**, no published ports, no RF. The only routing change is the explicit documentation-IP /32 route in the disposable namespace, deleted after each ping. Example public synthetic test keys:

```sh
ICELL_TEST_K=11111111111111111111111111111111 \
ICELL_TEST_OPC=22222222222222222222222222222222 \
ICELL_TEST_SQN=32 \
crates/amf-multi/run-ueransim-multi.sh
```

The runner starts the independent UPF, separate isolated DN echo, multi-UE AMF, independent gNB and UERANSIM `nr-ue -n 2 -t 300 -r`. Both synthetic subscribers are explicitly provisioned in `fixtures/subscribers.json`; source has no genuine SIM keys. The data path is an isolated IP-packet adapter to a separate local DN process, not standardized N6 or Internet routing.

## Technical limits

This is not a production multi-gNB service. The multi-UE integration executable is explicitly gated by ICELL_INTEGRATION_TEST=1, accepts one configured gNB association, one PDU session per UE, fixed configured PLMN/SST/DNN, a maximum of 16 explicitly authorized synthetic subscribers, in-memory shared subscriber backend (separate durable auth service exists but not connected to this test) and one bounded active integration window. Both active UE contexts and shared PFCP sessions are real. No general multi-gNB association handling, subscriber DB integration, NAS release/deregistration exchange, retransmission/timeouts/re-registration, process restart reconciliation, 24/7 service management or production capacity claim. The runner explicitly deletes both PFCP sessions and releases the association after the data test; failed context setup aborts pending resources, and final cleanup attempts release. Actual live roaming, commercial RAN, external network, IMS and VoNR are not established by this test.


## Separate SMF process variant

`run-ueransim-remote-smf.sh` starts separate AMF, SMF, UPF, and DN processes. The AMF remote binary retains protected NAS integrity/ciphering, exact context and session correlation; the SMF independently owns the trusted synthetic subscription policy, UE address/TEID allocation, tentative and active resource lifecycle, and the shared persistent PFCP association to the UPF. A bounded token-authenticated internal length-prefixed loopback TCP JSON protocol mediates the verified context (not a standardized Nsmf HTTP/2 interface). The runner generates an ephemeral token in a permission-restricted temporary file, no genuine keys.

Actual 2026-12-31 05:40 UTC proof: independent two UERANSIM UEs registered and had simultaneous PSI1 PDU sessions, TUN addresses 10.45.0.2 and 10.45.0.3. Both reached distinct isolated documentation IP 192.0.2.5 through independent UPF and DN; 1/1 each, zero loss, 6.050 and 4.274 ms RTT, UPF N3 uplink2/downlink2. Independent SMF session count 1→2→1→0, UPF PFCP count 2→0, accepted22/rejected0 N4, association release and both runner/AMF exits0. Log: `fixtures/verified-independent-smf-two-ue.log`. See `crates/smf-service` for independent restart cleanup test. The earlier in-process SMF runner remains unchanged.

Repeat verification after epoch-coded SMF restart lease/TEID hardening passed at 05:42 UTC: both TUN pings 1/1, 0% loss, RTTs 5.721 and 3.196 ms; both independent UE registrations and PDU sessions succeeded, both PFCP sessions deleted and association released, runner exit0. The archived `verified-independent-smf-two-ue.log` contains this latest repeat. Independent SMF restart test verifies stale TEIDs/leases remain rejected after recreation, not merely while no session exists.

### Automated independent 5GC two-UE gate

See [separate AMF/SMF/UPF software gate](../../docs/5gc-independent-gate.md): `ci/run-independent.sh 5g-multi` adds exact per-UE, N2/N3/N4, independent data and cleanup evidence to the existing automated job.
