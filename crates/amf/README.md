# iCell AMF / one-UE integration endpoint

This crate connects real Linux SCTP/NGAP to the authenticated NAS controller and session manager. The separate reusable `Amf` / `Access` state machine correlates one explicit access context with the configured PLMN, gNB, TAC, SCTP stream and AMF/RAN UE identifiers. The `icell-amf` executable is **a deliberately bounded one-peer, one-synthetic-UE integration test endpoint**, not a production daemon: it refuses to run unless `ICELL_INTEGRATION_TEST=1`, requires explicit test credentials, and exits after verified registration (registration-only configuration) or a single valid gateway ICMP transaction (N3 integration configuration). No arbitrary Internet routing, real subscriber credentials, radio transmission or network exposure.

## Real independent UE procedure verified

The independent UERANSIM v3.4.0 nr-gnb and nr-ue ran in the same disposable Linux ARM64 Docker container as the Rust AMF, using `--network none`; no ports published, no RF. A container-local TUN device and NET_ADMIN capability were enabled solely for the simulated UE's TUN interface. The gNB connected to `127.0.0.1:38412` over SCTP, and the configured N3 endpoints were UPF `127.0.0.2:2152` and gNB `127.0.0.3:2152`.

Observed successful user-plane path (2026-12-31):
1. Dynamic NG Setup and InitialUEMessage.
2. Genuine 5G-AKA Authentication Request/Response and verified Security Mode Complete (NEA2/NIA2 and original registration replay verification).
3. Initial Context Setup with derived K_gNB, correlated RAN response, protected Registration Accept and Complete.
4. Protected PDU Session Establishment Request against explicitly provisioned DNN/slice policy, tentative UE IP/TEID, PDU Session Resource Setup, exact RAN response matching AMF/RAN IDs, PSI, QFI and configured downlink GTP-U peer. Only then activate resources.
5. UE reported `Initial Registration is successful`, `PDU Session establishment is successful PSI[1]`, and `TUN interface[uesimtun0, 10.45.0.2] is up`. Actual ICMP gateway echo from UE 10.45.0.2 to 10.45.0.1 via uesimtun0: 1 transmitted, 1 received, 0% loss (example RTT 0.509 ms). AMF reported `Verified session-bound N3 ICMP echo reply sent`, both processes exited 0.

The UE simulator selected a /16 TUN address for IPv4 PDU address information; the SMF allocation and gateway remained constrained to the configured private /24. This is a local gateway response, not public forwarding.

## Reproduction

Requires Linux Docker with official `rust:1.95.0-bookworm`, an existing trusted ARM64-compatible UERANSIM v3.4.0 image containing nr-gnb, nr-ue, ip and ping, and Linux container TUN capability. The actual test used the existing local image `hamza-ueransim:3.4.0` (override `ICELL_UE_IMAGE` for another trusted equivalent). Build stage may fetch Cargo registry packages; **runtime is network-disabled**. Only synthetic fixture credentials: the following values are intentionally public test inputs, never real SIM secrets.

```sh
ICELL_TEST_K=11111111111111111111111111111111 \
ICELL_TEST_OPC=22222222222222222222222222222222 \
ICELL_TEST_SQN=32 \
crates/amf/run-ueransim.sh
```

The runner checks input syntax, generates a temporary UE YAML from the credential-free template, builds with a temporary target, starts the isolated container, waits for UE PDU setup, runs the assigned gateway ping, checks both exit codes and removes temporary files/containers. It never changes host routing or publishes a port. Test fixtures in `fixtures/` hold synthetic PLMN 999-70, IMSI template (test subscriber), slice SST1, TAC1 and DNN internet.

Native unit tests: `cargo test -p icell-amf -p icell-smf-session`: correlation errors and access drop cleanup plus tentative/invalid authorization rollback. `icell-smf-session` splits building the protected Accept while provisioning from activation after a trusted exact RAN response; invalid setup or association drop releases the local allocation.

## Remaining work

This success establishes a real 5G SA UE control and local user-plane milestone, not all network functions. The current one-peer executable intentionally ends after one transaction. Persistent multi-association/multi-UE service, timeouts/retransmissions/reconnect, globally safe GUTI/UE identifier allocation, subscriber persistence and SQN recovery, N2 release/error handling, persistent inter-process PFCP association establishment, heartbeat/recovery and production UPF provisioning, handover, scalable asynchronous UPF dataplane, policy/charging persistence, network security and IMS voice/VoNR integration remain distinct requirements. No complete production compliance or public-network deployment is claimed.


## N4 session lifecycle and data gate

For data-mode integration, the profile requires explicit distinct loopback PFCP endpoints at the conventional port 8805: `planned.smf_pfcp` (127.0.0.1:8805) and `planned.upf_pfcp` (127.0.0.2:8805). The N4 module exchanges actual PFCP Session Establishment, Modification and Deletion UDP datagrams using the existing strict PFCP codec and separately maintained UPF SessionTable. A preauthorized exact loopback CP peer is used; there is no claim of external association negotiation or peer cryptographic authentication.

Establishment installs separate IPv4 uplink and downlink PDRs for the tentative UE address, UPF F-TEID and QFI, with both FARs DROP. After the exact correlated NGAP response, Modification installs the core uplink forwarding FAR and access downlink FAR with the RAN F-TEID. The Manager is then activated, and the N3 gateway endpoint is inaccessible until the independent PFCP table confirms the expected installed rules. Successful gateway response is followed by PFCP Deletion and local resource release. Missing/mismatched responses and errors close the local gate, release tentative/active resources, and attempt deletion; unconfirmed remote cleanup is never represented as successful.

The CP and UPF sockets use real UDP but are hosted in one bounded integration process, with independent PFCP state rather than a separate persistent UPF NF daemon. N4 tests verify exact local peer/sequence/Cause/SEID correlation, DROP-before-confirm behavior, matching RAN activation, rejection of wrong RAN address/zero TEID/nonloopback, and confirmed deletion. A network-separated production PFCP association and general programmable dataplane remain future work.

The complete independent UERANSIM runner was repeated with N4 enabled: 2026-12-31 05:15:27 UTC, real UE registration and PSI1 establishment, TUN address 10.45.0.2, PFCP Establishment accepted (DROP), Modification accepted (forwarding enabled), one gateway ICMP request/reply (1/1, 0% loss, 0.865 ms RTT), confirmed PFCP Deletion and local session release; runner exit 0. The captured synthetic runtime log is `fixtures/verified-ue-n4-data.log`.

## Independent persistent UPF and data-network peer

`run-ueransim-external-upf.sh` is the separate-process test variant. The explicit `planned.upf_dn_adapter` setting selects independent UPF mode (the original in-process test runner remains unchanged). It uses persistent UPF process `icell-upf` and separate synthetic data-network process `icell-dn-echo`. The AMF uses real PFCP Association Setup/Heartbeat and correlated session establishment/modification/deletion/release over UDP. The N3 socket belongs to the external UPF process, which enforces the installed PFCP PDR/FAR, QFI, UE/tunnel and exact peer before passing complete inner IP packets to the separate local data-network peer. The adapter is explicitly a scoped local UDP packet adapter, not standardized N6 or public Internet forwarding.

2026-12-31 05:32 UTC verified independent UERANSIM UE from TUN 10.45.0.2 to distinct documentation/test target **192.0.2.5** (not its gateway 10.45.0.1). A /32 route just for that destination was added then removed in the disposable Docker network namespace. Ping 1/1, zero loss, RTT 4.473 ms. UPF counted one real N3 uplink and one downlink; N4 accepted eleven transactions, zero rejected, active PFCP table 1 to zero after deletion/release; external DN process verified authorized ICMP echo. Both AMF and runner exited zero. See `fixtures/verified-external-upf-data.log`; all processes and the disposable container stopped. Same explicit public synthetic test inputs as above; run `crates/amf/run-ueransim-external-upf.sh`.
