# iCell independent SMF service

Separate persistent process with authenticated local request transport, independent subscription policy, shared Manager, shared PFCP client, and explicit per-session lifecycle. Intended for synthetic isolated integration, not a production Nsmf network service.

`icell-smf-service --config FILE` requires a token file in `ICELL_SMF_TOKEN_FILE` (64 hexadecimal characters, restricted permission). It listens on explicit loopback TCP, with a bounded length-prefixed JSON envelope and constant-time token comparison. This is an authenticated **internal fixture API**, not the standardized Nsmf HTTP/2 service, mTLS or service mesh. The caller (AMF) supplies subscriber and session context only after verified NAS integrity/registration. SMF independently checks explicit permitted synthetic IMSIs, DNN and S-NSSAI. It never trusts a UE packet or allocates merely from a parsed NAS request.

Prepare allocates tentative private UE IPv4 and unique TEID, creates PFCP DROP rules over actual UDP. Confirm requires exact authenticated lease, UE/session identity, QFI, configured RAN IPv4 and nonzero RAN TEID, installs PFCP forwarding and activates local state. Release deletes PFCP and removes local ownership. Process heartbeats maintain the associated independent UPF; failures close its local allocation state and UPF lease expiry prevents stale forwarding.

## Restart verification

`cargo test -p icell-smf-service` launches an independent SMF child process with a real TCP client and live PFCP UDP UPF; rejects invalid token and wrong QFI. An authorized active session forwards actual GTP-U to local data peer. The test terminates the SMF, restarts with a changed explicit Recovery Timestamp and verifies the UPF's old session is gone. Recreating the subscriber/session allocates a distinct lease ID and TEID; the old lease is denied and old tunnel packet is rejected even after the new session activates. Valid recreated data succeeds, followed by deletion and release.

Recovery Timestamp is explicit trusted generation input in this restricted service. Lease IDs carry the 32-bit epoch and TEIDs use a 24-bit epoch tag plus 8-bit monotonic allocation index (max 255 preparations per epoch). Existing `Manager::new` remains unchanged; `Manager::new_seeded` accepts a trusted nonzero seed. A production allocator must persist generation/range ownership without tag reuse, recover records and reconcile missed transactions; explicit epoch test does not provide durable production failover.

## Actual two-UE integration

`crates/amf-multi/run-ueransim-remote-smf.sh` launches this independent SMF, separate AMF, separate UPF, separate local DN peer and UERANSIM gNB/two synthetic UEs in Docker network-none. Two simultaneous registered distinct subscribers received two PDU sessions, both real TUN pings to 192.0.2.5 succeeded, and both sessions deleted with association release. Runtime logs in `crates/amf-multi/fixtures/verified-independent-smf-two-ue.log`, see that crate README for exact runner details.

This remains a bounded integration architecture. Production Nsmf SBI, mTLS, database-backed resource recovery, multi-NF HA, full 3GPP session modification/release, general N6, sustained load and commercial interoperability are not established.
