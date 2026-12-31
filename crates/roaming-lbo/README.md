# iCell local breakout

A bounded isolated 5GS local-breakout component. The visited anchor topology is
described by 3GPP TS 23.501 v15.7.0 §4.2.4 (https://www.etsi.org/deliver/etsi_ts/123500_123599/123501/15.07.00_60/ts_123501v150700p.pdf).
This is a subset integration test and is not a 3GPP conformance claim.

- Separate home and visited agreement registries must both explicitly permit
  local breakout for the exact tenant, PLMNs (including MNC width), counterpart
  realm and N32 service. The admission profile is trusted configuration, not
  an authenticated SUPI learned over the network.
- Local octet charging is bound to visited tenant/PLMN/IMSI and one rating group.
  Credit is reserved before use; valid IPv4 packets within the exact visited
  DN boundary decrement the quota. Release reconciles usage and unused reserve.
- The independent child UPF accepts actual loopback N4 association and session
  messages, and GTP-U N3 data only through matching installed PDR/FAR/QFI. The
  parent owns the local IP adapter and charging gate; no home anchor/tunnel is
  configured. Exhausted downlink is not injected, and exhausted uplink must
  not be forwarded beyond this adapter. The child does not independently
  enforce charging.
- Test evidence: `cargo test -p icell-roaming-lbo` runs 2 integration tests:
  tenant/PLMN/route authorization negative tests and bidirectional local
  data/48-octet reconciliation in an independent UPF OS process.
- Pending: authenticated home subscription/AMF handoff, real inter-PLMN policy
  signaling, native UPF QER/URR charging integration and crash recovery,
  standardized N6/TUN, EPS local breakout, live carrier/RAN interoperation.
  No Internet traffic, real subscriber, certificate or physical RF is involved.
