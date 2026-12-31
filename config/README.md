# Central iCell integration deployment configuration

All executable integration entry points use the same validated JSON. Start with
`integration.json` (999-70) or `integration-001-001.json` (001-001, three-digit MNC).
Use strings for MCC/MNC and MSIN so leading zeroes are never lost. IP/port
bindings are numeric IPv4 loopback only and distinct; no automatic RF or
external network is started. The `planned` map reserves topology values
for future services; it does NOT mean those network functions listen.

```sh
cargo run -p icell-config -- --config config/integration-001-001.json
cargo run -p icell-integration-demo -- --config config/integration-001-001.json
cargo run -p icell-nrf-sbi -- --config config/integration-001-001.json
cargo run -p icell-chf-sbi -- --config config/integration-001-001.json
# Linux SCTP NG Setup only:
cargo run -p ran-codec --bin ngap_setup -- --config config/integration-001-001.json
# HSS/OCS bounded one-peer TCP integration (dedicated synthetic DB required for HSS):
# ICELL_HSS_PG_URL supplied by trusted local secret configuration, not JSON.
ICELL_HSS_APP=s6a cargo run -p icell-hss-diameter --bin hss_service -- --config config/integration-001-001.json
ICELL_HSS_APP=cx cargo run -p icell-hss-diameter --bin hss_service -- --config config/integration-001-001.json
cargo run -p diameter-cc --bin ocs_service -- --config config/integration-001-001.json
```

Every command supports `--config <path>`, `ICELL_CONFIG`, or the embedded
example (in that precedence). CHF/OCS use a short-lived synthetic balance
unless explicit local `ICELL_CHARGING_PG_URL` is supplied. CHF also accepts
explicit `DATABASE_URL` as documented by its binary. HSS uses only local
`ICELL_HSS_PG_URL`, applies its schema migration but never auto-seeds
subscribers. Database credentials are never placed in the JSON. Synthetic
HSS and CHF profiles accept MCC 001/999 only. NGAP encoding itself supports
syntactically valid MCC/MNC and rejects a peer advertising a different
wire PLMN. HSS and OCS are bounded one-peer sessions, not production servers.

Validation covers missing/unknown fields, PLMN digit lengths, MSIN length,
24-bit TAC, gNB ID/width, AMF set/pointer ranges, SST, private IPv4 UE
subnet/DNN, configured Diameter identities, non-loopback/duplicate ports.
MCC/MNC, TAC/SST, GUAMI and DNN/pool are used by the in-process demo;
NG Setup responses use the configured PLMN, name, GUAMI and capacity.
The NRF, CHF, HSS and OCS binaries bind their actual configured addresses.

**Not yet a fully orchestrated core.** MME S1AP, UPF UDP/N4/PFCP,
IMS SIP, AMF/SMF/UDM/AUSF/PCF SBI listeners remain planned. No live external
operator, complete independent UE registration or production RF test
is certified by these settings.

## Independent configured NGAP result

The 999-71 alternate profile uses SCTP 127.0.0.1:39412, gNB 23 (32-bit), TAC 23, SST 2, AMF region 2/set 3/pointer 4/capacity 128. On 2026-12-31, UERANSIM v3.4.0 in a disposable Linux container with --network none reported “NG Setup procedure is successful”; exit 0. No external ports or RF.

The three-digit test peers for 001-001 and 310-260 advertised different TBCD PLMN values than their YAML: expected 00 11 00 vs observed 00 01 10, and expected 13 00 62 vs observed 13 20 06 respectively. The server rejected both rather than changing its configured MNC or weakening validation. The independent APER vectors for three-digit PLMN and the in-process 001-001 registration plus actual HSS/CHF configured services passed. This is not evidence of independent three-digit NGAP interoperability.

## Roaming and hosted MVNO integration configuration

- `roaming-policy.json` describes synthetic partner PLMNs, realm, tenant,
  inbound/outbound direction, allowed services and home-routed/local-breakout.
  Validate with `cargo run -p icell-roaming-policy -- --config config/roaming-policy.json`.
- `diameter-route.json` explicitly sets one trusted synthetic route
  (listener 3867, upstream HSS 3868). Check before opening any sockets:
  `cargo run -p diameter-router --bin diameter_router -- --config config/diameter-route.json --check`.
  Run without `--check` for a single bounded loopback connection.
- `roaming-hss.json` enables the explicit S6a relay policy; the direct
  profile remains default. Use the HSS integration command with this file and
  a dedicated local HSS database pre-provisioned with a synthetic subscriber.
  The relay's CER identity, original peer identity and visited PLMN (different from home PLMN) are configured separately;
  the one required Route-Record is checked. This is not transport authentication
  for production; never expose the local test port to an operator.
- The PostgreSQL MVNO administrator CLI supports tenant/operator and IMSI/DNN
  binding configuration (see its README). The in-process tenant gate validates
  the actual registry + HSS + charging and explicit roaming agreement.
- TLS-only N32-c exchange uses trusted integration certificates and peer allowlists;
  no N32-f or external SEPP links, S8/N9 tunnel or actual roaming attach is active.

The [N32-C profile example](../crates/roaming-n32/profile.example.json) requires explicit DER integration CA, leaf, key and pinned peer certificate files. `cargo run -p icell-roaming-n32 -- --check path.json` validates the trusted route without a network call; `--exchange` may connect only to a configured numeric loopback peer with verified mTLS. No keys are shipped.

The configured direct DRA-to-HSS test (2026-12-31) used actual
`diameter_router` 127.0.0.1:3867 and PostgreSQL-backed `hss_service`
127.0.0.1:3868; a separate synthetic Diameter client completed CER/CEA,
AIR/AIA and ULR/ULA for home 001-01, visited 999-01. HSS SQN advanced and
the visited MME association persisted. Both programs and the private test
database exited, no external traffic. This is a integration S6a exchange, not an
attached roaming UE or an operator commercial arrangement.
