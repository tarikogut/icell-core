# iCell CHF SBI / ECE interface laboratory

Original HTTP/2 prior-knowledge cleartext loopback API with the iCell charging engine for a restricted session-based Nchf ConvergedCharging interface. It implements the public standard's URI, JSON naming, quota grant and HTTP success-code subset, as original iCell code.

Primary references: [3GPP TS 32.291 Release 17 v17.11.0](https://www.etsi.org/deliver/etsi_ts/132200_132299/132291/17.11.00_60/ts_132291v171100p.pdf), clauses 5.2.2, 6.1.3 and 6.1.6. The integration uses standard 201 Create, 200 Update and 204 Release responses. No external peer interoperability is claimed.

Run `cargo run -p icell-chf-sbi` to access loopback 127.0.0.1:7778, and stop when done. The default synthetic subscriber is imsi-001010000000001, with 10,000 integral integration credits. Tariffs: group 10 totalVolume octets, 20 time seconds, 30 serviceSpecificUnits events; 1 credit each. No real account or payment.

- POST /nchf-convergedcharging/v1/chargingdata: reserve initial quota; 201 + absolute Location.
- POST .../{ref}/update: current usage report and subsequent quota; 200 + grantedUnit and resultCode.
- POST .../{ref}/release: final report/settlement, no subsequent request permitted; 204.
- Exact duplicate create requests identify the same resource by NF identity + synthetic subscriber + chargingId and reuse the cached engine decision when still the latest invocation; older invocations conflict instead of recharging. Updates/releases use engine sequencing and last-invocation idempotence.
- Typed public request encode/decode and response structures usable for future client work, but no external transport, authentication or vendor-specific mediation implementation provided.
- Lab-specific restrictions: one group and one unit type, chargingId required, NF name UUID required; configured synthetic test PLMN (MCC 001 or 999, 2/3-digit MNC); initial sequence 0 or 1 normalized to engine sequence 0, usedUnit localSequenceNumber equals normalized invocation sequence; exactly one used container, no uplink/downlink separation; request < 8 KiB, header <=8 KiB, 64 retained charging resources, 16 live connections / 8 streams each, body 3s / connection 60s timeout.
- No production TLS/mTLS/OAuth2, SCP/NRF discovery, multiple rating groups, one-time event charging, notification callback, full standard JSON schema, CDR mediation, spending-limit, offline charging, BRM/Kafka, vendor extensions, durability, spending/currency or certification. Not claimed conformant or production-ready.

Tests exercise real loopback HTTP/2 transport and financial engine grants/replay, malformed codec and listener refusal.

## PostgreSQL (opt-in)

Set `ICELL_CHARGING_PG_URL` (or explicitly supplied `DATABASE_URL`) before invoking the CHF binary to use the charging-pg backend. The connection string must specify a numeric loopback address or an absolute local Unix-socket directory (no hostname/DNS, nonlocal IP or TLS-required configuration). Connection errors fail startup; there is no fallback to an in-memory balance. The server applies idempotent charging migrations; it never provisions accounts, tariffs or funds in PostgreSQL mode. Use charging-pg's administrative API to configure a **synthetic** account explicitly.

Engine balance/reservations/last decisions are durable in PostgreSQL. CHF reference metadata and NF-to-resource lookup remain in process memory; existing Update/Release URLs cannot transparently resume after restart. Deterministic domain-separated SHA-256 charging IDs from canonical NF identity, subscriber and chargingId avoid allocating a new session ID for an uncertain Create retry or accidental same-key replay after restart; only engine-supported latest invocation replay is guaranteed. Unavailable backend returns HTTP 503 and does not publish new in-memory metadata. Database mode is not a complete durable CHF lifecycle or production payment system.

Optional integration test mutates only an explicitly supplied disposable local database: set `ICELL_CHARGING_PG_TEST_URL`, then run `cargo test -p icell-chf-sbi real_postgres_h2_charging_integration -- --ignored`. This test provisions the synthetic account/tariff, exercises HTTP/2 Create/Update/Release and replay, and verifies the resulting persisted balance on a separate connection. The target database must be dedicated to tests and fresh; no automatic deletion is performed.

### Synthetic PLMN configuration

Library defaults remain MCC 001 / MNC 01 and MSIN 0000000001; use `serve_with_plmn(listener, backend, mcc, mnc)`, `demo_engine_for_plmn(mcc, mnc, msin)` and `lab_subscriber_for_plmn(mcc, mnc, msin)` for one explicitly configured laboratory PLMN. MCC must be 001 or 999, MNC exactly 2 or 3 decimal digits and MSIN length must make a 15-digit IMSI. The codec accepts syntactically valid synthetic IMSIs from either test MCC, and the server checks the configured prefix before any charging backend lookup or write. Two-digit versus three-digit MNC is determined by configuration (IMSI digits do not disambiguate prefix overlap). No live/public network or RF access. An HTTP/2 test provisions a wrong-PLMN account as well, verifies refusal, and accepts/releases quota for the distinct 999/007 configuration.
