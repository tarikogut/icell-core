# Offline NRF registry laboratory

Original dependency-free Rust model of selected 3GPP TS 29.510 Release 17 NRF operations:
NF registration, profile replacement, deregistration, heartbeats, expiry and basic discovery.

Primary reference: [ETSI TS 129 510 V17.6.0](https://www.etsi.org/deliver/etsi_ts/129500_129599/129510/17.06.00_60/ts_129510v170600p.pdf), clauses 5.2.2 (NF management), 5.2.2.3.2 (heartbeat), 5.3.2 (discovery).

This is **not** a complete SBI server or conformant network function. The local API is deliberately create-only on registration; replacement uses explicit update. UUID validation is syntactic; NF types and service-name syntax are a constrained integration subset, not exhaustive schema validation. Service-name uniqueness is a local simplification. A deterministic integer clock and configured grace interval implement expiry; no background timer exists. Suspended and undiscoverable profiles and nonregistered services are excluded from discovery. NF status must be explicit in heartbeat, including recovery. No persistence, HTTP/2, OpenAPI schema, JSON patch, routing, TLS, OAuth/access tokens, subscriptions/notifications, PLMN/S-NSSAI filtering, endpoints, requester authorization or distributed replication. No RF, external network or subscriber data involved.

Run: `cargo test -p icell-nrf` in integrated workspace.
