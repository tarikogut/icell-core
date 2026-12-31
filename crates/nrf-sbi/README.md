# NRF SBI loopback laboratory

HTTP/2 prior-knowledge (h2c) subset built on Hyper and the original iCell offline registry.
Primary reference: [3GPP TS 29.510 Rel-17, ETSI TS 129 510 V17.6.0](https://www.etsi.org/deliver/etsi_ts/129500_129599/129510/17.06.00_60/ts_129510v170600p.pdf), sections 5.2.2.2, 5.2.2.3.2 and 5.3.2.2.

- PUT /nnrf-nfm/v1/nf-instances/{uuid}: creates/replaces restricted JSON NFProfile.
- PATCH same URI: one JSON Patch `replace` of `/nfStatus` with REGISTERED or UNDISCOVERABLE.
- DELETE same URI: removes NF instance.
- GET /nnrf-disc/v1/nf-instances?target-nf-type=SMF&requester-nf-type=AMF&service-names=nsmf-pdusession : filters visible instances and service names.
- Invalid payloads, unknown fields and queries rejected; bounded 16 KiB bodies, 8 KiB headers, 64 instances, 32 services/instance, 16 live connections, 8 streams/connection, 3 s request body and 60 s connection deadlines. Discovery cache validity set to zero to avoid stale statuses. NF entry expiry after 35 seconds.

Run `cargo run -p icell-nrf-sbi` (127.0.0.1:7777). Stop when done. Integration test uses a real prior-knowledge HTTP/2 client connected to an ephemeral loopback port and checks lifecycle/status/error handling. No external listeners, no actual NF/UE or subscriber traffic.

Not TS 29.510 conformant: partial NFProfile schema, optional loopback IPv4 only; no endpoint routing or actual service execution, requester authorization, service instance version negotiation, TLS/mTLS, OAuth2, bearer token verification, PLMN or slice filters, subscriptions, notification delivery, complete JSON Patch, conditional updates/ETag, HTTP/1.1 upgrade, persistence, load balancing or distributed NRF. No production use; intentionally rejects unsupported fields rather than silently ignoring them.
