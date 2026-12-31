# iCell Core

Independent Rust telecom software for a deployable 4G EPC, 5G SA and future 6G operator/MVNO product, with its own BSS/charging and IMS. Licensed under [Apache-2.0](LICENSE). The current implementation is under development: verified integration features and product acceptance gates are tracked separately. Isolated test profiles do not imply production conformance, carrier deployment or live roaming.

## Verified implementation scope

| Area | Working in this repository | Boundary |
| --- | --- | --- |
| 5G NAS / AMF | Plain NAS framing, fresh Registration Request, SUCI null profile, GUTI, 5G-AKA, AES NAS security and protected Registration Accept/Complete, independent UERANSIM registered with protected NAS and N2 | Single-peer bounded integration endpoint; no production-scale AMF |
| UDM / AUSF | In-memory authorized subscription, Milenage and keys, OS random challenge, single-use response/expiry | No persistent UDR, resynchronization, encrypted SUCI or full SBI |
| NGAP / SCTP | Real aligned-PER setup and bounded Initial UE/Uplink/Downlink NAS Transport codecs; real Linux SCTP; UERANSIM v3.4.0 independent NG Setup, registration, context and PDU setup | Single synthetic UE; no handovers or multiple associations |
| NRF | Bounded NF registration/discovery/heartbeat, loopback HTTP/2 REST subset | No full 3GPP schemas, TLS, authorization or production deployment |
| SMF / UPF | Protected N1 SM IPv4 establishment, authorization, tentative IPv4/TEID allocation, correlated independent RAN response; real UDP GTP-U and UE TUN, local gateway ICMP | Actual local N4/PFCP Establish/Modify/Delete gates N3; same bounded process, no production UPF or Internet forwarding |
| PFCP | Headers, heartbeat, scoped session PDR/FAR codec and transactional UDP establishment/modification/deletion | No complete association/usage reporting or production UPF forwarding |
| OCS / charging | Rust prepaid rating, reservation, update, termination, replay protection; PostgreSQL transactional ledger and journal; integrated prepaid SMF/UPF integration gate | Single rating group, integration credits, no production billing or actual PFCP accounting |
| Gy/Ro / CHF / Nchf | RFC 8506 CCR/CCA with real Tokio TCP loopback and TS 32.291 Nchf Create/Update/Release with Hyper HTTP/2 loopback; standard-shaped codecs | Restricted profile; actual PostgreSQL-backed CHF and Diameter adapter shared-balance test; Nchf quota client tested over independent HTTP/2 loopback; no external NF interoperability claimed |
| LTE / MME | EPS Attach Request/Accept/Complete and default E-RAB codecs, MME SCTP AKA/KASME and protected NAS security; S11 Create/Modify/Delete and S8 GTPv2-C UDP tests | Independent end-to-end UE attach and bearer integration remain distinct |
| S1AP | Independent golden aligned-PER setup envelope | Typed S1 setup, UE NAS and Initial Context/E-RAB codecs; independent srsENB 23.11 S1 Setup verified; no independent UE attach claim |
| HSS / S6a / Cx | PostgreSQL subscriber profiles, atomic SQN, EPS and IMS AKA vectors; AIR/AIA, ULR/ULA, UAR/UAA, MAR/MAA and SAR/SAA wire adapters; real Tokio TCP loopback CER/CEA and synthetic HSS requests | Restricted synthetic profile and trusted peer boundary; no authenticated production Diameter service or production subscriber credentials |
| IMS/SIP | Real two independent UDP SIP UAs, HSS AKA, collocated P/I/S-CSCF, REGISTER/INVITE/ACK/BYE, MESSAGE and bidirectional RTP | No independent LTE/NR handset IMS call, media codec or dedicated bearer end-to-end proof |
| PCF / PCRF | Npcf SMPolicyControl HTTP/2 with PCF-derived SMF allocation, Gx/Rx Diameter policy, explicit authorized 5QI/QCI voice grants | Full RAN bearer enforcement and external operator interoperability remain separate |
| Messaging | SMPP 3.4 TCP bind/submit/deliver, independent MSRP/CPIM TCP and SIP text MESSAGE | No live carrier route, SMSF, SS7 or complete GSMA RCS |
| MVNO hosting | PostgreSQL host/tenant registry, disjoint IMSI ranges, DNN/serving PLMN allowlists and tenant-scoped HSS/charging gate; actual two-tenant database test | Trusted in-process admin/tenant capabilities; not a complete hosted MVNO OSS/BSS, commercial provisioning UI, RF or per-tenant core deployment |
| Roaming policy and interconnect | Configured tenant/partner/home/visited PLMN/service grants; actual DRA→HSS, N32-c/f mTLS/HTTP2 TLS forwarding, N16 and dual PFCP sessions with S8/N9 bidirectional UDP packet proof | No live roaming agreement, full N4/forwarding, full PRINS negotiation and forwarding (bounded JWE request codec implemented), production DRA/DEA, real operator or UE roaming |
| 6G | Research roadmap only | No implementation or standards-compliance claim |

The independent UERANSIM proof now includes **5G registration, PDU session establishment, N4 PFCP lifecycle and real N3 GTP-U gateway ping** (1/1 received). Reproduce using [the AMF runner and verified log](crates/amf/README.md). N4 uses distinct preauthorized SMF/UPF UDP sockets and independent session state within the bounded process, not a distributed production deployment. Separate roaming and IMS tests do not imply VoNR or live roaming.

## Shared MCC/MNC and IP/port configuration

All implemented integration service binaries and the synthetic demo accept a single JSON file via `--config` or `ICELL_CONFIG`. MCC/MNC strings preserve leading zeros; configured TAC, SST, GUAMI, gNB ID, DNN, UE subnet and actual loopback listeners are validated. See [configuration and service commands](config/README.md) and the [alternate 001-001 profile](config/integration-001-001.json). The `planned` endpoint map does not start or imply unsupported NFs. HSS/CHF subscriber service mode stays restricted to synthetic MCC 001/999.

## Run the core service bundle

The [core runtime and deployment guide](deploy/README.md) brings the currently implemented NRF, CHF, HSS S6a/Cx and OCS services up together with PostgreSQL, supervised listener lifecycle and readiness probes. The integration Docker profile binds only the internal network namespace; no external exposure or automatic subscriber credentials.

## Run on a developer machine

With Rust 1.95 or a compatible stable toolchain:

    cargo test --workspace --locked
    cargo run --locked -p icell-integration-demo
    cargo run --locked -p icell-nas-header -- '7e0041'

The full offline demo uses synthetic credentials, documentation IPs, no sockets, no RF and no external subscriber data. It exercises an authenticated and protected 5G registration, an authorized in-process PDU session (simulated RAN confirmation), GTP-U IPv4 packet exchange and release; it also exercises synthetic EPS AKA, KASME and protected NAS Security Mode, then LTE attach using simulated bearer/radio events. Negative paths include wrong DNN, replay, failed RAN rollback and OCS quota exhaustion. The demo reserves and settles data credits, rates synthetic voice seconds/SMS events, and checks refund and duplicate protection.

Docker (no published ports and no runtime network):

    docker build --target tests -t icell-core:tests .
    docker build -t icell-core:integration-demo .
    docker run --rm --network none icell-core:integration-demo

Linux-only SCTP tests bind loopback; native macOS covers portable Rust tests. The independent UERANSIM registration and N3 evidence are in [amf](crates/amf/README.md). Do not use the integration profile on public RF or operational networks.

## Charging architecture

The independent iCell OCS and CHF are building blocks of our own BSS. The planned BSS uses a Rust backend, PostgreSQL and a React frontend. No proprietary charging or billing product is required. The local credit provider handles prepaid data/voice/event quota; Diameter Gy/Ro (4G and IMS charging) and 5G CHF/Nchf use public standard interfaces. See [OCS engine](crates/charging/README.md), [prepaid data](crates/prepaid-data/README.md), [Diameter credit control](crates/diameter-cc/README.md), and [CHF SBI](crates/chf-sbi/README.md) and [Nchf client](crates/nchf-client/README.md). PostgreSQL is the chosen persistent database. [Charging storage](crates/charging-pg/README.md) and [HSS storage](crates/hss-pg/README.md) use explicit SQL migrations, parameterized queries and Tokio PostgreSQL. The CHF executable supports opt-in local database provider; default remains intentionally synthetic. In-memory providers remain for reproducible isolated tests and are not persistent deployments. The cross-protocol integration test verifies CHF and Diameter share an actual PostgreSQL ledger, with a fresh connection replaying the last settlement without another debit. It is ignored by default: supply a newly created private disposable database explicitly. See each crate README. UDM/AUSF still uses its previous in-memory adapter; a complete durable UDR is not implemented.

## MVNO and roaming integration

- `config/roaming-policy.json` is a synthetic explicit partner agreement configuration. Validate with `cargo run -p icell-roaming-policy -- --config config/roaming-policy.json`. Tenant/home/visited PLMN, direction, partner realm, service and routing mode must match a configured grant.
- [MVNO PostgreSQL registry](crates/mvno-pg/README.md) includes a local-only trusted admin CLI for operator/tenant/subscriber binding; isolated integration tests prove disjoint IMSI ownership, DNN/PLMN permissions and cross-tenant denial.
- [Tenant-aware integration gate](crates/mvno-service/README.md) joins the actual HSS and charging backends behind authenticated-context placeholder types; cross-tenant calls are denied at the gate, accounts and charging session IDs are tenant-scoped.
- [Diameter routing](crates/diameter-router/README.md) implements bounded, allowlisted two-sided TCP routing and request/answer correlation. [N32-c SEPP](crates/sepp/README.md) implements TLS-only capability exchange over verified mutual TLS and HTTP/2; [roaming N32](crates/roaming-n32/README.md) connects the agreement gate with the secure exchange.
- These are isolated synthetic integration components. Neither a tenant id supplied by a request body nor loopback alone authenticates a real MVNO or operator. No live carrier interconnection, actual roaming user plane or production multitenancy is claimed.

## Integrated home-routed control and data paths

Use `cargo run -p icell-roaming-data -- --config config/home-routed.json`. Two synthetic PLMN profiles are explicitly authorized under `config/home-routed-agreements.json`. Actual UDP GTPv2-C Create/Modify/Delete drives the S8 GTP-U binding and teardown. Actual N16 HTTP/2 Create/Modify/Release, two correlated PFCP UDP session establishments, and matching N9 tunnel endpoints are exercised together; bidirectional packet delivery is checked before release. This is real local wire traffic, not a live UE or operator. The TLS-only N32-f forwarding implementation uses successfully negotiated N32-c contexts, pinned peer certificates and static allowlisted SBI targets; a separate [bounded PRINS JWE codec](crates/prins/README.md) is implemented; full PRINS negotiation/relay and external carrier connection are not claimed.

## Management API, CLI and configuration reload

The separately maintained Rust iCell Management repository is [icell-management](https://github.com/tarikogut/icell-management). Its authenticated local REST API and `icellctl` CLI use ETag/If-Match, the core reload validator and atomic replacement. The core exposes read-only readiness generation and exact SHA-256 config hash; invalid or restart-only changes retain the last accepted config. Real management-to-core smoke with a private PostgreSQL cluster is documented in [core-runtime](crates/core-runtime/README.md).

## Product acceptance gates

See the [product architecture and release gates](docs/product-architecture.md) and [protocol architecture](docs/architecture.md). Each claim requires a repeatable test with original code and synthetic data. Complete independent 5G UE registration over N2, real N3/N4 session setup and isolated data connectivity come before real VoNR. LTE attach with a separate eNB/UE, EPC bearers, IMS registration, SIP routing, media and dedicated QoS remain distinct milestones. 6G study work stays separate until applicable technical standards are sufficiently defined and testable.
