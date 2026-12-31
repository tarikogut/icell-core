# iCell Core

Independent Rust telecom software for a deployable 4G EPC, 5G SA and future 6G operator/MVNO product, with its own BSS/charging and IMS. Licensed under [Apache-2.0](LICENSE). The current implementation is under development: verified integration features and product acceptance gates are tracked separately. Isolated test profiles do not imply production conformance, carrier deployment or live roaming.

## Verified implementation scope

| Area | Working in this repository | Boundary |
| --- | --- | --- |
| 5G NAS / AMF | Plain NAS framing, fresh Registration Request, SUCI null profile, GUTI, 5G-AKA, AES NAS security and protected Registration Accept/Complete, independent UERANSIM registered with protected NAS and N2 | Independent two-UE AMF, SMF and UPF process integration validated; bounded single gNB, not production-scale multi-gNB |
| UDM / AUSF | PostgreSQL UDR subscription, atomic SQN, Milenage AKA, single-use challenge, authenticated HTTP/2 UDM/AUSF subset; actual UE AUTS recovery and restart | Compact standards-shaped local SBI contract; no SIDF/encrypted SUCI, independent standardized NF deployment or production key custody |
| NGAP / SCTP | Real aligned-PER setup and bounded Initial UE/Uplink/Downlink NAS Transport codecs; real Linux SCTP; UERANSIM v3.4.0 independent NG Setup, registration, context and PDU setup | Two independent UE contexts; actual signaled release/paging/idle Service Request/Accept validated separately; active PDU restoration and handover not yet qualified |
| NRF | Bounded NF registration/discovery/heartbeat, loopback HTTP/2 REST subset | No full 3GPP schemas, TLS, authorization or production deployment |
| SMF / UPF | Protected N1 SM IPv4 establishment, authorization, tentative IPv4/TEID allocation, correlated independent RAN response; real GTP-U and UE TUN, actual independent SMF and UPF processes and external isolated DN address 192.0.2.5 | Bounded independent UPF local per-UE octet accounting/token bucket/quota, native deny after 168 bytes verified; not generalized Internet forwarding or standardized QER/URR |
| PFCP | Actual UDP association setup/release, heartbeat, restart recovery, multiple session PDR/FAR establish/modify/delete; separate UPF and DN processes | QER overlay proven separately; production usage reporting and full N6 remain open |
| OCS / charging | Rust prepaid rating, reservation, update, termination, replay protection; PostgreSQL transactional ledger and journal; integrated prepaid SMF/UPF integration gate | Correlated PFCP usage reporting to Nchf and PG-backed replay proof; native UPF metering and production billing not complete |
| Gy/Ro / CHF / Nchf | RFC 8506 CCR/CCA with real Tokio TCP loopback and TS 32.291 Nchf Create/Update/Release with Hyper HTTP/2 loopback; standard-shaped codecs | Restricted profile; actual PostgreSQL-backed CHF and Diameter adapter shared-balance test; Nchf quota client tested over independent HTTP/2 loopback; no external NF interoperability claimed |
| LTE / MME | EPS Attach Request/Accept/Complete and default E-RAB codecs, MME SCTP AKA/KASME and protected NAS security; S11 Create/Modify/Delete and S8 GTPv2-C UDP tests | Independent srsRAN4G 23.11 UE attach, E-RAB, S11/S8 and GTP-U gateway ping proven; bounded IPv4, no RF/roaming |
| S1AP | Independent golden aligned-PER setup envelope | Typed S1 setup, UE NAS and Initial Context/E-RAB codecs; independent srsENB 23.11 S1 Setup verified; independent srsUE Attach Complete and 2/2 GTP-U ping verified |
| HSS / S6a / Cx | PostgreSQL subscriber profiles, atomic SQN, EPS and IMS AKA vectors; AIR/AIA, ULR/ULA, UAR/UAA, MAR/MAA and SAR/SAA wire adapters; real Tokio TCP loopback CER/CEA and synthetic HSS requests | Restricted synthetic profile and trusted peer boundary; no authenticated production Diameter service or production subscriber credentials |
| IMS/SIP | Real two SIP UAs, HSS AKA, protected NAS ePCO P-CSCF, collocated P/I/S-CSCF, SIP dialogs and actual GTP-U synthetic SIP/RTP bridge | Actual two independent UERANSIM UE TUNs with separate AKA SIP UAs/RTP route; no native handset IMS, ePCO independent request or dedicated 5QI1 voice bearer |
| PCF / PCRF | Npcf HTTP/2 PCF-derived SMF allocation, Gx/Rx policy, session-bound dynamic AF voice/QER gate over actual PFCP UDP and GTP-U test | Full RAN bearer enforcement and external operator interoperability remain separate |
| Messaging | SMPP TCP to durable PostgreSQL SMSC, protected NAS CP/RP UCS2 MO SMS to durable idempotent queue, SIP/SDP MSRP and CPIM/IMDN | No live carrier route, SMSF, SS7 or complete GSMA RCS |
| BSS commercial repository | PostgreSQL tenant/party hierarchy, SIM orders, longest-prefix versioned voice/SMS buy/sell, idempotent CDR and invoices/settlement accrual | Authenticated local HTTP API plus actual tenant-scoped OCS balance/idempotent synthetic topup; full HSS activation, payment and external billing remain open |
| MVNO hosting | PostgreSQL host/tenant registry, disjoint IMSI ranges, DNN/serving PLMN allowlists and tenant-scoped HSS/charging gate; actual two-tenant database test | Trusted in-process admin/tenant capabilities; not a complete hosted MVNO OSS/BSS, commercial provisioning UI, RF or per-tenant core deployment |
| Roaming policy and interconnect | Configured tenant/partner/home/visited PLMN/service grants; actual DRA→HSS, N32-c/f mTLS/HTTP2 TLS forwarding, N16 and dual PFCP sessions with S8/N9 bidirectional UDP packet proof | No live roaming agreement, full N4/forwarding, full PRINS with IPX modifiers (direct negotiated mTLS N32 PRINS bidirectional relay validated), production DRA/DEA, real operator or UE roaming |
| 6G | Research roadmap only | No implementation or standards-compliance claim |

The independent UERANSIM proof now includes **5G registration, PDU session establishment, N4 PFCP lifecycle and real N3 GTP-U gateway ping** (1/1 received). Reproduce using [the AMF runner and verified log](crates/amf/README.md). An additional runner uses separate UPF and isolated data-network processes; real UE traffic reaches 192.0.2.5, not just a local gateway. The two-UE runner validates distinct UE identities, IPs, PDU resources and independent packets to that isolated DN. See [independent UPF proof](crates/amf/fixtures/verified-external-upf-data.log), [independent AMF/SMF two-UE proof](crates/amf-multi/fixtures/verified-independent-smf-two-ue.log), and [durable auth restart/AUTS](crates/auth/README.md). These are bounded integration profiles, not distributed production availability claims. Separate roaming and IMS tests do not imply VoNR or live roaming.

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

The independent iCell OCS and CHF are building blocks of our own BSS. The planned BSS uses a Rust backend, PostgreSQL and a React frontend. No proprietary charging or billing product is required. The local credit provider handles prepaid data/voice/event quota; Diameter Gy/Ro (4G and IMS charging) and 5G CHF/Nchf use public standard interfaces. See [OCS engine](crates/charging/README.md), [prepaid data](crates/prepaid-data/README.md), [Diameter credit control](crates/diameter-cc/README.md), and [CHF SBI](crates/chf-sbi/README.md) and [Nchf client](crates/nchf-client/README.md). PostgreSQL is the chosen persistent database. [Charging storage](crates/charging-pg/README.md) and [HSS storage](crates/hss-pg/README.md) use explicit SQL migrations, parameterized queries and Tokio PostgreSQL. The CHF executable supports opt-in local database provider; default remains intentionally synthetic. In-memory providers remain for reproducible isolated tests and are not persistent deployments. The cross-protocol integration test verifies CHF and Diameter share an actual PostgreSQL ledger, with a fresh connection replaying the last settlement without another debit. It is ignored by default: supply a newly created private disposable database explicitly. See each crate README. The durable synthetic UDR/UDM/AUSF and actual independent restart/AUTS integration are documented in [auth](crates/auth/README.md). The commercial BSS repository is [bss-pg](crates/bss-pg/README.md). Full production subscriber credential custody and secure distributed standardized SBI remain distinct.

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

Independent LTE acceptance is documented in [srsRAN 23.11 evidence](crates/mme/fixtures/srsran-23.11-result.txt), including corrected S1AP CGI ID, SMC COUNT KeNB derivation and mandatory PTI=0. Actual LTE UE configured TUN, Attach Complete, GTP-U data and Delete Session passed. Core tests and sanitized release gates are in [CI scripts](docs/conformance-ci.md); workflow deployment requires authorized GitHub Actions workflow scope.

## Issue tracking and acceptance

The [GitHub issue tracker](https://github.com/tarikogut/icell-core/issues) records independently testable acceptance criteria. New verification includes durable 5G AUTS/SQN restart, actual independent LTE Attach Complete and data, separate AMF/SMF/UPF two-UE and restart cleanup, and isolated DN routing. The remaining feature branches (mobility, native IMS, SMSF, RCS, policy enforcement, interconnect, full roaming, live usage charging, BSS/OSS, security and HA) are explicitly tracked even where bounded subsystem tests pass. The source does not claim certification or public-network deployment.

## Further independent acceptance

The native UPF local meter is exercised by the external-UPF UE runner with explicit 168-octet quota, first real ping accepted and second denied. Independent UE idle/paging/resume signaling, two attached UE TUNs with actual SIP AKA/RTP UAs, local SCTP M3UA/SCCP, protected NAS SMSF to durable SMSC, native usage-credit PG reconciliation and direct PRINS teardown/renewal plus offline signed-IPX bounded profile are documented in their crates. The limits on native handset IMS, standardized QER/URR, active-PDU mobility, IPX interoperation and authorized carrier links remain explicit. CI workflow and gates are now published; use the actual GitHub Actions run status as release evidence.
