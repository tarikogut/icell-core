# iCell Core Lab

Independent, from-zero Rust research workspace for a future 4G EPC / 5G SA / 6G research core. Licensed under [Apache-2.0](LICENSE). No implementation from another mobile core was imported. This is an early laboratory prototype, not a deployable mobile network or a 6G implementation.

## Verified feature scope

| Area | Working in this repository | Boundary |
| --- | --- | --- |
| 5G NAS / AMF | Plain NAS framing, fresh Registration Request, SUCI null profile, GUTI, 5G-AKA, AES NAS security and protected Registration Accept/Complete, integrated synthetic exchange | In-process UE; no real UE registration |
| UDM / AUSF | In-memory authorized subscription, Milenage and keys, OS random challenge, single-use response/expiry | No persistent UDR, resynchronization, encrypted SUCI or full SBI |
| NGAP / SCTP | Real aligned-PER setup and bounded Initial UE/Uplink/Downlink NAS Transport codecs; real Linux SCTP; UERANSIM v3.4.0 independent NG Setup success | Restricted synthetic gNB profile; NAS transport codecs not yet connected to AMF network state |
| NRF | Bounded NF registration/discovery/heartbeat, loopback HTTP/2 REST subset | No full 3GPP schemas, TLS, authorization or production deployment |
| SMF / UPF | Protected N1 SM IPv4 establishment, authorization, tentative IPv4/TEID allocation, simulated trusted RAN confirmation; GTP-U IPv4/QFI packet handling, cleanup | No real N2/PFCP session binding, UDP/TUN or actual internet forwarding |
| PFCP | Headers and heartbeat codecs | No session rules or PFCP daemon |
| OCS / charging | Rust prepaid rating, reservation, update, termination, replay protection; PostgreSQL transactional ledger and journal; integrated prepaid SMF/UPF lab gate | Single rating group, lab credits, no production billing or actual PFCP accounting |
| Gy/Ro / CHF / Nchf | RFC 8506 CCR/CCA with real Tokio TCP loopback and TS 32.291 Nchf Create/Update/Release with Hyper HTTP/2 loopback; standard-shaped codecs | Restricted profile; actual PostgreSQL-backed CHF and Diameter adapter shared-balance test; Nchf quota client tested over independent HTTP/2 loopback; no external NF interoperability claimed |
| LTE / MME | EPS Attach Request and AKA/SMC codecs, synthetic EPS AKA/KASME and protected AES NAS Security Mode, attach workflow | No independent eNB/UE attach, LTE bearer or S/P-GW |
| S1AP | Independent golden aligned-PER setup envelope | No typed S1 setup or actual eNB interoperability |
| HSS / S6a / Cx | PostgreSQL subscriber profiles, atomic SQN, EPS and IMS AKA vectors; AIR/AIA, ULR/ULA, UAR/UAA, MAR/MAA and SAR/SAA wire adapters; real Tokio TCP loopback CER/CEA and synthetic HSS requests | Restricted synthetic profile and trusted peer boundary; no authenticated production Diameter service or production subscriber credentials |
| IMS/SIP | Bounded SIP parser and local REGISTER/INVITE/ACK state, IMS AKA vector backend | No complete IMS registration, RTP/media or VoLTE/VoNR call |
| MVNO hosting | PostgreSQL host/tenant registry, disjoint IMSI ranges, DNN/serving PLMN allowlists and tenant-scoped HSS/charging gate; actual two-tenant database test | Trusted in-process admin/tenant capabilities; not a complete hosted MVNO OSS/BSS, commercial provisioning UI, RF or per-tenant core deployment |
| Roaming policy and interconnect | Configured tenant/partner/home/visited PLMN/service grants with home-routed or LBO decision; loopback Diameter relay with route authorization; TLS-only N32-c mTLS/HTTP2 capability negotiation | No live roaming agreement, S8/N9 data tunnels, N32-f/PRINS, production DRA/DEA, real operator or UE roaming |
| 6G | Research roadmap only | No implementation or standards-compliance claim |

The independent peer proof is specifically **NG Setup** (SCTP establishment, response, successful gNB setup). In-process 5G registration and IPv4 user-plane tests are a different verification layer. Do not confuse these with an independent UE connecting, creating a PDU session or making a call.

## Shared MCC/MNC and IP/port configuration

All implemented lab service binaries and the synthetic demo accept a single JSON file via `--config` or `ICELL_CONFIG`. MCC/MNC strings preserve leading zeros; configured TAC, SST, GUAMI, gNB ID, DNN, UE subnet and actual loopback listeners are validated. See [configuration and service commands](config/README.md) and the [alternate 001-001 profile](config/lab-001-001.json). The `planned` endpoint map does not start or imply unsupported NFs. HSS/CHF subscriber service mode stays restricted to synthetic MCC 001/999.

## Run on a developer machine

With Rust 1.95 or a compatible stable toolchain:

    cargo test --workspace --locked
    cargo run --locked -p icell-lab-demo
    cargo run --locked -p icell-nas-header -- '7e0041'

The full offline demo uses synthetic credentials, documentation IPs, no sockets, no RF and no external subscriber data. It exercises an authenticated and protected 5G registration, an authorized in-process PDU session (simulated RAN confirmation), GTP-U IPv4 packet exchange and release; it also exercises synthetic EPS AKA, KASME and protected NAS Security Mode, then LTE attach using simulated bearer/radio events. Negative paths include wrong DNN, replay, failed RAN rollback and OCS quota exhaustion. The demo reserves and settles data credits, rates synthetic voice seconds/SMS events, and checks refund and duplicate protection.

Docker (no published ports and no runtime network):

    docker build --target tests -t icell-core-lab:tests .
    docker build -t icell-core-lab:lab .
    docker run --rm --network none icell-core-lab:lab

Linux-only SCTP tests bind loopback; native macOS covers portable Rust tests. The independent UERANSIM NG Setup evidence, fixture and limitations are in [ran-codec](crates/ran-codec/README.md). Do not use the lab profile on public RF or operational networks.

## Charging architecture

The independent iCell OCS and CHF are building blocks of our own BSS. The planned BSS uses a Rust backend, PostgreSQL and a React frontend. No proprietary charging or billing product is required. The local credit provider handles prepaid data/voice/event quota; Diameter Gy/Ro (4G and IMS charging) and 5G CHF/Nchf use public standard interfaces. See [OCS engine](crates/charging/README.md), [prepaid data](crates/prepaid-data/README.md), [Diameter credit control](crates/diameter-cc/README.md), and [CHF SBI](crates/chf-sbi/README.md) and [Nchf client](crates/nchf-client/README.md). PostgreSQL is the chosen persistent database. [Charging storage](crates/charging-pg/README.md) and [HSS storage](crates/hss-pg/README.md) use explicit SQL migrations, parameterized queries and Tokio PostgreSQL. The CHF executable supports opt-in local database provider; default remains intentionally synthetic. In-memory providers remain for reproducible isolated tests and are not persistent deployments. The cross-protocol integration test verifies CHF and Diameter share an actual PostgreSQL ledger, with a fresh connection replaying the last settlement without another debit. It is ignored by default: supply a newly created private disposable database explicitly. See each crate README. UDM/AUSF still uses its previous in-memory adapter; a complete durable UDR is not implemented.

## MVNO and roaming lab

- `config/roaming-lab.json` is a synthetic explicit partner agreement configuration. Validate with `cargo run -p icell-roaming-policy -- --config config/roaming-lab.json`. Tenant/home/visited PLMN, direction, partner realm, service and routing mode must match a configured grant.
- [MVNO PostgreSQL registry](crates/mvno-pg/README.md) includes a local-only trusted admin CLI for operator/tenant/subscriber binding; isolated integration tests prove disjoint IMSI ownership, DNN/PLMN permissions and cross-tenant denial.
- [Tenant-aware lab gate](crates/mvno-lab/README.md) joins the actual HSS and charging backends behind authenticated-context placeholder types; cross-tenant calls are denied at the gate, accounts and charging session IDs are tenant-scoped.
- [Diameter routing](crates/diameter-router/README.md) implements bounded, allowlisted two-sided TCP routing and request/answer correlation. [N32-c SEPP](crates/sepp-lab/README.md) implements TLS-only capability exchange over verified mutual TLS and HTTP/2; [roaming N32](crates/roaming-n32/README.md) connects the agreement gate with the secure exchange.
- These are isolated synthetic lab components. Neither a tenant id supplied by a request body nor loopback alone authenticates a real MVNO or operator. No live carrier interconnection, actual roaming user plane or production multitenancy is claimed.

## Next acceptance gates

See [architecture and acceptance gates](docs/architecture.md). Each claim requires a repeatable test with original code and synthetic data. Complete independent 5G UE registration over N2, real N3/N4 session setup and isolated data connectivity come before real VoNR. LTE attach with a separate eNB/UE, EPC bearers, IMS registration, SIP routing, media and dedicated QoS remain distinct milestones. 6G study work stays separate until applicable technical standards are sufficiently defined and testable.
