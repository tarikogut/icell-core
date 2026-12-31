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
| LTE / MME | EPS Attach Request and AKA/SMC codecs, synthetic EPS AKA/KASME and protected AES NAS Security Mode, attach workflow | No independent eNB/UE attach, LTE bearer or S/P-GW |
| S1AP | Independent golden aligned-PER setup envelope | No typed S1 setup or actual eNB interoperability |
| Diameter / IMS | Bounded Diameter framing and Cx/S6a dispatch, SIP parser and local REGISTER/INVITE/ACK state | No real Diameter HSS service, IMS-AKA, RTP/media or VoLTE/VoNR call |
| 6G | Research roadmap only | No implementation or standards-compliance claim |

The independent peer proof is specifically **NG Setup** (SCTP establishment, response, successful gNB setup). In-process 5G registration and IPv4 user-plane tests are a different verification layer. Do not confuse these with an independent UE connecting, creating a PDU session or making a call.

## Run on a developer machine

With Rust 1.95 or a compatible stable toolchain:

    cargo test --workspace --locked
    cargo run --locked -p icell-lab-demo
    cargo run --locked -p icell-nas-header -- '7e0041'

The full offline demo uses synthetic credentials, documentation IPs, no sockets, no RF and no external subscriber data. It exercises an authenticated and protected 5G registration, an authorized in-process PDU session (simulated RAN confirmation), GTP-U IPv4 packet exchange and release; it also exercises synthetic EPS AKA, KASME and protected NAS Security Mode, then LTE attach using simulated bearer/radio events. Negative paths include wrong DNN, replay and failed RAN rollback.

Docker (no published ports and no runtime network):

    docker build --target tests -t icell-core-lab:tests .
    docker build -t icell-core-lab:lab .
    docker run --rm --network none icell-core-lab:lab

Linux-only SCTP tests bind loopback; native macOS covers portable Rust tests. The independent UERANSIM NG Setup evidence, fixture and limitations are in [ran-codec](crates/ran-codec/README.md). Do not use the lab profile on public RF or operational networks.

## Next acceptance gates

See [architecture and acceptance gates](docs/architecture.md). Each claim requires a repeatable test with original code and synthetic data. Complete independent 5G UE registration over N2, real N3/N4 session setup and isolated data connectivity come before real VoNR. LTE attach with a separate eNB/UE, EPC bearers, IMS registration, SIP routing, media and dedicated QoS remain distinct milestones. 6G study work stays separate until applicable technical standards are sufficiently defined and testable.
