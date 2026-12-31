# iCell Core Lab

Independent, from-zero Rust research workspace for a future 4G EPC / 5G SA / 6G research core.
This is not a fork of another mobile core; no implementation was imported. Licensed under [Apache-2.0](LICENSE). This is an early research implementation; no deployed network service is configured.

## Milestone 0 — verified scope

One dependency-free 5GS plain NAS header codec. It handles the three-octet 5GMM and four-octet 5GSM headers, preserves an opaque payload, rejects short or unknown headers, and refuses security-protected 5GMM messages. It is not a complete NAS parser, authentication implementation, AMF, SMF, registered UE or end-to-end core. Message-type/body semantics are not validated. Strict spare-bit rejection is a local lab policy, not a conformance claim.

Run locally with an installed Rust toolchain:

    cargo test --workspace --offline
    cargo run --offline -p icell-nas-header -- '7e0041'
    cargo run --offline -p icell-nas-header -- '2e0109c1'

These are synthetic header-only vectors, not complete protocol messages. The CLI prints header metadata and remaining byte length only. No RF, real SIM credentials, live subscriber traffic, network listeners, or external APIs are used.

## Milestone 1 — registration message framing and AMF workflow

The Registration Request codec reads registration type, follow-on flag, NAS key-set indicator, bounded mobile-identity value and a documented subset of optional information element formats. Unknown or malformed optional formats are rejected rather than guessed; the actual identity and optional IE semantics are not yet validated. Its diagnostics redact identity values.

    cargo run --offline -p icell-nas-header -- --registration '7e0041790004010203041001002e028020b171000155'

This synthetic message contains an opaque identity and is for the codec test only. The transport-independent AMF state machine models fresh initial registration with separate trusted authentication and security-mode outcomes; it cannot complete via a plain incoming packet. It does not implement AKA, NAS MAC verification, NGAP, real UE registration or network services. Those adapters remain future work.

## Milestone 2 — identity, 5G-AKA and LTE attach foundations

- `icell-identity`: PLMN, IMSI-format SUCI framing, explicitly enabled lab null-scheme SUPI resolution, and 5G-GUTI. Encrypted SUCI remains opaque; no SIDF/ECIES.
- `icell-aka`: Milenage, AUTN and 5G key derivation (XRES*, HXRES*, KAUSF, KSEAF), using RustCrypto. See [known-answer test sources](crates/aka/README.md).
- `icell-auth`: in-memory UDM/ARPF and AUSF challenge lifecycle with OS randomness, SQN advancement, allowed serving network, single-use RES* confirmation and expiry. Only synthetic null-SUCI labs; no persistent store, AUTS resync or HTTP SBI.
- `icell-amf-lab`: integrated initial registration request → identity → primary authentication with synthetic UE. Stops before NAS security and registration completion.
- `icell-eps-nas` and `icell-mme-state`: [plain EPS Attach Request framing](crates/eps-nas/README.md) and [transport-independent LTE attach flow](crates/mme-state/README.md), using trusted synthetic events. No S1AP, live authentication, bearer or actual LTE attach.
- `icell-lab-demo`: runnable offline demonstration.

Run the entire workspace and demo:

    cargo test --workspace --locked
    cargo run --locked -p icell-lab-demo
    docker build -t icell-core-lab:milestone2 .
    docker run --rm --network none icell-core-lab:milestone2

The demo uses only public synthetic test data and never opens a socket. It verifies a local 5G-AKA exchange and a synthetic LTE state machine. It is **not** a mobile core deployment, UERANSIM interop test, real attach, or real VoNR/VoLTE call. Security audit, protected NAS, NGAP/S1AP/SCTP, SBI, SMF/UPF, EPC bearers and IMS are not yet implemented.

## Planned architecture

See [architecture and acceptance gates](docs/architecture.md). The source of truth is public 3GPP specifications; implementation and tests must remain original and traceable. Track independent interoperability separately from own simulator tests. No claims of 6G compliance until applicable standards are frozen and verification exists.

## Standards references

- [3GPP TS 24.007 v16.3.0](https://www.etsi.org/deliver/etsi_ts/124000_124099/124007/16.03.00_60/ts_124007v160300p.pdf), clause 11.2, extended discriminator and plain NAS headers.
- [3GPP TS 24.501 v18.11.1](https://www.etsi.org/deliver/etsi_ts/124500_124599/124501/18.11.01_60/ts_124501v181101p.pdf), clauses 8 and 9 (5GMM/5GSM messages and header fields).
