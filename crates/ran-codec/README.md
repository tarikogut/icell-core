# RAN setup APER subset

This crate implements the real NGAP and S1AP aligned-PER root PDU envelope and protocol-IE container using `rasn`. Open values are represented as byte strings with equivalent root open-type octet framing; this is not a complete ASN.1 information-object set implementation.

- NG Setup uses procedure 21; S1 Setup uses procedure 17. Validates the initiating message, criticality and mandatory IE identifiers, rejects duplicate IDs, unknown reject/notify IEs, missing IEs, truncated/noncanonical values and unsupported root extensions. Strict 16,383-byte total PDU, 32-IE count and 4,096-byte open value limits.
- The root IE container alignment and two nested NG Setup identity/TA encodings use a limited X.691 profile implementation, because `rasn` 0.28.15 did not reproduce the independent APER alignment in these cases. The implementation does not guess or ignore the unsupported wire shape: it compares against exact root profile encodings, derived from the typed expected PLMN, gNB ID/width, TAC and SST. Supports only one gNB, one TA, one broadcast PLMN and one SST without SD or extensions. Paging DRX is decoded as an actual extensible enumeration.
- The response envelope wraps externally APER-produced IE values. General typed response generation/validation is not implemented. The executable uses independently generated, checked synthetic response fields for PLMN 999-70, AMF iCell-AMF, served GUAMI, relative AMF capacity 255 and SST 1. It will not accept general RAN registration.
- S1 Setup is verified only at the envelope/IE-container layer, not typed eNB, TA or GUMMEI semantics.
- Contains no registration, authentication, security, UE context, or NAS transport procedure over NGAP/S1AP. It is not a complete core or a production service.

## Golden APER fixture provenance

The fixtures in `fixtures/` are synthetic and independent of any core implementation. The limited ASN.1 schema is authored from the standard's constraints and root shapes, with OCTET STRING substituted for open-type payload framing; unsupported global RAN alternatives are placeholder values that are not used for fixture generation. It is not a redistributed full 3GPP schema. Generate with Python `asn1tools==0.169.0`:

```sh
python3 -m venv /tmp/ran-aper
/tmp/ran-aper/bin/pip install asn1tools==0.169.0
/tmp/ran-aper/bin/python fixtures/generate.py
cargo test -p ran-codec
```

References:
- [ETSI TS 138 413 V15.8.0](https://www.etsi.org/deliver/etsi_ts/138400_138499/138413/15.08.00_60/ts_138413v150800p.pdf), NGAP root PDU, Setup Request and Response, common types and IE constants.
- [ETSI TS 136 413 V14.4.0](https://www.etsi.org/deliver/etsi_ts/136400_136499/136413/14.04.00_60/ts_136413v140400p.pdf), S1AP analogous root procedures and definitions.
- [ITU-T X.691](https://www.itu.int/rec/T-REC-X.691), aligned packed encoding rules.
- [rasn](https://github.com/librasn/rasn) and [asn1tools](https://github.com/eerimoq/asn1tools), separate APER implementations.

The integration binary `ngap_setup` only binds Linux IPv4 loopback and exits after one synthetic NG Setup association.


## Independent peer test

2026-12-31, ARM64 Linux via Docker Desktop: `ngap_setup` compiled with official Rust 1.95.0 image, then executed with independent UERANSIM v3.4.0 nr-gnb in a single disposable container with `--network none`, loopback only, no published ports. The gNB configuration is included in `fixtures/lab-gnb.yaml`.

Observed peer log:
```text
03:50:04.654 SCTP connection established (127.0.0.1:38412)
03:50:04.654 Sending NG Setup Request
03:50:04.655 NG Setup Response received
03:50:04.655 NG Setup procedure is successful
```

The server deliberately closed the association three seconds later and both processes stopped with the disposable container. Exit code 0. This independently verifies the synthetic, scoped NG Setup exchange, not UE registration or call/data service. Native Rust tests: 5 passed, including both NGAP/S1AP independent fixture checks, 22-bit and 32-bit synthetic gNB profile and rejection tests.

## NGAP NAS transport APER subset

`src/nas.rs` implements typed InitialUEMessage (procedure 15), UplinkNASTransport (46), and DownlinkNASTransport (4), with encode/decode, the actual 32-bit RAN UE and 40-bit AMF UE identifiers, bounded NAS octets, NR location with 36-bit NR cell identifier and TAI plus optional timestamp, root RRC establishment cause and optional UEContextRequest. The constrained whole numbers and fixed-size NR location fields use limited X.691 root encodings verified independently. Rejects incomplete or noncanonical data, unsupported NR location extensions/alternatives, missing or duplicated mandatory IEs, wrong criticality and unknown reject/notify IEs. Unknown ignore IEs are skipped by design.

Three additional independent asn1tools APER fixtures generated from the selected standard root shapes are checked byte-for-byte in both directions. Five added Rust tests cover independent initial/uplink/downlink vectors, canonical UE ID bounds, malformed frame rejection and IE validation. Combined native crate test result: 10 passed.

This is a wire-codec milestone only. No UE ID allocation, context association binding, NAS authentication, security, registration procedure, or live UE registration is implied. These require separate AMF integration, authenticated state transitions and independent end-to-end tests. An unsupported optional reject-criticality field is rejected rather than silently accepted.

## Configurable NG Setup Response

The public `ng::encode_ng_setup_response(&NgSetupResponseConfig)` now builds the actual restricted APER response dynamically: explicit PLMN identity, AMF name, region, set, pointer, relative capacity and one SST. It validates PrintableString length/alphabet, the PLMN digit encoding, 10-bit AMF set and 6-bit pointer. There is no silent fallback to fixture data. `ng::encode_plmn_digits(mcc, mnc)` converts three-digit MCC and two/three-digit MNC strings while retaining leading zeros and MNC width; syntactic validity does not establish a right to transmit on a real PLMN. The original standalone integration peer demonstration remains a fixed synthetic fixture example.

Three independent response vectors match byte-for-byte: 001-01, 999-70 and 310-260 (different name, region/set/pointer, capacity, SST), with negative configuration cases rejected. Combined native crate tests: 13 passed. The response is still a one-GUAMI, one-PLMN, one-SST root subset; SD, multiple entries and extensions are explicitly outside its scope.
