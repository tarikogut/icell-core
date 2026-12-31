# icell-nas-session

Independently implemented plain inner 5GSM codec for a narrow integration-only IPv4
PDU session / SSC mode 1 profile. Reuses the project's NAS header crate.
No NAS security, transport, peer state, subscriber data, or real UE interop.

- Establishment Request: explicit IPv4/SSC1 and both mandatory integrity-rate octets.
- Establishment Accept: selected type/mode, a single newly-created default QoS
  rule with one bidirectional match-all filter (identifier 0, precedence 255),
  QRI and QFI, both AMBR directions, IPv4 PDU address, optional DNN (restricted
  domain-label APN-NI form), optional local S-NSSAI (SST, optionally SD).
- Establishment Reject, Release Request/Reject/Command/Complete: mandatory or
  optional defined 5GSM cause fields as appropriate. PTI 0 only for Release
  Command/Complete (network-initiated path). No transaction correlation here.
- Strict 256-byte ceiling, known message/body lengths, duplicate IE rejection.
  Valid standards variants outside the profile are deliberately rejected:
  ePCO containers beyond the selected IPv4 P-CSCF signaling subset, QoS flow descriptions, multiple rules or filters, implicit defaults,
  other SSC or PDU types, mapped PLMN S-NSSAI, EPS interworking, timers, EAP and
  additional causes from later releases. No IP or QoS allocation/enforcement;
  this library never claims that an encoded acceptance is authorized.

Primary references (independent original code, no other core copied):

- ETSI TS 124 501 v15.3.0 (3GPP TS 24.501), sections 6.2.5.1.1.2,
  8.3.1–3, 8.3.12–15, 9.7, 9.11.2.1A, 9.11.2.8, 9.11.4.2, 9.11.4.7,
  9.11.4.10–11, 9.11.4.13–14, 9.11.4.16:
  https://www.etsi.org/deliver/etsi_ts/124500_124599/124501/15.03.00_60/ts_124501v150300p.pdf
- TS 24.007 v15.3.0 §11.2.3.1a–b (PTI/session ID):
  https://www.etsi.org/deliver/etsi_ts/124000_124099/124007/15.03.00_60/ts_124007v150300p.pdf
- TS 23.003 v15.5.0 §9 (APN label representation):
  https://www.etsi.org/deliver/etsi_ts/123000_123099/123003/15.05.00_60/ts_123003v150500p.pdf

Synthetic byte fixtures, not an interoperability or protocol conformance test.

P-CSCF IPv4 discovery: `decode_with_epco` preserves the selected request
containers and `encode_with_epco` emits an explicit TLV-E IE 0x7B with
container 0x000C (zero bytes request, four bytes response). The standalone
`pco` value codec is also usable for classic EPS PCO IE framing. Unknown or
duplicate logical units are rejected by this strict subset. The SMF only
returns a requested address from trusted configured private IMS topology for
an already-authorized IMS DNN. No DNS or IMS VoPS feature is synthesized.
Source: [TS 24.008 Rel18 §10.5.6.3/.3A](https://www.etsi.org/deliver/etsi_ts/124000_124099/124008/18.06.00_60/ts_124008v180600p.pdf).
