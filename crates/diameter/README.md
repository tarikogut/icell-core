# diameter

Strict, bounded, original RFC 6733 wire-framing subset. One complete message per
parse; versions, lengths, flag relationships, vendor-specific AVP headers,
zero padding, and maximum size/count are enforced. The M-bit check uses a
caller-supplied application dictionary, including vendor ID. Mandatory AVP
checks in known Grouped values require the caller to parse and check those
values independently, with a depth limit; the crate does not recursively
decode arbitrary grouped payloads. Payload data is not logged.

Dispatch labels identify selected Cx and S6a command families using command
and application ID together. CER/CEA validation checks the minimum selected
base fields for a laboratory profile. This does not implement full command
grammars, full Cx/S6a AVP dictionaries, Diameter routing, peer state machine,
capability negotiation, TLS/SCTP/TCP, live IMS-AKA, LTE authentication,
subscriber authorization, HSS, CSCF, or VoLTE/VoNR functionality.

Sources:
- [RFC 6733](https://www.rfc-editor.org/rfc/rfc6733), sections 3–4 and 5.3.
- [ETSI TS 129 229 v13.2.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129229/13.02.00_60/ts_129229v130200p.pdf), sections 6.1 and 6.3; [v12.9.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129229/12.09.00_60/ts_129229v120900p.pdf), Cx AVP table.
- [ETSI TS 129 272 v17.6.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129272/17.06.00_60/ts_129272v170600p.pdf), section 7.2; [v16.6.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129272/16.06.00_60/ts_129272v160600p.pdf), section 7.3.
