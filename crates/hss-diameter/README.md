# HSS Diameter integration subset

Uses RFC 6733 and 3GPP Release 18 TS 29.272 (S6a) and TS 29.229 (Cx).
- AIR/AIA: 1–5 EPS vectors, PLMN-bound RAND/XRES/AUTN/KASME through actual PostgreSQL HSS.
- ULR/ULA: authorized single MME location update, IPv4 APN, QCI 9 and ARP 8 integration defaults, subscribed AMBR from database, skip-subscriber-data supported.
- UAR/UAA: registration only, configured integration IMS visited network and single S-CSCF.
- MAR/MAA: 1–5 Digest-AKAv1-MD5 IMS AKA vectors, RAND||AUTN, XRES, CK, IK.
- SAR/SAA: initial/reregistration only, stores S-CSCF, basic IMS identity profile XML or already available profile indication. No iFC/AS/TAS rules.

Public handler accepts a Diameter frame, a peer policy and an async backend. The
concrete HssRepository from icell-hss-pg implements Backend automatically.
Unknown/unauthorized subscribers receive the same Diameter authorization failure
to avoid enumeration. No credentials are included in Debug output. Returned wire
contains sensitive session material: never log it, and use only in an isolated
integration over an authenticated/authorized trusted peer channel. PeerPolicy is an
additional check, not an authentication mechanism.

Not production HSS: no production Diameter listener/peer FSM, durable retransmission
deduplication, failure-AVP response generation, proxy routing, roaming, AUTS
resynchronization, S6d, cancel location, purge, deregistration, full Cx profile
schema validation, SIP voice test, or IMS service profile provisioning beyond
basic identities. Unsupported AVPs fail closed, including optional ones. No
real subscriber material. The frontend does not validate whether SIP
authentication has finished; SAR is only accepted from an authenticated
trusted S-CSCF, which is responsible for the registration procedure.

Sources:
- https://www.etsi.org/deliver/etsi_ts/129200_129299/129272/18.06.00_60/ts_129272v180600p.pdf
- https://www.etsi.org/deliver/etsi_TS/129200_129299/129229/18.00.00_60/ts_129229v180000p.pdf
- https://www.rfc-editor.org/rfc/rfc6733

## Synthetic Tokio loopback service

`transport::bind_loopback` creates a local ephemeral TCP listener; `serve_one`
checks loopback binding and peer, validates CER/CEA and advertises one selected
3GPP Vendor-Specific-Application-Id (S6a or Cx) per connection. It forwards the
selected authorized wire subset to the generic async HSS backend. Real socket
tests cover AIR/ULR and UAR/MAR/SAR against synthetic fixtures, fragmented and
coalesced frames, malformed size, wrong capability, and duplicate end-to-end ID.
Frame buffers are zeroized on drop. No vector logging, no background daemon,
no TLS, no cryptographic peer authentication, no durable replay protection:
never deploy this endpoint on shared or untrusted machines or use it with real
subscriber keys. In-memory duplicate rejection is connection-local only.

`transport::serve_relay_one` is the separate synthetic one-hop relay mode.
It requires a separately configured CER relay peer and exact original
Origin-Host/Realm policy plus exactly one mandatory Route-Record identifying
the original peer; it strips only that validated AVP, then invokes strict
HSS processing. Direct mode still rejects route records. The real socket
DRA→HSS S6a test exercises independent CER/CEA exchanges and original
hop/end/session matching through AIR/AIA against a synthetic backend.
No relay mode is enabled in the configured HSS binary by default. This
does not authenticate either connection: production use remains unsupported.
