# Diameter synthetic realm relay

A statically authorized, one-route, two-sided Tokio loopback TCP integration relay.
The trusted caller provides downstream and upstream peer identities, a local
router identity, fixed loopback upstream address, and service choice:
S6a AIR/ULR or Diameter Credit-Control app 4 / CCR for either Gy or Ro.
Gy and Ro share an application ID; this profile distinguishes configured
Service-Context-Id values. It does not derive roaming authorization from
packet fields, and is ready to be composed with a separate roaming policy
decision. No external connections, DNS, or arbitrary packet-provided route.

Independent CER/CEA exchange on each side validates peer realm and identity,
capability advertisement and a fixed loopback address; this is not
cryptographic authentication. Requests are allowed only for the configured
realm/app/command and source host. P-bit requests only. The relay appends
Route-Record (the received peer's CER Origin-Host), rejects visible loops
and duplicate end-to-end IDs per connection, replaces Hop-by-Hop ID, preserves
End-to-End ID, matches the answer's IDs/session/application/command/origin,
and restores the original Hop-by-Hop ID. Opaque AVPs are preserved; no payload
logging. Frame buffers are zeroized, reads/writes bounded to three seconds,
32 messages per connection, one outstanding request. No listener starts
automatically. Unknown routing, mismatches and malformed frames close the
connection rather than emit partial protocol errors.

Real TCP tests in this crate use independent synthetic upstream responders.
The separate HSS transport test also routes actual S6a AIR/AIA through this
relay into explicit HSS synthetic relay mode. HSS and OCS direct-peer handlers
still reject Route-Record and relayed peer identities by design; OCS relay
mode is not implemented. This is not a complete production
DRA, DEA, roaming settlement, GTP/S8, N9/SEPP, interconnect or MVNO service.
No TLS, watchdog, failover, durable duplicate detection, full Proxy-Info,
Route-Record topology hiding, realm discovery, transport peer trust,
production data, real operator or Oracle network access. Loopback is not an
authentication boundary against local malicious users.

Reference: [RFC 6733](https://www.rfc-editor.org/rfc/rfc6733.html), sections
3, 5.3, 6.1.9, 6.2.2 and 6.7.1; [RFC 8506](https://www.rfc-editor.org/rfc/rfc8506.html).

For roaming policy composition, use `serve_authorized` with a trusted
`icell_roaming_policy::Request` and registry. It first checks the route's
service and foreign peer realm against the approved agreement, with the
foreign realm downstream for outbound roaming and upstream for inbound
roaming; then runs the same bounded relay. The caller must independently
verify tenant/PLMN and bind those to an authenticated peer. The returned
breakout/anchor decision is policy only, not a dynamic routing destination.
