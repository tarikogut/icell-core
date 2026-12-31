# IMS synthetic service laboratory

Collocated logical P-CSCF (strict SIP source/Via and loopback boundary),
I-CSCF (HSS private/public identity lookup and configured S-CSCF selection),
and S-CSCF (IMS AKA challenge, binding and application routing). Uses the
existing HSS Backend interface (PostgreSQL repository can implement it)
to obtain real Milenage IMS vectors. RFC 3310 AKAv1-MD5 qop=auth uses the
binary XRES password, base64 RAND||AUTN, constant-time digest comparison,
one-use challenge bound to source/Call-ID/contact/CSeq, and short timeout.
Synthetic UE fixture verifies AUTN MAC/SQN using the independent Milenage
implementation. No weaker password fallback. No vectors or keys logged.

Two independent UDP SIP UAs in the lab exercise AKA REGISTER, INVITE/200,
ACK, BYE/200 and text/plain pager-mode SIP MESSAGE/200. SDP is a narrow
loopback-only one-audio-stream L16 profile; media endpoint binding is exposed
only for a confirmed call between currently registered endpoints, and removed
on BYE. Separate RTP integration uses synthetic bytes only. Unsupported
extensions, methods, arbitrary routes, unmatched responses or unregistered
origins fail closed. The implementation uses a scoped internal routing
transaction rather than a complete RFC 3261 proxy/dialog implementation.

This is **not a production IMS core**: no cryptographic SIP transport
protection, IPsec/TLS/SRTP, actual separate CSCF network nodes, complete
transaction timers/retransmissions/forking, service route, real SIM, Cx
network signalling on this path, SDP offer/answer breadth, codec equipment,
VoLTE/VoNR/QoS/PCF bearer integration, RCS MSRP/CPIM/presence or SMS TPDU/RPDU,
SMSC/store-and-forward. SIP MESSAGE is not operator SMS. Do not expose to
real subscriber data or an untrusted machine. Loopback alone is not peer
authentication; source binding in this strict local lab does not replace IMS
security associations.

Sources: [RFC 3310](https://www.rfc-editor.org/rfc/rfc3310.html),
[RFC 7616](https://www.rfc-editor.org/rfc/rfc7616.html),
[RFC 3261](https://www.rfc-editor.org/rfc/rfc3261),
[3GPP TS 24.229](https://www.etsi.org/deliver/etsi_ts/124200_124299/124229/18.10.00_60/ts_124229v181000p.pdf).

`Service::bind_at` supports a caller-selected IPv4 loopback port, and
`step` processes one bounded datagram for an executable's service loop.
The ignored dedicated-PostgreSQL integration test, run with
`ICELL_IMS_TEST_PG_URL` pointing to a disposable local Unix-socket cluster,
now verifies two registrations against the real HSS repository, S-CSCF
assignment, the complete synthetic SIP call and MESSAGE flow, and actual
bidirectional RTP after ACK using exactly the SDP-confirmed endpoint binding.
The caller explicitly closes RTP endpoint objects when BYE removes the SIP
binding; no audio codec or actual voice media claim.
