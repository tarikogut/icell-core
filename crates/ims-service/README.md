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
VoLTE/VoNR/QoS/PCF bearer integration, full RCS presence/GSMA profile or SMS TPDU/RPDU,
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

## Synthetic active-PDU IMS access

`pdu::Access` binds a loopback GTP-U UDP socket and a configurable virtual
private IPv4 P-CSCF address; caller-provided bindings associate active SMF
resources, exact simulated RAN outer UDP socket and HSS public identity.
Existing UPF validation checks active TEID, direction/QFI, outer peer and
inner IPv4 source. The bridge also validates inner UDP length/checksum,
exact SIP destination and trusted public identity before dispatch, and
wraps responses to active UE tunnels. SDP addresses must match the
authorized private UE source. Synthetic RTP packets are relayed only
between exact confirmed-call media endpoints, with matching RTP payload
type; before ACK, after BYE and after PDU release they fail closed.
The actual two-UE loopback GTP-U test verifies AKA REGISTER, INVITE/ACK,
bidirectional synthetic RTP and BYE. This is NOT a native UE/VoNR test;
SMF PDU state is simulated, no RF, OS TUN/IP forwarding, dedicated 5QI1
voice QoS, IMS IPsec security association or production media path.
The separate SMF protected NAS ePCO test verifies P-CSCF discovery and
keeps IMS-VoPS feature support false.

Authenticated SIP/SDP MSRP negotiation is a separate single-media loopback
profile (TCP/MSRP, CPIM text and IMDN, actpass/passive). Confirmed ACK creates
exact caller/callee path and identity routes plus a read-only SessionPermit;
BYE or expiry revokes it. Actual two AKA-registered SIP UA test negotiates
then transfers CPIM text and a separate application-confirmed delivery IMDN
over real TCP; SIP MSRP sessions are loopback-only, not the synthetic private
PDU bridge. No GSMA Universal Profile or real native RCS client certification.

## Independent UERANSIM 5G PDU IMS proof

The separate `run-ueransim-ims.sh` uses Linux Docker with networking disabled
and an existing ueransim v3.4.0 image. It starts independent AMF, SMF, UPF and
IMS DN-adapter binaries, one gNB and two UERANSIM UE instances, then two
standalone SIP UA processes bound to the assigned TUN addresses 10.45.0.2 and
10.45.0.3. Per-source routes reach only the synthetic P-CSCF address 10.45.1.1.
Build the five Linux executables `icell-amf-multi-remote`, `icell-upf`,
`icell-smf-service`, `icell-ims-access`, and `icell-ims-ua` from the
current workspace; supply their directory with `ICELL_IMS_BIN_DIR` and the
explicit synthetic test keys `ICELL_TEST_K`, `ICELL_TEST_OPC`, `ICELL_TEST_SQN`.
The runner changes only temporary fixture copies and routes within its
disposable namespace. No public port, RF or external network.

Verified 2026-12-31 06:01 UTC: both independent simulated UEs established
authorized IMS DNN sessions via protected NAS; the SMF uses default 5QI 5 for
IMS DNN (not dedicated voice bearer). Both applications verified AUTN,
completed SIP AKA REGISTER/200, INVITE/200/ACK, transferred bidirectional
synthetic RTP bytes through the explicit private DN media relay and completed
BYE/200. Actual separate UPF counted N3 UL11/DL11, N4 accepted22/rejected0,
PFCP sessions 2→0; both UAs and AMF exited 0. See
`fixtures/verified-independent-ueransim-ims.log`.

UERANSIM v3.4.0 did **not request** P-CSCF IPv4 via ePCO (both requests logged
false), and the AMF correctly did not insert an unsolicited response. The
standalone SIP UAs use the explicitly configured P-CSCF address; the negotiated
ePCO reply is independently covered by the synthetic NAS tests, not this
independent UERANSIM execution. The DN relay receives only the trusted isolated
UPF adapter packets, validates private source allocation mapped to the two
synthetic SIP roles, and checks current dialog/SDP media endpoint before
relaying RTP. The role/IP mapping is a static test fixture, not verified
SIM-to-IMS provisioning. The test backend generates genuine Milenage vectors
with OS randomness and explicit synthetic keys; it is not the separate durable
HSS profile. The test client explicitly targets the gateway media port; this is
not general SDP-rewriting SBC behavior. No native handset IMS stack, VoPS
indication, dedicated 5QI1, codec/audio, IMS IPsec, IMS emergency services,
VoLTE or native VoNR conformance is claimed.
