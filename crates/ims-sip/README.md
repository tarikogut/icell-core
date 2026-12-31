# ims-sip
An original, dependency-free **laboratory** milestone. No socket listeners or
real subscriber credentials. The parser accepts one complete SIP/2.0 frame,
with bounded ASCII headers, strict CRLF and explicit single Content-Length
(including compact form), exact octet framing and basic required fields. Body
bytes are opaque. The strict subset intentionally rejects line folding and
several legal SIP address forms. It does not validate all SIP header grammars.

The software-only single-contact registrar requires an external trusted
authentication decision bound to its one-time transaction ticket and exact
AOR. It models expiry, refresh, and deregistration. Its tickets are not network
credentials; do not expose the API to untrusted callers. It uses a narrow
name-addr grammar and deliberately omits multi-contact, contact-specific expiry,
query-all, third-party registration, canonical URI comparison, durable replay
protection, retransmissions and registrar responses. The INVITE model is
in-process state progression after an explicit trusted authorization decision;
ACK matching needs external transaction/dialog routing. No actual SIP
transaction timers, forked dialogs, SDP parsing, IMS-AKA, IPsec/TLS, P-/I-/S-CSCF,
Cx/Diameter, subscriber provisioning, QoS, RTP, codecs or VoLTE/VoNR are supplied.

References:
- [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261), sections 7–8, 10, 13,
  17, 18.3 and 20.14.
- [3GPP TS 24.229 Release 18 (ETSI TS 124 229 V18.10.0)](https://www.etsi.org/deliver/etsi_ts/124200_124299/124229/18.10.00_60/ts_124229v181000p.pdf),
  section 5 for IMS SIP procedures. The crate is not a conformant implementation
  of these procedures.
