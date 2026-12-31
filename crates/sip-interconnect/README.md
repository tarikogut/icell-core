# SIP wholesale interconnect

RFC 3261 signaling-only, single serial originating UAC over loopback TCP. The
application must supply ingress identity from a trusted transport adapter, not
a packet header. The configured customer owns calling numbers and destination
prefixes; vendor endpoints are static local addresses. Longest prefix wins,
then lowest contracted buy rate; negative margin and fallback to a broader
prefix are rejected. Explicit correlated 503 permits sequential failover;
Retry-After suppresses the route for the bounded interval. Other final errors,
timeouts or malformed replies cannot trigger another call. Responses are
validated against Via, From, To tag, CSeq, Call-ID and exact configured contact.
No redirection, Record-Route, unsolicited connection, or DNS resolution.

A synthetic signaling-only SDP negotiates inactive media (port zero). Successful
INVITE/ACK followed by locally initiated BYE and correlated 200 is required for
a completed CDR. Rates are integer micro-units per commenced second; failed or
uncertain legs are not billed. This is not a complete SIP proxy/SBC: no real
media, SIP ingress listener, TLS, authentication protocol, concurrent
sessions, durable CDR settlement, real carrier, SS7/SIGTRAN or GSMA interconnect
conformance. Those require independent acceptance testing.

References: RFC 3261 §§13, 17, 21.5.4; RFC 4566 (SDP).
