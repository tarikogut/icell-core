# iCell SIGTRAN local synthetic gateway

A narrow RFC 4666 M3UA version 1 profile with SCTP PPID 3, a statically
configured routing context, and one explicitly authorized ITU-format 14-bit
point-code pair. No external interface: the shared SCTP transport rejects
non-loopback endpoints.

The ASP state starts DOWN, moves to INACTIVE on ASPUP/ASPUP ACK and ACTIVE on
ASPAC/ASPAC ACK with the configured routing context. Control uses stream 0;
the bounded demo DATA profile uses stream 1, SCCP SI=3, NI=2, MP=0 and SLS
0..15. The codec enforces exact header length, TLV length, alignment,
zero padding, required context and protocol data, and rejects unrecognized
parameters. ASPAC only supports Override mode; no dynamic route registration.
Strict subset of RFC 4666, not a complete or general-purpose SGP.

SCCP class 0 UDT (ITU-T Q.713) supports exact called/calling point-code and SSN
addresses, GT absent, routing on SSN; private synthetic SSN 253. The protocol
data point codes are checked against SCCP addressing, and the gateway checks
both against its authorized static mapping. The only payload accepted is the
literal synthetic lab PING, returning synthetic lab PONG. No TCAP, MAP,
ISUP, location or subscriber querying, message relay, external networks or
intercept functionality. No claim of SS7 carrier interoperability.

## Run

Linux, explicit private network namespace; no published ports or RF:

    cargo run -p icell-sigtran -- 127.0.0.1:2905 7 2 1

This listener handles one association, three bounded messages, and closes.
Use a separate isolated peer implementing the same fixture profile. A local
Linux test performs the complete real SCTP association and exchange:

    cargo test -p icell-sigtran

2026-12-31 verification: native macOS 2/2 codec/policy tests; Linux ARM64
Docker `--network none` 3/3 including actual SCTP ASPUP/ASPAC and SCCP DATA
round trip on an ephemeral loopback endpoint. Independent hand-authored
byte fixtures from the published wire specifications; peer test uses those
bytes, not a second commercial SS7 implementation. No carrier-facing route,
subscriber or operational data.

References:
- RFC 4666 §3.1, §3.2, §3.3.1, §3.5, §3.7, §4.3, §7.1:
  https://www.rfc-editor.org/rfc/rfc4666.html
- ITU-T Q.713 §2.2, §3.4, §4.10:
  https://www.itu.int/rec/T-REC-Q.713-200103-I/en
