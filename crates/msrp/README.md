# iCell MSRP

A strict, original RFC 4975 single-chunk MSRP SEND/200 endpoint with RFC 3862
message/cpim text/plain envelope. Native Rust, real TCP loopback, explicit
trusted configured session paths and CPIM From/To identities, exact Byte-Range,
transaction ID and end-marker correlation, duplicate transaction/message IDs,
bounded headers 4096 bytes, CPIM 2048 and text 1024 bytes, 32 messages and 3s
I/O deadlines. Independent wire fixture, fragmented and coalesced TCP SEND,
responses, incorrect CPIM identity and duplicate rejection. Never opens a
connection from a packet URI or uses DNS.

This is a messaging transport subset, **not RCS-compliant**. No SIP SDP MSRP
negotiation integration, TLS/MSRPS, relay authentication, multiplexing,
multi-chunk/range retries, REPORT, IMDN, group chat, file transfer, presence,
full CPIM extensions, S/MIME, GSMA Universal Profile or external operator
connection. Loopback is not peer authentication. Configure only synthetic
session paths/identities on an isolated machine.

References: [RFC 4975](https://www.rfc-editor.org/rfc/rfc4975.html), sections
5–7 and 13; [RFC 3862](https://www.rfc-editor.org/rfc/rfc3862.html).
