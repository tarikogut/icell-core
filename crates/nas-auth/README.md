# icell-nas-auth

Independent bounded plain (inner) 5GMM message codec, using ETSI TS 124 501
V18.11.1 (3GPP Release 18), tables 8.2.1.1.1, 8.2.2.1.1, 8.2.4.1.1,
8.2.8.1.1, 8.2.25.1.1, 8.2.26.1.1 and message types §9.7.

Reference: https://www.etsi.org/deliver/etsi_ts/124500_124599/124501/18.11.01_60/ts_124501v181101p.pdf

Supported: 5G AKA Authentication Request/Response, Failure including AUTS,
Security Mode Command (selected algorithms, capabilities, IMEISV request,
additional security flags), Security Mode Complete (opaque IMEISV and NAS
container), and Registration Complete (optional opaque SOR acknowledgement).
Only syntactic decoding is performed, not cryptography, identity validation,
SOR authentication, key derivation, anti-replay, or procedure validation.
Security Mode and Registration Complete must be protected by the separate NAS
security layer as required by the protocol. Successful decoding never implies
successful authentication; check the security context and message/state sequence.
Algorithm identifiers are represented but this crate implements no algorithms.

EAP, EPS interworking, non-IMEISV PEI, authentication result/reject, other NAS
messages/IEs and protected outer envelopes are deliberately rejected. The
strict integration subset rejects unfamiliar IEs rather than implementing the broader
TS 24.501 unknown-IE recovery rules. The 4096-byte cap is a local defense,
not a universal 3GPP maximum. No claim of complete NAS conformance or real UE
interoperability is made. Tests use synthetic wire vectors only.
