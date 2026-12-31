# iCell SMPP

Native Rust strict SMPP v3.4 transceiver subset, commands bind_transceiver,
submit_sm, deliver_sm, enquire_link, unbind and their responses. Bounded
exact binary framing/C-octet strings, mandatory interface version 0x34,
sequence/status checks, strict TON/NPI international/ISDN numeric fixture
addresses, <=254 short_message bytes, data_coding 0/4/8 bytes (no conversion),
no TLVs, scheduling, concatenation or delivery receipt semantics.

Real loopback TCP server verifies caller-provided synthetic credentials,
allows one configured source/destination pair, accepts submissions by
returning an opaque local ID and can deliver an independent configured
mobile-originated synthetic fixture over the same bound session. The
submission response is acceptance only, **not actual handset/carrier
delivery**. Exact deliver_sm_resp correlation; 32-request bound, 3s I/O
deadlines, loopback only. Credential and input wire buffers zeroized;
no credential Debug or logging. No daemon launched automatically.

Not a production SMSC: no TLS, real password store, carrier transport,
SMPP optional TLVs, SMS delivery receipts, durable message queue, SMPP
window/retransmission state, number portability, 3GPP SMS-over-IMS/RPDU/TPDU,
SS7/MAP, or RCS. Loopback is not protected against malicious local users.
Use only synthetic credentials and addresses.

Reference: [SMPP Developers Forum, SMPP v3.4 issue 1.2](https://smpp.org/SMPP-v3.4-1.2.pdf),
sections 3.2, 4.1.5–4.1.6, 4.2–4.4, and 4.11.

`smpp_service --config file.json --credential-file private-file` accepts
repeated independent bounded sessions on a selected loopback TCP port. JSON
fields: listen, system_id, smsc_id, allowed_source, allowed_destination;
password is supplied only in a private (0600) regular file, not the config.
The executable does not manufacture mobile-originated delivery or claim
durable storage; it acknowledges accepted synthetic submissions only.
