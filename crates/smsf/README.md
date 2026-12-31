# iCell SMSF bounded 5GS NAS message submission

Plain inner TS 24.501 UL/DL NAS Transport payload container type 2 (SMS).
TS 24.011 CP-DATA, CP-ACK, CP-ERROR, mobile-originated RP-DATA, network
RP-ACK, with transaction identifier and RP message reference correlation.
TS 23.040 SMS-SUBMIT subset: no validity period, status report, UDH,
concatenation, or alternate TP-DCS. UCS2 (no surrogate code units), maximum
140 octets; originator supplied by the authorized registration (RP originator
must be empty), synthetic numeric 001 prefix address, fixed permitted SMSC
and destination. No arbitrary external routing or subscriber data.

The caller must provide an already authenticated and SMS-authorized AMF
registration, its existing NAS security context and a trusted stable procedure
ID. Neither the UE RP/TP reference nor a NAS sequence number is sufficient
for durable deduplication. The SMSF consumes protected type-2 NAS and uses
the same AMF NAS security context for downlink replies. Old cryptographic
COUNT replays fail. Retransmissions with a new valid COUNT and the same
trusted procedure ID return the same queue ID. A changed NAS control field or
message under that stable ID conflicts across reconnects. The shared SMSC
PostgreSQL transaction stores the bounded protocol context atomically with
the durable queue row. It emits CP-ACK and RP-ACK only after the successful
commit. Matching final UE CP-ACK completes the local protocol; CP-ERROR is
not interpreted as handset delivery. A worker's delivery receipt is not a
handset receipt.

2026-12-31 verification: 2/2 native tests, one of which used a disposable local
Unix-only PostgreSQL instance. Actual 128-NEA2/NIA2 protected UL/DL messages
between independent in-test UE and AMF security contexts; hand-built NAS,
CP, RP, TPDU byte fixtures (not generated from this serializer). Exact replay
with valid new COUNT and repository reconnect, changed payload or RP reference
conflict, single durable queue row, trusted worker final receipt checked.
The isolated test database was stopped and removed.

    cargo test -p icell-smsf
    ICELL_SMSF_TEST_PG_URL='host=/tmp/<private-socket> port=<port> dbname=icell_smsf_test' \
      cargo test -p icell-smsf -- --include-ignored

The ignored test refuses a TCP or non-temporary socket and requires the dedicated
database. This is an AMF-side adapter, not a completed N20/SBI SMSF service.
Actual independent handset/UE SMS, mobile-terminated SMS, service registration,
paging, CP/RP retransmission timers, IMS SMS and carrier delivery remain open.

References:
- TS 24.501 §8.2.10/11 and payload container type.
  https://www.etsi.org/deliver/etsi_ts/124500_124599/124501/15.05.00_60/ts_124501v150500p.pdf
- TS 24.011 §7.2 CP, §7.3 RP.
  https://www.etsi.org/deliver/etsi_ts/124000_124099/124011/16.00.00_60/ts_124011v160000p.pdf
- TS 23.040 §9.2.2.2 SMS-SUBMIT.
  https://www.etsi.org/deliver/etsi_ts/123000_123099/123040/13.01.00_60/ts_123040v130100p.pdf
