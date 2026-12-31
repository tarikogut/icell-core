# icell-gtpv2c

Independent TS 29.274 GTPv2-C codec for a narrow S5/S8 IPv4 integration profile.

- Fixed TEID-present headers, 24-bit sequence, exact lengths, no piggyback.
- Create Session, Modify Bearer and Delete Session request/response types.
- Bounded TLV IE codec: IMSI TBCD, full APN labels, IPv4 PAA, S5/S8 F-TEID,
  Cause, EBI, AMBR, non-GBR QoS, E-UTRAN RAT/serving network/TAI+ECGI,
  PDN type, selection mode, APN restriction, Recovery, Charging ID and one
  grouped bearer context. Unimplemented IE types/instances and duplicates
  fail closed in the selected profile.
- Separate validate_s8 checks selected initial single-bearer profile and a
  narrow modify/delete subset. EstablishedS8::from_exchange correlates accepted
  Create, TEID, sequence, bearer ID, PAA and four F-TEIDs.
- Tokio UDP loopback-only one-transaction exchange, validates exact source,
  response type, sequence and caller-selected response TEID, bounded time.
  No runtime network attach, retries, loss recovery, persistent transaction
  cache, replay protection, NAT, address allocation, accounting, tunnel state,
  multi-bearer/mobility/PMIP, PCO, FQ-CSID restoration or peer authentication.
  Modify Bearer wire support is not a complete SGW-relocation procedure.
  Conditional IEs beyond the selected profile are not implemented. No claim
  of commercial or complete S8 compliance.

Primary reference: ETSI TS 129 274 v8.12.0 (3GPP TS 29.274) §5, §7.2.1–2,
§7.2.7–10, §8.3–8.8, §8.14–18, §8.21–22, §8.28–29, §8.34, §8.57–58.
https://www.etsi.org/deliver/etsi_ts/129200_129299/129274/08.12.00_60/ts_129274v081200p.pdf

Tests use synthetic identifiers and documentation/loopback addresses only.

## S11 MME–SGW profile

Separate validate_s11 and loopback transport retain the distinct interface and
instance values for S11 versus S5/S8. Initial Create Session request identifies
MME S11 type 10 and a zero-TEID PGW S5/S8 control address (type 7, instance 1).
Response identifies SGW S11 type 11, SGW S1-U type 1 and forwarded PGW S5/S8
endpoints. Modify Bearer uses eNB S1-U type 0 and SGW S1-U type 1.
S11 Delete has explicit forwarding Operation Indication; the scoped SGW state
requires an accepted correlated PGW S8 Delete response before closing and
sending its S11 Delete response. No full bearer resource management,
peer discovery, allocation, replay or actual user-plane routing.

Integration test executes genuine UDP loopback MME→SGW→synthetic PGW Create
Session and Delete, plus S11 Modify Bearer. The PGW allocator remains a
deterministic test fixture; this is not an actual radio attach.
