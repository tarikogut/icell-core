# iCell durable synthetic SMSC queue

PostgreSQL migration and queue repository for bounded SMS submissions. Atomic
account+trusted client reference idempotency, conflicting duplicate rejection,
4096 active message bound (serialized admission), stable message ID, atomic
worker leasing with FOR UPDATE SKIP LOCKED, random lease token/expiry,
at most three attempts, retry availability, stale/duplicate outcome checks,
and one final delivery/failure receipt per message row. No real carrier is
contacted. A worker's trusted acknowledgment is the basis of the receipt;
this repository does not imply handset delivery.

icell-smpp::serve_next_with_sink sends a successful submit_sm_resp only
after the PostgreSQL submission sink returns a durable ID. An externally
assigned trusted stable session reference scopes SMPP request sequence for
idempotency; ordinary SMPP sequence alone is not a cross-session dedup token.
No arbitrary UE identity or packet data is used as an authorization source.

Run two ignored integration tests only against a dedicated ephemeral Unix
socket PostgreSQL using ICELL_SMSC_TEST_PG_URL. They exercise actual SMPP
TCP submit/reconnect/replay/conflict, independent PG workers, retry and
final receipt, expired lease and retry exhaustion. No live SMSC carrier
delivery, SMS-over-IMS TPDU/RPDU, SMPP delivery receipt wire TLV, persistent
external worker daemon, TLS or multi-tenant access provisioning. Delivery
is an application outcome, not proof of delivery to a phone; expired leases
are at-least-once semantics, not exactly-once external side effects.
