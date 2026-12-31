# iCell RCS-oriented CPIM/IMDN durable ledger

A bounded PostgreSQL application lifecycle record scoped to an externally
authorized SIP dialogue ID and exact CPIM sender/recipient. Store pending
message text and ID before MSRP transport; transport 200 does not alter delivery
state. Only a separately verified reverse-recipient IMDN outcome changes the
state. Same IDs and identical content/receipt are idempotent; conflicting
content, receipt IDs, participant or final outcomes fail closed. Transactional
row locks correlate report updates and a unique receipt constraint prevents
cross-message receipt reuse. Persistent state recovered by separate connection.

The integration test uses real loopback MSRP TCP and CPIM IMDN from two
synthetic endpoints, plus dedicated disposable PostgreSQL. Run with explicit
ICELL_RCS_TEST_PG_URL. It is an application ledger, not a full replay queue:
a crash between transport ACK and persistence requires caller recovery.
No production RCS, offline store-forward service, GSMA certification, TLS,
external connection or real recipient delivery claim.
