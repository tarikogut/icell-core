# icell-charging-pg

Durable PostgreSQL backend for iCell's synthetic prepaid charging engine. Uses
the existing Request, Decision, Phase, Unit, Balance and Error data model.
Initial reserves credit; Update settles delta usage and reserves again;
Terminate settles usage and returns unused reservations; Event directly and
atomically charges or rejects. Last exact replay returns the stored decision,
not a new debit. Older requests remain out-of-order/closed as in the in-memory
engine. Distinct accepted requests are persisted in a journal in the same SQL
transaction as their balance/session update.

Create a **dedicated** database and a least-privilege role. Caller owns the
`tokio_postgres::Client`, connection-driving Tokio task, DB settings from
environment/secrets, certificate validation and connection lifecycle.
No credentials, remote plaintext connection helper, or automatic external
database access is included. Explicitly call `PgEngine::migrate()` under a
migration-authorized role before using the engine; migration 001 is idempotent.
Set identical account/session limits across workers.

- Numeric(20,0) and text casts represent all unsigned 64-bit values exactly;
  Rust checked arithmetic and DB constraints guard balance conservation.
- Per-session transaction advisory lock covers absent rows; lock existing
  session row and account row prior to changes. Competing allocations share
  the account lock. Creation capacity checks are transaction-serialized.
- Database failure is distinct from a charging-domain decision; on a lost
  commit acknowledgement, retry the same request, not a new request number.
- No auto-expiry, failover/retry policy, full ledger of top-ups/provisioning,
  per-tenant isolation, immutable audit enforcement against authorized DBA,
  real-money settlement, reconciliation or production claims. No ECE copy.
  Administrators must not make concurrent direct SQL writes to these tables.

Tests: unit-only `cargo test -p icell-charging-pg`. The ignored integration
test requires a new disposable database named `icell_charging_test` using
only a local Unix socket, on an isolated temporary cluster. Set
`ICELL_CHARGING_TEST_DATABASE_URL` to its driver config and run
`cargo test -p icell-charging-pg --test postgres -- --ignored`.
It creates and mutates synthetic accounts and journal rows; never point
it at real data. Remove the temporary cluster after testing.
