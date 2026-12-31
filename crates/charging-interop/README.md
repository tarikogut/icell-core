# PostgreSQL cross-interface proof

Run only with a brand-new locally isolated, disposable PostgreSQL database named icell_*_test. Set ICELL_INTEROP_TEST_DSN to the local socket (or numeric loopback) configuration and run:
```
cargo test -p icell-charging-interop --locked -- --ignored
```
The test performs actual CHF HTTP/2 Create/Release on loopback and real Diameter CCR/CCA wire encoding/decoding through the async adapter (not an external ECE socket), using two separate PG clients and a shared 100-credit subscriber. 60 CHF units plus a partial 40 Diameter units exhaust available credit; final settlements consume 20+10, leaving 70 available/zero reserved. Replayed release and termination after reconnection do not debit twice. No production data is accessed; no tables are dropped by the test. Do not use an existing database.
