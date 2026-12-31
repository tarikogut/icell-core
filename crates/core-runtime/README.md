
## Configuration reload

Run `icell-core --config <file>` (or set `ICELL_CONFIG`); embedded defaults without a file are not watched. The watcher observes the same path every 250 ms and requires two consecutive equal raw hashes before validation. Replace files atomically. Invalid/immutable updates retain the active configuration. Read-only loopback `/readyz` includes `configHash` (SHA-256 of raw accepted bytes) and `configGeneration` (process-local monotonic, starting at 1). Local management must authorize edits before publishing; the runtime exposes no write API and does not authenticate administrative users.

HSS S6a/Cx and OCS connections use the immutable config snapshot captured upon server-side TCP accept; existing connections keep their original peer policy until they close. The synthetic loopback CER policy is not cryptographic peer authentication. Planned endpoint metadata does not rebind sockets or change currently implemented service scope. DB/PLMN/listeners/subscriber and rating changes require validated restart. Existing in-process config state is not durable across restart; the config file is the source of truth.

Reproducible isolated smoke (local PG tools, no existing DB):

```
cargo build -p icell-config --bin icell-config-reload-check --locked
cargo build -p icell-core-runtime --bin icell-core --locked
python3 crates/core-runtime/tests/hot_reload_smoke.py --runtime target/debug/icell-core --validator target/debug/icell-config-reload-check --config config/integration.json --pg-bin /path/to/postgresql/bin
```

The test creates a private temporary Unix-only PostgreSQL cluster, temporary config, and ephemeral loopback listeners; checks validator hash, readiness generation, old/new Diameter peer isolation and invalid/immutable last-good retention, then stops and removes only those temporary processes/files.

Separate iCell Management daemon + actual `icellctl` end-to-end smoke (build the separate management checkout first):

```
python3 crates/core-runtime/tests/management_reload_smoke.py --runtime target/debug/icell-core --validator target/debug/icell-config-reload-check --config config/integration.json --pg-bin /path/to/postgresql/bin --management /path/to/icell-management/target/debug/icell-management --ctl /path/to/icell-management/target/debug/icellctl
```

Uses an independently generated private mode-0600 bearer token, fixed absolute profile/validator/loopback readiness, and private Unix-only PostgreSQL cluster. Verifies CLI raw GET/ETag, accepted PUT and applied status generation/hash, rejects immutable/malformed/stale candidates, verifies changed HSS/OCS handshake policies, and terminates every temporary process and token.
