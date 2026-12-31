# iCell local recovery and observability acceptance (Core #18)

The supervised integration runtime binds NRF, CHF, HSS/S6a, HSS/Cx and OCS sockets before reporting readiness. Its existing loopback-only health listener now supports:

- `GET /healthz`: process liveness only.
- `GET /readyz`: shared PostgreSQL probe and active configuration fingerprint; 503 if the probe fails.
- `GET /metrics`: Prometheus text counters for shared DB probe success/failure, per-service dependency readiness and HSS/OCS accepted and failed connection counts. NRF and CHF do not report request-level counters.
- `GET /v1/telemetry`: fixed JSON snapshot, five known service labels, shared-DB probe counts, 32 most recent fixed transition event enums, never identifiers, keys, DSNs, addresses, request bodies, or arbitrary labels. A probe is executed for each observability/readiness request. NRF readiness only establishes that its listener has bound; the other service states reflect the listener plus the shared DB probe. A readiness value is not a protocol loopback check or end-to-end transaction guarantee.

`ci/run-recovery.sh` makes a mode-0700 private Unix socket cluster, chooses unique loopback health/NF ports, starts the actual runtime and seeds synthetic charging state. It validates a failed transaction rollback, logical archive and restore, actual database shutdown with readiness/liveness split and dependency status, explicit runtime restart against original DB, and startup against restored database. All test material is deleted at exit, including logs and backup. Requires unprivileged host, Cargo, Python3, curl, and PostgreSQL server binaries. No external exposure.

```bash
PG_BINDIR="$(pg_config --bindir)" ci/run-recovery.sh
```

Independent two-UE data acceptance is already documented in `crates/amf-multi/README.md`; it is a bounded concurrency test, not a long-duration soak or capacity result. Remaining gaps: database/client reconnect, replica promotion and quorum, automatic NF restart orchestration, persistent event export, secure remote scraping/authentication, per-NF transaction health and latency histograms, multi-instance association/session state reconciliation, fault injection on active sessions, sustained load and packet-loss benchmarks, coordinated backups of production dependencies, and operational RPO/RTO validation. Logical restore here only checks synthetic charging data, not real subscriber credentials. Do not close production HA or scale acceptance from this evidence.
