# iCell Core deployment bundle

This is the first supervised service bundle for the independent iCell Core
product. It runs actual persistent NRF, CHF, HSS S6a/Cx and OCS entry points
with explicit PostgreSQL-backed HSS, charging and MVNO schemas. The runtime
binds all enabled interfaces before readiness and fails startup if one bind
or migration fails. Malformed/rejected Diameter peer traffic no longer exits
the listening service. SIGTERM stops the process and releases its listeners.
`/readyz` checks PostgreSQL availability, and `/healthz` checks liveness.

The current integration deployment is isolated: no ports are published;
existing service adapters only accept loopback; no real subscriber data,
production trust or real RF traffic. It is intentionally not yet a
carrier-ready deployment. The [product acceptance gates](../docs/product-architecture.md)
identify the missing capabilities.

## Docker Compose integration deployment

- Choose a validated profile in `config/` (for example `integration.json`).
  Mount it read-only as ICELL_CONFIG_FILE.
- Supply an explicitly dedicated PostgreSQL password file and an application
  DSN file; do not commit either. The example uses a local PostgreSQL sidecar
  sharing the core's network namespace. For that topology the DSN specifies
  host=127.0.0.1, port=5432, dbname=icell, user=icell and the matching secret
  password. Files must be readable by their respective container uid.
- Set ICELL_POSTGRES_PASSWORD_FILE, ICELL_DB_DSN_FILE and ICELL_CONFIG_FILE
  to their absolute paths. No implicit memory database or seeded account.
- `docker compose -f deploy/compose.core.yaml config --quiet`
- `docker compose -f deploy/compose.core.yaml up -d --build`
- `docker compose -f deploy/compose.core.yaml ps`
- `docker compose -f deploy/compose.core.yaml exec core icell-health`
- `docker compose -f deploy/compose.core.yaml stop`

The named database volume is persistent across stop/restart. Do not use
`down -v` with existing data. A runtime startup creates the explicit schema
migrations but does not provision users, subscriber keys or balances; use
authorized control-plane tools on a dedicated test database. Image tags must
be pinned by digest for a controlled release.

## Native integration runtime

Set exactly one `ICELL_DB_DSN_FILE` or `ICELL_DB_DSN` to a dedicated local
PostgreSQL connection. Use `cargo run -p icell-core-runtime --bin icell-core --
--config config/integration.json`. In another terminal, run
`cargo run -p icell-core-runtime --bin icell-health -- --config config/integration.json`.
The ready endpoint describes the five implemented service listeners only;
it never asserts the complete 4G/5G core or real UE readiness.

Home-routed S8/N9 end-to-end **integration verification** (two synthetic PLMNs):
`cargo run -p icell-roaming-data -- --config config/home-routed.json`.
This sends actual protocol data across explicit loopback sockets, without
a production operator, SIM, radio, TUN route or Internet connection.
