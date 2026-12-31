# icell-mvno-pg

Durable registry for restricted integration MVNO hosting and roaming policy.
Not a full BSS, provisioning system, home/visited network interface or roaming
agreement. No public carrier attachment or real IMSIs/SIM credentials.
The integration permits MCC 001 and 999 only and a fixed 15-digit IMSI profile.

- Operator registration and tenant policy (one hosted operator, home PLMN,
  one IMSI ownership prefix, explicit serving PLMN allowlist and APN/DNN list).
  The host and home PLMNs must be in the serving allowlist.
- Different tenants can share a hosted PLMN while owning disjoint subscriber
  prefixes. PostgreSQL built-in range exclusion constraint prevents overlap
  globally, including concurrent provisioning and two-/three-digit MNC
  ambiguities. No extension needed.
- Every subscriber lookup/bind/authorization includes the trusted tenant ID.
  Composite scoped foreign keys enforce ownership and DNN association; IMSI
  unique globally. Each subscriber currently binds one DNN only.
- Authorization matches the exact provisioned DNN and serving PLMN on a
  consistent DB snapshot, returns home/host/serving PLMN and roaming boolean.
  Generates a deterministic tenant-qualified charging account string; does not
  provision actual HSS or charging account or check credit itself.
- Reuse the existing iCell Plmn/Supi codecs. Canonical case-insensitive
  conservative APN/DNN label subset.

## Trust boundary

Use an authenticated upstream authorization service and pass an already verified
tenant to TrustedTenant::from_authenticated_tenant. Never construct a scope
from a raw request, IMSI, DNN or network peer claim. Operator administration
requires the RegistryAdmin marker from an authenticated trusted control
plane. These are type-level markers, not an authentication system. PostgreSQL
roles must be restricted to trusted service accounts; not a per-tenant DB
login or row-level security implementation. Do not expose a general SQL
interface. The caller owns connection task, secrets, TLS, migration rights and
process authorization; this crate embeds none. Use migrations in a dedicated
integration database. No operator/tenant/subscriber mutation or deletion API, no
dynamic roaming policy distribution, no transport/routing, no RAN/SIM/eSIM
activation, no inter-operator settlement, no live carrier claims.

Sources: 3GPP TS 23.003 v18.5.0 (IMSI home MCC/MNC, MSIN, APN/DNN concepts):
https://www.etsi.org/deliver/etsi_ts/123000_123099/123003/18.05.00_60/ts_123003v180500p.pdf
The database schema and tenant mapping are original project policy, not
standardized interface implementations.

Run unit tests via cargo test -p icell-mvno-pg. The opt-in ignored integration
test requires an explicitly created empty temporary PostgreSQL database named
icell_mvno_test accessed solely through a local Unix socket. Set driver config
ICELL_MVNO_TEST_DATABASE_URL and run cargo test -p icell-mvno-pg --test postgres
-- --ignored; delete the temporary cluster after use.

## Trusted local administration CLI

Use the existing project Rust toolchain. No automatic database selection or
creation; explicitly specify the dedicated integration DB via an environment variable.
The CLI rejects nonlocal database destinations (only explicit absolute Unix
socket paths or numeric loopback addresses). Its trust boundary is the
already-authorized local OS operator, not external tenant users. If using a
networked DB with remote TLS, use the Rust API with an authenticated TLS
connection, not this local CLI.

Example (replace the socket directory with the one for your separate test DB):

    export ICELL_MVNO_DATABASE_URL='host=/absolute/private/socket port=55450 user=labadmin dbname=icell_mvno_service'
    cargo run -p icell-mvno-pg --bin mvno-admin -- migrate
    cargo run -p icell-mvno-pg --bin mvno-admin -- operator-add host-lab 001-01
    cargo run -p icell-mvno-pg --bin mvno-admin -- tenant-add blue host-lab 001-01 001011 001-01,999-70 internet,ims
    cargo run -p icell-mvno-pg --bin mvno-admin -- tenant-add green host-lab 001-01 001012 001-01 internet
    cargo run -p icell-mvno-pg --bin mvno-admin -- subscriber-bind blue 001011000000001 internet
    cargo run -p icell-mvno-pg --bin mvno-admin -- authorize blue 001011000000001 999-70 internet

The last command yields roaming=true. Green cannot look up, bind, or authorize
Blue's subscriber; the same command with green fails. The synthetic commands
never expose keys or secrets, and do not configure real networks.
