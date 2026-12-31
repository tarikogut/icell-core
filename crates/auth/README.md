# 5G UDR / UDM / AUSF laboratory backend

This crate supports an in-memory fixture and a separately executable combined
UDR/UDM/AUSF service backed by PostgreSQL. Long-term Milenage K/OPc, a
monotonic 48-bit next SQN, DNN, tenant and allowed canonical serving network
names are persisted. The PostgreSQL transaction locks the subscriber row,
rejects existing unexpired pending challenges, increments SQN and inserts the
one-use challenge before returning RAND/AUTN/HXRES*. The persisted challenge
contains XRES* and KSEAF and expires in 30 seconds; finish atomically deletes
the row before checking RES*, even on failed verification. Wrong scope cannot
consume the row. SQN is never reset by duplicate provisioning, failed AKA,
expiry, or service restart. The AMF independently checks HRES* and returned
SUPI before deriving KAMF, and checks configured DNN against UDM subscription.

Only laboratory MCC 001/999, null SUCI and synthetic credentials are accepted.
The service authenticates a single statically configured trusted
tenant/AMF peer/SNN scope with a private mode-0600 file containing one
cryptographically random 64-hex-character bearer token. Scope is not supplied
by subscriber requests. Distinct tenant/peer scopes require separate trusted
instances; the same database can serve these instances. Input length, connection,
stream and request deadlines are bounded. PostgreSQL is required to use an
absolute Unix socket with host TCP disabled by the operator. Local service
transport is HTTP/2 prior-knowledge loopback only. It is not TLS and must not be
exposed through a reverse proxy or shared untrusted network namespace.

## Executable
Build with `cargo build --offline -p icell-auth --bin icell-ausf`.
Create a new dedicated lab database, then set:
- `ICELL_INTEGRATION_TEST=1`
- `ICELL_5G_AUTH_PG_DSN`: dedicated Unix socket PostgreSQL DSN
- `ICELL_AUTH_TENANT`, `ICELL_AUTH_SNN`: trusted tenant and canonical SNN
- For one-time `icell-ausf provision`: `ICELL_AUTH_IMSI`, `ICELL_AUTH_DNN`,
  `ICELL_TEST_K`, `ICELL_TEST_OPC`, `ICELL_TEST_SQN` (synthetic only)
- For `icell-ausf serve`: `ICELL_AUTH_PEER`, `ICELL_AUTH_BIND` (loopback)
  and `ICELL_AUTH_TOKEN_FILE`. Long-term subscriber keys are not required in
  the serving process or AMF environment.

For the Linux AMF integration executable set `ICELL_AUTH_ADDR` to the trusted
loopback AUSF address plus `ICELL_AUTH_TOKEN_FILE` matching that service.
The AMF then requires remote UDM DNN lookup and uses remote AKA; it never falls
back to the in-memory service on request failure. If no address is configured,
the original explicit synthetic integration-test fixture remains available.

## Validation and limits

`cargo test --offline -p icell-auth -p icell-amf-nas -p icell-amf` exercises
local AKA, AMF NAS and token validation. For opt-in DB testing only, create a
new temporary Unix-only PostgreSQL cluster under /tmp/icell-*, database
`icell_5g_auth_test`, and set `ICELL_5G_AUTH_TEST_DSN`; run:
`cargo test --offline -p icell-auth postgres_sbi_restart_and_scope -- --ignored`.
This test performs actual HTTP/2 challenge and confirmation, restarts the SBI
endpoint with a new database client while authentication is pending, ensures
the challenge persists, checks SQN progression and replay denial, and verifies
negative tenant, peer, serving network and bearer-token boundaries.

The combined SBI routes use Nausf/Nudm-oriented path names, but the payloads are
a compact internal JSON laboratory contract, not a complete TS 29.509 or
TS 29.503 OpenAPI implementation. A truly independent UDR↔UDM↔AUSF deployment,
NRF discovery, mTLS and NF OAuth, SUCI SIDF/ECIES,
subscriber profile management, encryption at rest/HSM, secure migration of
privacy-sensitive data, and production subscriber access remain out of scope.
This lab schema is separate from the EPS/IMS HSS schema; no shared real SIM
credential/SQN or cross-RAT provisioning is implied.

### Independent UERANSIM restart evidence

`crates/auth/run-ueransim-auth-restart.sh` reproduces the registration-only
integration using an existing offline Rust build image, UERANSIM 3.4.0 and
PostgreSQL 16. Docker service/runtime containers use network-none; PG is on a
distinct private Unix-socket volume with no TCP listeners. Real independent
gNB and UE processes exercise NGAP and 5G NAS, with AMF and AUSF separate
processes using authenticated HTTP/2. The synthetic subscription is provisioned
only once; no K/OPc/SQN environment remains in AMF or AUSF serving processes.
Between registrations all UE/RAN/AMF/AUSF processes terminate and PostgreSQL
restarts. Verified on 2026-12-31:

- Round 1 UE SQN `000000000020`, AKA/SMC, Registration Accept and protected
  Registration Complete success; database next SQN 33.
- Round 2 fresh UE SQN `000000000021` and the same successful protected
  registration after database and core process restart; next SQN 34.
- Both runs exited successfully, private PostgreSQL container, socket/data
  volumes and temporary files removed.

This validates independent synthetic UE registration with durable auth, not
real-world RF, production credential custody, or full 3GPP SBI compliance.


### Durable AUTS resynchronization

TS 33.102 section 6.3 (AUTS concealed SQN_MS and f1* MAC-S, all-zero AMF)
and TS 24.501 section 5.4.1.3.7 (5GMM cause #21) govern this bounded path.
References: https://www.etsi.org/deliver/etsi_ts/133100_133199/133102/18.00.00_60/ts_133102v180000p.pdf
and https://www.etsi.org/deliver/etsi_ts/124500_124599/124501/16.12.00_60/ts_124501v161200p.pdf .

The durable backend stores RAND and a one-resync-per-chain flag in migration
002. A scoped request supplies challenge ID, matching RAND and 14-byte AUTS.
After locking the subscriber and atomically consuming the challenge, the
backend verifies MAC-S in constant time before any SQN update. Correctly
scoped invalid, expired, mismatched RAND or disallowed retries consume the
old challenge without advancing SQN. Wrong tenant or peer cannot consume it.
SQN is never rewound: lab policy selects max(current next SQN, SQN_MS+32),
rejects a jump over 2^24 and fails closed on 48-bit exhaustion. The transaction
issues a fresh RAND and challenge ID, reserves that SQN and records a new
challenge. A second resynchronization in the same chain is refused. The AMF
forwards only well-formed NAS cause #21 plus AUTS through the trusted backend,
retains the original registration context and sends a new authentication
request only after verified resynchronization. Old RAND/RES*/AUTS cannot
authenticate the replacement. Older challenge records created before migration
002 cannot resynchronize; no subscriber or SQN records are reset.

The ignored PostgreSQL test additionally covers malformed MAC-S, old RAND,
wrong token/peer/tenant, exact SQN advancement, old challenge replay, low
SQN_MS no rewind, and retry rejection, including endpoint restart with an
outstanding RAND. The AKA unit test verifies AUTS against an independent
OpenSSL AES calculation for the TS 35.208 synthetic fixture. In-memory
fixture resynchronization remains intentionally disabled; durable service
is required. This is a bounded laboratory forward-only policy, not a
complete production SQN/IND management implementation.

Run `ICELL_AUTH_RESYNC_TEST=1 crates/auth/run-ueransim-auth-restart.sh` to
force initial SQN 1. Verified with independent UERANSIM 3.4.0 on 2026-12-31:
first UE received SQN 1, returned a synchronization failure/AUTS, then
received fresh SQN 32 and successfully completed AKA, NAS Security Mode and
protected Registration Complete (database next SQN 33). After terminating
all UE/RAN/core processes and restarting PostgreSQL, fresh independent UE
received SQN 33 and registered successfully; database next SQN 34. Both
runs exited 0; the PostgreSQL test container, socket/data volumes and
temporary credentials/files were removed.
