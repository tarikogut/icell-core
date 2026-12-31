# Security policy

## System and scope

iCell Core is an independent Rust mobile-core and IMS/BSS implementation under
development. The security boundary includes 4G/5G signaling and data-plane
parsers, auth and subscriber storage, policy/charging, SIP and messaging,
commercial administration, roaming/interconnect, configuration and deployment.
Current validated network profiles are isolated, use synthetic identities and
restricted static endpoints. They are **not approved for production**, public RF,
public Internet, live carrier connections or real subscriber credentials.
Loopback and container isolation reduce accidental exposure but are not
authentication. No source-level test or this document constitutes a security audit.

## Threat model and trust boundaries

| Boundary | Assets and abuse to prevent |
| --- | --- |
| UE/RAN to AMF/MME | Subscriber impersonation and replay, false attach/session, NAS counter/key misuse, unauthorized DNN/PLMN, unbounded radio-context allocation |
| NF/control plane (SBI, Diameter, PFCP, GTP-C) | Spoofed NF/peer, wrong app/realm, cross-session mutation, redirected traffic, SSRF, unauthorized quota or forwarding, stale transactions |
| N3/N9/S8 user data | TEID, QFI, peer address and inner UE-IP isolation, packet injection, use after session release, quota/policy bypass |
| HSS/UDR, PG stores | Credential/key/SQN custody, atomic one-use challenges, transaction replay, tenant leakage and cross-tenant subscriber mutation |
| IMS/SIP/RTP/SMPP/MSRP | Unauthorized caller or sender, stale registration/dialog, forged receipt, route manipulation, media injection, message/body exposure |
| BSS/MVNO/admin | Tenant/role separation, financial integrity, idempotent settlement, least privilege, supplier data exposure |
| Roaming and external interconnect | Agreement with exact tenant/PLMN/realm/service/direction, peer identity, certificate validation, no arbitrary packet-derived endpoints |
| Runtime/build/database | Secret leakage, dependency compromise, migration/data loss, excessive permissions, denial of service, unexpected listener exposure |

Inputs at each boundary are untrusted unless the transport or authenticated
adapter verifiably binds principal to policy. A string claiming an IMSI, NF,
tenant, sender, Calling Party, realm, remote route or service identity is not
proof of that identity. Local process compromise and malicious tenants remain
in the threat model; administrator privilege is not granted to regular users.

## Security invariants

- Reject malformed, oversized, ambiguous, duplicate, truncated, unsupported or
  inconsistent wire structures according to the profile. Do not panic on
  untrusted bytes; bound connection, frame, queue, context, retry and timeout
  limits. Rate limiting and saturation tests are still required at scale.
- Authenticate before mutation and enforce authorization at the backend, not
  GUI or a caller-supplied tenant field. Derived per-session identities and
  trusted peer identity must match the requested operation; fail closed.
- Reject replay/stale correlation, wrong direction, identity, realm, app,
  transaction, TEID, QFI, inner address or peer. Release invalidates authority.
- Never reuse an AKA challenge or regress SQN. Verify security-mode integrity
  and counters before accepting protected NAS. No silent downgrade to plaintext
  or alternate untrusted authentication. Key material must not be logged.
- Bind billing to verified usage and one ledger operation per accepted request;
  duplicates cannot produce a second charge. Do not invent usage, delivery or
  completed call status from a transport ACK. Preserve tenant isolation.
- Use parameterized database operations and atomic ownership checks. Runtime
  service roles must not own schemas or have broad DDL, superuser or unrelated
  tenant/table access. Migration authority is separate.
- Network peers, certificates, realm, IP/ports, routing and service grants must
  be explicitly configured. Never resolve or connect to arbitrary request
  destinations. Prefer verified mutual TLS for production NF/operator links;
  no permissive certificate validation, credentials over plaintext links or
  default secrets. Current local subsets without those features remain isolated.

## Deployment constraints and secrets

Use an isolated test network with no public listener/port publication, no real
carrier links, no live subscriber data and synthetic test PLMNs. Explicitly
review bind addresses, routing, Docker network, filesystem mounts, PG host and
role before startup; use separate disposable database for integration tests.
Do not run on public RF; authorized screened test environment is required even
for future device testing.

Credentials, private keys, K/OP/OPc, SQN-related secret material, database URLs
with passwords, SIP/SMPP secrets and bearer tokens must not enter source, Git,
logs, packet captures, example config, CI output or issue trackers. Configure
deployment-specific secrets from restricted secret files or an appropriate
secret manager; restrict permissions, separate services/tenants, rotate on
suspected exposure, verify certificate and key lifecycle. Synthetic fixtures
must remain clearly labeled. Logs should contain minimal transaction metadata,
not subscriber identifiers where unnecessary, message content, media, credentials,
auth vectors or financial secrets. Use retention and access policies.

Before any production pilot, require operator-approved identity and policy,
TLS/IPsec as applicable, network segmentation and egress deny, least-privilege
runtime/database accounts, database backup/restore and migration/rollback drills,
audited key custody/rotation, secure update/dependency and SBOM process, resource
limits and observability (without sensitive payloads), independent protocol and
negative-security interoperability, operational incident/response procedures,
and written approval of applicable privacy, telecom and regulatory requirements.

## Reporting and severity

Do not disclose exploitable details, keys, real subscriber data or packet captures
in public issues. Use a verified private maintainer contact if available; a
dedicated reporting channel must be designated by the maintainer before public
production deployment. Report a minimal reproduction using synthetic values,
affected component/version, preconditions, impact and evidence; avoid running
tests against external operators. Reachable unauthorized authentication,
cross-tenant access, unauthorized charging or forwarding, secret exposure,
integrity bypass and remotely triggerable service exhaustion are reportable.
Separate verified exploitability from suspected gaps and deployment assumptions.
No broad exclusions or accepted risks are asserted.

## Current assurance limits

Unit, deterministic malformed-input and isolated integration tests establish
only documented profiles. Full independent threat review, fuzzing with retained
corpus, dependency/secret scanning, production key handling, transport identity,
authorization across all NF interactions, distributed failover, resource abuse
and load testing, code review and operational security are open acceptance gates.
A passed local test does not establish resistance to all attackers.
