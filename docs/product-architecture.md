# iCell Core product architecture and release gates

## Product objective

Independent Rust mobile operator/MVNO network software, with React BSS/OSS
management interface and PostgreSQL persistence. The product target is
installable, multi-tenant, carrier-interoperable 4G EPC, 5G SA, IMS,
interconnection, SMS/RCS and independent charging/BSS, not a vendor clone
or a collection of permanent demos. Test and integration profiles are
deliberately isolated; production claims require independent evidence.

## Service architecture

- Access and mobility: SCTP/NGAP and S1AP, AMF and MME, authentication,
  mobility context, paging, roaming coordination and release.
- User and control plane: SMF/UPF over N11/N4/N3/N9; EPC SGW/PGW over
  S11/S5/S8, GTP control and user transports. Configured addresses and
  authorized TEID/QFI/PDR/FAR ownership. No forwarding before both control
  plane and installed rules are confirmed.
- Subscriber systems: PostgreSQL UDM/UDR, AUSF/HSS, AKA, SIM identities,
  APN/DNN, per-tenant authorization and secure credential storage.
- Interconnect: explicit partner PLMN/realm policy; Diameter routing/TLS;
  N32-c and TLS N32-f; SEPP certificate/PLMN verification, PRINS if required;
  inter-SMF N16; home-routed S8/N9 and LBO, roaming settlement.
- IMS/voice/SMS: P/I/S-CSCF, IMS AKA, P-CSCF discovery, SIP/RTP, policy and
  media QoS, SMSF/SMSC/SS7 and RCS; external authorized codec licensing.
- Commercial: independently developed BSS/OCS/CHF, MVNO/retail/wholesale
  party and account hierarchy, SIM/MSISDN inventory, service orders, rate
  decks, CDR mediation, invoice and settlement, RBAC/call center/tenant scope.
- Operations: typed configuration, migration/version control, least
  privilege, service health/readiness, structured redacted logs/metrics,
  peer trust and TLS, deployment, backup/restore, HA and scale.

Separate `iCell Management` API and CLI use authenticated local REST, conditional config writes and validated hot reload; core and management are independently versioned.

## Current release gate matrix

| Gate | Current evidence | Mandatory before claiming production |
| --- | --- | --- |
| Install and lifecycle | Multi-service runtime with persistent PostgreSQL, readiness, SIGTERM, Docker packaging | Repeatable multi-host release, authenticated transport, independent readiness for all required NFs, resource/performance measurements |
| 5G registration | Independent two-UE UERANSIM in separate AMF/SMF/UPF processes, authorized DN forwarding, PFCP cleanup and stale state rejection; PostgreSQL AUTH/AUTS restart | Production persistent multi-gNB, standard distributed SBI, HA and mobility |
| 4G EPC | Independent srsRAN4G 23.11 software eNB/UE attach, validated AKA, NAS, E-RAB, real S11/S8 GTPv2-C and 2/2 GTP-U gateway ping and teardown | Real RF/authorized carrier, multi-UE mobility, native IMS, general user plane and failover |
| Charging and MVNO | Transactional PostgreSQL balance and subscriber/tenant isolation, Gy/Ro/CHF, configured supervised runtime | Full authenticated admin/BSS API, durable multi-service/NF state and audit, PFCP usage reporting, billing/reconciliation, production data/key handling |
| Home-routed roaming | Partner policy, DRA→HSS, secure N32-C/TLS forwarding, N16 and configured S8/N9 control/data integration | Independent visited/home EPC/5GC instances, authenticated real network links, complete PRINS where applicable, actual UE attach/data, billing and failure/recovery |
| IMS | Two SIP UAs, HSS AKA, collocated P/I/S-CSCF, SIP dialog and bidirectional RTP over loopback; SMPP and MSRP/CPIM | Independent two-UE VoLTE/VoNR, real bearer QoS, SMSF/SS7 and full RCS |
| Security/HA | Explicit isolated trust boundaries, bounded parsers, checked DB transactions, ephemeral test credentials | Production TLS/cert and NF auth, durable HSS key management/HSM, threat review/fuzz/DoS, privilege and tenant isolation audit, backups, failover and load tests |

Current product code must not claim full 3GPP conformance or expose network
listeners to an operator until the corresponding gate is met. The integration
network stays private on purpose; an explicit production profile is a later
deliverable backed by security and interoperability verification, not a
boolean that disables protections.
