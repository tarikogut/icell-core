# Bounded 5GS mobility / paging control plane

Independent transport-independent subset of TS 23.502 registration/service
request/AN release, TS 38.413 logical connection release and paging, and
TS 24.501 initial NAS security and mobility registration. Not a complete AMF.

## Trust and state

- trusted_association(areas) is called only after allowlisted transport and
  validated NG setup. Fresh internal association epoch; exact RAN ID, AMF ID
  and stream must match. add_authenticated accepts trusted verified synthetic
  SUPI, assigned GUTI, native ngKSI, authorized TAI list, active NAS security
  context with existing counters, and existing PDU Session IDs.
- begin_release immediately closes local forwarding admission. Adapter must
  suspend actual UPF/N3 state before suspended, then send UE Context Release
  Command and accept matching Complete. The UE becomes CM-IDLE; NAS/session
  metadata persist.
- page is a trusted SMF downlink notification for an owned session. Sends
  only 5G-S-TMSI and TAI to covered associations, two attempts per cycle.
- resume accepts type-1 NAS with mandatory cleartext Service Request
  (signalling/data/MT, native ngKSI, 5G-S-TMSI) or mobility/periodic
  Registration Request (native ngKSI, full assigned GUTI). Clear identity
  only indexes the record. NAS verifies actual NIA2, strict next COUNT and
  uplink role; malformed, replayed or forged packets cannot reopen data.
  Plain NAS and arbitrary type-1 messages are rejected. MT service requires
  outstanding paging; service requests require same TAI. Mobility update
  permits another authorized TAI.
- Rebinding allocates a fresh AMF NGAP ID and removes old lookup key;
  retains NAS keys and COUNT. Data remains gated until trusted adapter
  validates rebuilt transport resources via restored, then ciphered Service
  Accept is produced. Mobility update never restores N3 implicitly:
  protect_mobility_accept checks actual RegistrationAccept encoding and
  assigned GUTI/TAI. Protected Registration Complete leads to logical
  release; authenticated premature Complete consumes COUNT and cannot replay.
- Timeout/correlation gates reject stale events. Lost association or expired
  transition quarantines context and emits backend cleanup; cleaned removes
  context after trusted cleanup confirmation and requires fresh authentication.

64 registered contexts, 16 peers, 16 TAI per authorization, 15 distinct
session IDs, monotonic in-process association, transaction and AMF identifiers.
This API is for trusted single-process adapters; no network exposure. Actual
transport/UPF adapters must consume actions and own resource state. A local
state check alone is not evidence that remote resources were suspended.

## Validation

    cargo test --offline -p icell-ue-mobility -p icell-nas-security

Tests use synthetic UE/AMF keys and real NAS MAC, cipher and COUNT. Cover
owned-session scoped paging, TMSI and TAI/association correlation, release
before suspension denial, forged MAC, replay, stale AMF ID, wrong stream,
foreign tracking area, MT without page, early mobility complete, duplicate
accept, retry/timeout bounds and association epoch loss.

## Explicit gaps

No wire NGAP Paging/Context Release APER, independent gNB procedure or AMF
runtime integration claimed. Optional Service Request and Registration
Request IEs (including ciphered NAS Message Container), RRC-INACTIVE,
cross-AMF transfer, N2/Xn handover, inter-RAT, GUTI reallocation, persistent
contexts, network-triggered UE deregistration, full QoS/PDU Session status
reconciliation and actual UPF resource confirmation remain unimplemented.
This state machine is a component for later wire adapters, not evidence of
a complete #6 mobility checklist.

Primary references:
- https://www.etsi.org/deliver/etsi_ts/123500_123599/123502/17.07.00_60/ts_123502v170700p.pdf
- https://www.etsi.org/deliver/etsi_ts/138400_138499/138413/18.10.00_60/ts_138413v181000p.pdf
- https://www.etsi.org/deliver/etsi_ts/124500_124599/124501/15.02.01_60/ts_124501v150201p.pdf
