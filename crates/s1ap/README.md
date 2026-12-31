# icell-s1ap

Original typed S1AP aligned PER root subset: S1 Setup Request/Response (one
macro eNB, PLMN, TAC, GUMMEI), Initial UE Message, Uplink NAS Transport,
Downlink NAS Transport. Bounds, exact canonical root encodings, mandatory IE
criticalities, duplicate and unknown reject-critical IEs; ignorable optional
IEs are not interpreted. Uses this project's RAN envelope and identity codec.
Independent asn1tools 0.167.0 fixtures with nontrivial LTE IDs generated from
the scoped root ASN.1 projection in fixtures/root.asn (not full ASN.1 schema).
Primary source: TS 36.413 v12.7.0 §8.6, §8.7, §9.1.7, §9.1.8 and §9.3
https://www.etsi.org/deliver/etsi_ts/136400_136499/136413/12.07.00_60/ts_136413v120700p.pdf

The auth module binds one trusted fresh HSS EPS vector to the decoded synthetic
15-digit IMSI, MME/eNB UE IDs and static location. It verifies RES in constant
time, emits protected EPS SMC using existing real EEA2/EIA2 crypto, and accepts
only verified Security Mode Complete. It advances existing MME state to
Subscription, not Attach Complete. Tests use independent synthetic UE Milenage
and EPS security role; no RF or real subscriber data.

Not yet full LTE attach: optional attach IEs, UE capability mappings beyond
two bytes, identity/AUTS retries, S6a vector acquisition from a live peer,
S11 bearer lifecycle, Initial Context Setup and Attach Accept/Complete,
E-RAB establishment, SCTP runtime integration, SGW/PGW route and user plane
remain separate gates. No claim of independent eNB/UE interoperation.
