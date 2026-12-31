# iCell MME

Linux-only S1AP SCTP PPID 18 endpoint and platform-independent MME message
driver, one explicitly permitted macro eNB and synthetic IMSI on MCC 001/999.
S1 Setup, Initial UE Message, live AKA challenge with fresh CSPRNG RAND and
monotonic per-process SQN, constant-time RES, EEA2/EIA2 Security Mode Command
and authenticated protected complete. No credentials in profile or logs.
The explicit local operator supplies K, OPc, SQN; restart-safe SQN persistence
and actual HSS S6a vector acquisition are future work. No Attach Accept,
E-RAB or LTE user-plane attachment yet.

Use explicit disposable Linux namespace and supplied synthetic configuration:
- ICELL_CONFIG points at a configuration containing planned.mme_s1ap loopback
  address, MCC/MNC/TAC and synthetic IMSI.
- ICELL_LTE_ENB_ID decimal macro eNB ID (20 bits).
- ICELL_LTE_MME_GROUP_ID and ICELL_LTE_MME_CODE decimal GUMMEI values.
- ICELL_TEST_K and ICELL_TEST_OPC 32 hex characters; ICELL_TEST_SQN decimal
  initial 48-bit sequence, never real IMSI/keys. No implicit credentials.
- Run cargo run -p icell-mme in the isolated Linux namespace. No public ports,
  RF device, or real operational peer. This endpoint exits after one verified
  SMC; it does not emit a fabricated attach acceptance.

Native unit test exercises actual S1AP and independent synthetic UE Milenage.
Linux test additionally uses real SCTP loopback association.
