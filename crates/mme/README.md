# iCell MME

Linux-only S1AP SCTP PPID 18 endpoint and platform-independent MME message
driver, one explicitly permitted macro eNB and synthetic IMSI on MCC 001/999.
S1 Setup, Initial UE Message, live AKA challenge with fresh CSPRNG RAND and
monotonic per-process SQN, constant-time RES, EEA2/EIA2 Security Mode Command
and authenticated protected complete. No credentials in profile or logs.
The explicit local operator supplies K, OPc, SQN; Default authentication-only mode stops after the verified Security Mode Complete.
The explicit full-bearer mode below additionally verifies attach, E-RAB and
IPv4 data. Restart-safe SQN persistence and live operational subscriber
provisioning are outside this bounded synthetic configuration.

Use explicit disposable Linux namespace and supplied synthetic configuration:
- ICELL_CONFIG points at a configuration containing planned.mme_s1ap loopback
  address, MCC/MNC/TAC and synthetic IMSI.
- ICELL_LTE_ENB_ID decimal macro eNB ID (20 bits).
- ICELL_LTE_MME_GROUP_ID and ICELL_LTE_MME_CODE decimal GUMMEI values.
- ICELL_TEST_K and ICELL_TEST_OPC 32 hex characters; ICELL_TEST_SQN decimal
  initial 48-bit sequence, never real IMSI/keys. No implicit credentials.
- Run cargo run -p icell-mme in the isolated Linux namespace. No public ports,
  RF device, or real operational peer. The authentication-only default exits after one verified
  SMC; enable the full-bearer mode explicitly for Attach Accept and data.

Native unit test exercises actual S1AP and independent synthetic UE Milenage.
Linux test additionally uses real SCTP loopback association.

## Explicit full LTE bearer mode

Set ICELL_LTE_FULL_ATTACH=1 and ICELL_LTE_ENB_GTPU=<authorized loopback eNB
IPv4:port>; ICELL_LTE_DATA_SECONDS limits the active window (default 10,
maximum 30). This starts an isolated one-subscriber SGW and PGW with actual
UDP S11/S8-C sockets, typed S1AP Initial Context Setup, protected Attach Accept
and ESM Information Request when flagged. MME requires both matching accepted
E-RAB response and protected Attach Complete before S11 Modify Bearer and
reports attached only after the accepted response. Active S1-U/S8-U tunnel
relays validated IPv4 ICMP echo solely to the configured PDN gateway and
returns the correlated reply. End-of-test authorized release requires S11/S8
Delete Session. No arbitrary external forwarding, real carrier peer or
full mobility support. Synthetic subscription and static address pool are
explicit configuration, not HSS-backed provisioning in this mode.

## Independent software UE interoperability

Official srsRAN 4G release_23_11, source commit
`eea87b1d893ae58e0b08bc381730c502024ae71f`, ARM64, independent srsENB
and srsUE communicate using only ZMQ and SCTP/GTP loopback inside a disposable
Docker `--network none` namespace. No RF hardware, published ports, carrier
SIMs, or external traffic. Explicit Linux MME binary and local image required:

```sh
ICELL_MME_LINUX_BINARY=/absolute/path/to/linux/icell-mme \
ICELL_FFTW_ESTIMATE=1 crates/mme/fixtures/run-srsran-full.sh
```

The optional FFTW interposer changes only planning effort to FFTW_ESTIMATE;
it does not alter LTE protocol processing, authentication, RF sample data,
transform dimensions or output. In the constrained ARM64 container it avoided
an extended FFTW_MEASURE planning stall. Without the opt-in the stock planner
is untouched. Synthetic SIM keys are generated afresh within the disposable
container; the runner does not persist or print them. Do not publish optional
diagnostic logs or packet captures.

The 2026-12-31 run recorded in [the result file](fixtures/srsran-23.11-result.txt)
proved actual independent EPS AKA, protected NAS, E-RAB establishment, one IPv4
default bearer, two real UE TUN ICMP round trips over S1-U and S8-U, and a
controlled S11/S8 session teardown. This does not establish general Internet
egress, UE-initiated detach, mobility, multi-subscriber or commercial readiness.
