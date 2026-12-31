# Core CI and conformance acceptance

Core conformance runs a native Linux/macOS workspace matrix, all opted-in
PostgreSQL tests in a freshly initialized, Unix-socket-only, throwaway
cluster, a pinned independent UERANSIM UE/gNB, and a separate pinned
srsRAN 4G ZMQ-only eNB/UE gate. The workspace matrix is not a proof of
independent UE compatibility; Linux-only SCTP tests do not apply on macOS.

Local commands (from the repository root):
- ci/run-workspace.sh
- PG_BINDIR=/absolute/path/to/postgres/bin ci/run-postgres.sh
- ci/run-independent.sh 5g (Linux Docker with SCTP, TUN)
- ci/run-independent.sh lte (Linux Docker with SCTP and TUN; ZMQ only)
- PG_BINDIR=/absolute/path/to/postgres/bin ci/run-recovery.sh

The PostgreSQL script ignores ambient PG connection settings, creates eleven
named separate databases plus the disposable cluster's otherwise unused
postgres database for the IMS test, runs all ignored tests, verifies expected
test names and stops/removes the cluster on exit. Never point these tests at
existing application data.

The independent source revisions are UERANSIM
e22e057c6c460ccc5df0d8604b53f1e2dc0890c2 and srsRAN 4G
eea87b1d893ae58e0b08bc381730c502024ae71f. Dockerfiles verify exact
checked-out commits. Source build downloads public dependencies; runtime
has no external networking and no actual radio hardware. Base OS/package
tags and stable Rust can move: CI records the toolchain version, and full
bit-reproducible production image digests are not claimed.

Independent 5G requires NG setup, protected registration, initial context,
PDU establishment, N4 establishment/modification/deletion, actual N3 ICMP
reply and independent tun ping exit 0. A unit test fixture or prior log is not
accepted as a fresh run. LTE deliberately fails red if it stops at S1 setup or security verification.
The actual independent LTE runner now passed locally and CI invokes the
full runner with FFTW_ESTIMATE, protected Attach Complete, actual TUN ping,
S11/S8 teardown and exact final proof marker. Auth-only remains red.
The historical log validates the evidence parser only; fresh CI still required.

Only sanitized fixed markers, exit statuses and cargo test counters are
uploaded. Runtime/build/SQL logs stay in per-run private temporary storage
and are removed by traps. Synthetic credentials are fresh for the 5G run,
never logged or stored in artifacts. No packet captures, subscriber records,
credential files, databases, Docker logs or raw traces are uploaded.

Issue #19 closure evidence checklist:
1. Current commit passes Linux/macOS workspace matrix using Cargo.lock.
2. All opt-in PostgreSQL integrations (including BSS/SMSC/RCS) execute on a fresh socket-only cluster; separate recovery gate verifies rollback, backup/restore, outage and explicit restart.
3. Fresh pinned independent 5G run reaches every required N4/N3/UE marker.
4. Fresh pinned independent LTE run reaches full attach and user-plane proof;
   partial S1 setup, AKA-only and infrastructure failure remain visible red.
5. Inspect artifact summaries and workflow commit provenance; do not close
   the issue based solely on committed source or previously captured logs.

This gate is deliberately conservative and must not advertise production
operator interoperability, roaming settlement or real RF. It does not
authorize opening external sockets or using real subscriber credentials.
