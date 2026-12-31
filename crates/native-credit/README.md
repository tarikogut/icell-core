# iCell native-credit integration

Trusted local orchestration connects the actual HTTP/2 PCF grant to an SMF
resource allocation, initial credit reservation, native UPF static rate/quota
limits and measured PFCP usage. This is dedicated one-session operation, with
a process-lifetime native meter; there is no runtime meter renewal or external
administration service. The shared byte rate conservatively follows the smaller
of directional AMBR values. Burst size is explicit local policy.

Tests run real loopback N4/N3 UDP exchanges, enforce exact QFI, rate and quota,
retire the PFCP session, read the native UPF meter, send the bounded standard
PFCP usage report and reconcile charging. The explicit PostgreSQL test uses a
private disposable database and verifies exact balance/debit, not a mock.

Not implemented: native dynamic per-flow QER/URR provisioning, AF media flow
selection on the native daemon, independent-direction GBR scheduling, meter
recovery across process restart, automatic repeated quota grants or native
standard URR generation. No external network, real subscriber, or carrier/RF
interoperability is claimed. See sibling `usage-charging` for retry/persistence
coverage of the charging bridge.
