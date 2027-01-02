#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
work=$(mktemp -d "${TMPDIR:-/tmp}/icell-eight-proof.XXXXXX"); trap 'rm -rf "$work"' EXIT
{
echo 'ICELL_5GC_ISOLATED_START=1'
echo 'ICELL_5GC_DISTINCT_TUNS=8'
for i in 0 1 2 3 4 5 6 7; do echo "ICELL_5GC_TUN_DATA_OK=$i"; echo '1 packets transmitted, 1 received, 0% packet loss'; done
printf '%s\n' 'ICELL_5GC_ROUTE_CLEAN=1' 'Eight pings exit: 0, multi-AMF exit: 0' 'ICELL_5GC_ROLES_ALIVE=1' '@@ICELL_5GC_amf@@' 'AMF status Setup UE None; registered 0 active 0'
for id in 1 2 3 4 5 6 7 8; do
 for phase in AuthenticationRequested SecurityModeRequested InitialContextRequested ContextEstablished Registered SessionSetupRequested; do echo "AMF status $phase UE Some($id); registered 0 active 0"; done
 echo "AMF status SessionActive UE Some($id); registered $id active $id"
done
printf '%s\n' 'ICELL_5GC_EIGHT_CONFIRMED_OWNERS=8' 'All 8 distinct UE sessions concurrently active' 'All 8 PFCP sessions deleted; association released' '@@ICELL_5GC_smf@@'
for n in 1 2 3 4 5 6 7 8; do echo "SMF response \"prepared\"; sessions pending/active $n"; done
for n in 7 6 5 4 3 2 1 0; do echo "SMF response \"accepted\"; sessions pending/active $n"; done
printf '%s\n' '@@ICELL_5GC_gnb@@' 'NG Setup procedure is successful' '@@ICELL_5GC_ue@@'
for n in 1 2 3 4 5 6 7 8; do echo 'PDU Session establishment is successful PSI[1]'; done
echo '@@ICELL_5GC_upf@@'
for n in 8 7 6 5 4 3 2 1 0; do echo "UPF counters: N4 accepted 40, N4 rejected 0, active PFCP sessions $n, N3 uplink 8, N3 downlink 8, data rejected 0"; done
echo '@@ICELL_5GC_dn@@'
for n in 1 2 3 4 5 6 7 8; do echo 'Verified authorized external local data-network ICMP echo reply'; done
echo '@@ICELL_5GC_END@@'
} > "$work/positive"
ci/gate-5gc-eight.sh 0 "$work/positive" > "$work/result"
negative(){ if ci/gate-5gc-eight.sh 0 "$work/negative" > "$work/fail"; then echo "FAIL accepted $1"; exit 1; fi; }
for marker in 'ICELL_5GC_EIGHT_CONFIRMED_OWNERS=8' 'ICELL_5GC_TUN_DATA_OK=7' 'active PFCP sessions 3' 'sessions pending/active 2' 'All 8 PFCP sessions deleted'; do grep -v "$marker" "$work/positive" > "$work/negative"; negative "missing $marker"; done
sed 's/SessionActive UE Some(8)/SessionActive UE Some(7)/' "$work/positive" > "$work/negative"; negative duplicate-UE
sed 's/N3 downlink 8/N3 downlink 7/' "$work/positive" > "$work/negative"; negative missing-data
sed 's/N4 rejected 0/N4 rejected 1/' "$work/positive" > "$work/negative"; negative reject
if ci/gate-5gc-eight.sh 1 "$work/positive" > "$work/fail"; then exit 1; fi
echo 'PASS eight-UE parser synthetic positive + 9 negative tests (parser-only)'
