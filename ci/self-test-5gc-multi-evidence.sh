#!/usr/bin/env bash
# Parser regression only; no fresh protocol execution or conformance claim.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
work=$(mktemp -d "${TMPDIR:-/tmp}/icell-multi-proof.XXXXXX"); trap 'rm -rf "$work"' EXIT
archive=crates/amf-multi/fixtures/verified-independent-smf-two-ue.log
# Archived synthetic role lines with fabricated *runner marker section* ONLY
# to test the parser. This fixture is never used as a live result.
{ printf '%s\n' 'ICELL_5GC_ISOLATED_START=1' 'ICELL_5GC_DISTINCT_TUNS=2' 'ICELL_5GC_TUN_DATA_OK=0' 'ICELL_5GC_TUN_DATA_OK=1' 'ICELL_5GC_ROUTE_CLEAN=1' 'ICELL_5GC_ROLES_ALIVE=1';grep -F '1 packets transmitted, 1 received, 0% packet loss' "$archive";grep -F 'Both pings exit: 0, multi-AMF exit: 0' "$archive";echo '@@ICELL_5GC_amf@@';grep -E '^AMF status |^All 2 ' "$archive";echo '@@ICELL_5GC_smf@@';grep -E '^SMF response ' "$archive";echo '@@ICELL_5GC_gnb@@';grep -F 'NG Setup procedure is successful' "$archive";echo '@@ICELL_5GC_ue@@';grep -F 'PDU Session establishment is successful PSI[1]' "$archive";echo '@@ICELL_5GC_upf@@';grep -E '^UPF counters:' "$archive";echo '@@ICELL_5GC_dn@@';grep -F 'Verified authorized external local data-network ICMP echo reply' "$archive";echo '@@ICELL_5GC_END@@'; } > "$work/positive"
ci/gate-5gc-multi.sh 0 "$work/positive" > "$work/positive-result"
if ci/gate-5gc-multi.sh 1 "$work/positive" > "$work/fail"; then echo 'FAIL gate accepted nonzero runner'; exit 1; fi
negative(){ local label=$1; if ci/gate-5gc-multi.sh 0 "$work/negative" > "$work/fail"; then echo "FAIL gate accepted $label"; exit 1; fi; if grep -Fq 'raw-private-marker' "$work/fail"; then echo 'FAIL raw evidence leaked'; exit 1; fi; }
grep -v 'ICELL_5GC_TUN_DATA_OK=1' "$work/positive" > "$work/negative";negative missing-UE1-data
sed 's/SessionActive UE Some(2)/SessionActive UE Some(1)/' "$work/positive" > "$work/negative";negative duplicate-owner
sed 's/N4 rejected 0/N4 rejected 1/' "$work/positive" > "$work/negative";negative N4-reject
sed 's/N3 downlink 2/N3 downlink 1/' "$work/positive" > "$work/negative";negative missing-downlink
sed 's/active PFCP sessions 0, N3 uplink 2/active PFCP sessions 1, N3 uplink 2/' "$work/positive" > "$work/negative";negative nonzero-terminal-PFCP
grep -v 'All 2 PFCP sessions deleted; association released' "$work/positive" > "$work/negative";negative missing-release
sed 's/@@ICELL_5GC_smf@@/@@ICELL_5GC_amf@@/' "$work/positive" > "$work/negative";negative section-confusion
sed '/@@ICELL_5GC_dn@@/a\
raw-private-marker' "$work/positive" | grep -v 'Verified authorized external local data-network ICMP echo reply' > "$work/negative";negative missing-DN
printf 'PASS 5GC multi-UE evidence parser positive and 9 negative/sanitization tests (not fresh protocol evidence)\n'
