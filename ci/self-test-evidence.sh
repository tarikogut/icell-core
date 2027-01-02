#!/usr/bin/env bash
# Unit-test the evidence gate itself. These stored fixtures are never treated
# as fresh runtime conformance evidence.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d "${TMPDIR:-/tmp}/icell-proof-gate.XXXXXX")
trap 'rm -rf "$work"' EXIT
fixture=crates/amf/fixtures/verified-ue-n4-data.log
ci/gate-evidence.sh 5g 0 "$fixture" >"$work/gate.txt"
if ci/gate-evidence.sh 5g 1 "$fixture" >"$work/fail.txt"; then echo "gate accepted failed runner"; exit 1; fi
grep -v 'Verified session-bound N3 ICMP echo reply sent' "$fixture" >"$work/missing.txt"
printf 'synthetic-secret-marker-not-for-artifact\n' >>"$work/missing.txt"
if ci/gate-evidence.sh 5g 0 "$work/missing.txt" >"$work/fail.txt"; then echo "gate accepted missing N3 proof"; exit 1; fi
if grep -q 'synthetic-secret-marker-not-for-artifact' "$work/fail.txt"; then echo "gate echoed raw evidence"; exit 1; fi
printf 'MME procedure: SetupComplete\nMME procedure: SecurityVerified\n' >"$work/lte.txt"
if ci/gate-evidence.sh lte 0 "$work/lte.txt" >"$work/fail.txt"; then echo "gate accepted incomplete LTE auth-only proof"; exit 1; fi
lte_fixture=crates/mme/fixtures/srsran-23.11-result.txt
ci/gate-evidence.sh lte 0 "$lte_fixture" >"$work/lte-pass.txt"
if ci/gate-evidence.sh lte 3 "$lte_fixture" >"$work/fail.txt"; then echo "gate accepted failed LTE runner"; exit 1; fi
grep -v 'Independent LTE Attach Complete and GTP-U data proved' "$lte_fixture" >"$work/lte-missing.txt"
if ci/gate-evidence.sh lte 0 "$work/lte-missing.txt" >"$work/fail.txt"; then echo "gate accepted missing LTE final proof"; exit 1; fi
echo "PASS evidence parser positive/negative/sanitization tests (not a fresh protocol run)"

ci/self-test-5gc-multi-evidence.sh
