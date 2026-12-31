#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
work=$(mktemp -d "${TMPDIR:-/tmp}/icell-workspace.XXXXXX")
trap 'rm -rf "$work"' EXIT
rustc --version
cargo --version
set +e
cargo test --locked --workspace >"$work/tests.log" 2>&1
rc=$?
set -e
grep -E '^test result: (ok|FAILED)\. [0-9]+ passed; [0-9]+ failed; [0-9]+ ignored; [0-9]+ measured; [0-9]+ filtered out;' "$work/tests.log" || true
echo "Native workspace exit: $rc"
exit "$rc"
