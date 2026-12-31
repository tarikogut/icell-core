#!/bin/sh
# One synthetic UE registration/PDU/N3 transaction only; no host network access.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
fixture="$root/crates/amf/fixtures"
image=${ICELL_UE_IMAGE:-hamza-ueransim:3.4.0}
: "${ICELL_TEST_K:?set public synthetic test K (32 hex digits)}"
: "${ICELL_TEST_OPC:?set public synthetic test OPc (32 hex digits)}"
: "${ICELL_TEST_SQN:=32}"
for value in "$ICELL_TEST_K" "$ICELL_TEST_OPC"; do
  case "$value" in *[!0123456789abcdefABCDEF]*) echo "invalid synthetic credential" >&2; exit 2;; esac
  [ "${#value}" = 32 ] || { echo "invalid synthetic credential length" >&2; exit 2; }
done
export ICELL_TEST_K ICELL_TEST_OPC ICELL_TEST_SQN
docker image inspect "$image" >/dev/null
tmp=$(mktemp -d "${TMPDIR:-/tmp}/icell-ue-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
sed -e "s/__ICELL_TEST_K__/$ICELL_TEST_K/" -e "s/__ICELL_TEST_OPC__/$ICELL_TEST_OPC/" "$fixture/ueransim-ue.template.yaml" > "$tmp/ue.yaml"
cp "$fixture/ueransim-gnb.yaml" "$tmp/gnb.yaml"
cp "$fixture/integration-ue-data.json" "$tmp/config.json"
mkdir "$tmp/target"
# Build phase may fetch crates via the public registry; runtime has no network.
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_HOME=/tmp/icell-cargo -v "$root:/src:ro" -v "$tmp/target:/target" -w /src \
  -e CARGO_TARGET_DIR=/target rust:1.95.0-bookworm cargo build --locked -j 2 -p icell-amf
docker run --rm --network none --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$tmp:/test:ro" -e ICELL_INTEGRATION_TEST=1 \
  -e ICELL_TEST_K -e ICELL_TEST_OPC -e ICELL_TEST_SQN --entrypoint sh "$image" -c '
    /test/target/debug/icell-amf --config /test/config.json >/tmp/amf.log 2>&1 & amf=$!
    sleep 1
    nr-gnb -c /test/gnb.yaml >/tmp/gnb.log 2>&1 & gnb=$!
    sleep 1
    nr-ue -c /test/ue.yaml >/tmp/ue.log 2>&1 & ue=$!
    trap "kill $amf $gnb $ue 2>/dev/null || true" EXIT
    pingrc=1
    for i in $(seq 1 25); do
      if grep -qi "PDU Session establishment is successful" /tmp/ue.log && ip link show uesimtun0 >/dev/null 2>&1; then
        ip -o -4 addr show dev uesimtun0
        ping -I uesimtun0 -c 1 -W 3 10.45.0.1
        pingrc=$?
        break
      fi
      kill -0 "$amf" 2>/dev/null || break
      sleep 1
    done
    wait "$amf"; rc=$?
    echo "Ping exit: $pingrc, AMF exit: $rc"
    cat /tmp/amf.log
    cat /tmp/gnb.log
    cat /tmp/ue.log
    test "$pingrc" = 0 && test "$rc" = 0
  '
