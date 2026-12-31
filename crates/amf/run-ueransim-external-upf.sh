#!/bin/sh
# One synthetic UE with a separate UPF daemon and isolated data-network process.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
fixture="$root/crates/amf/fixtures"
image=${ICELL_UE_IMAGE:-hamza-ueransim:3.4.0}
: "${ICELL_TEST_K:?set public synthetic test K}"
: "${ICELL_TEST_OPC:?set public synthetic test OPc}"
: "${ICELL_TEST_SQN:=32}"
for value in "$ICELL_TEST_K" "$ICELL_TEST_OPC"; do
 case "$value" in *[!0123456789abcdefABCDEF]*) exit 2;; esac
 [ "${#value}" = 32 ] || exit 2
done
export ICELL_TEST_K ICELL_TEST_OPC ICELL_TEST_SQN
: "${ICELL_EXPECT_QUOTA_DROP:=0}"
export ICELL_EXPECT_QUOTA_DROP
docker image inspect "$image" >/dev/null
tmp=$(mktemp -d "${TMPDIR:-/tmp}/icell-ue-upf.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
sed -e "s/__ICELL_TEST_K__/$ICELL_TEST_K/" -e "s/__ICELL_TEST_OPC__/$ICELL_TEST_OPC/" "$fixture/ueransim-ue.template.yaml" > "$tmp/ue.yaml"
cp "$fixture/ueransim-gnb.yaml" "$tmp/gnb.yaml"
cp "$fixture/integration-ue-external-upf.json" "$tmp/config.json"
cp "${ICELL_UPF_CONFIG:-$fixture/independent-upf.json}" "$tmp/upf.json"
cp "$fixture/independent-dn.json" "$tmp/dn.json"
mkdir "$tmp/target"
docker run --rm -v "$root:/src:ro" -v "$tmp/target:/target" -w /src \
  -e CARGO_TARGET_DIR=/target rust:1.95.0-bookworm cargo build --locked -j 2 -p icell-amf -p icell-upf
docker run --rm --network none --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$tmp:/test:ro" -e ICELL_INTEGRATION_TEST=1 \
  -e ICELL_TEST_K -e ICELL_TEST_OPC -e ICELL_TEST_SQN -e ICELL_EXPECT_QUOTA_DROP --entrypoint sh "$image" -c '
    /test/target/debug/icell-upf --config /test/upf.json >/tmp/upf.log 2>&1 & upf=$!
    /test/target/debug/icell-dn-echo --config /test/dn.json >/tmp/dn.log 2>&1 & dn=$!
    sleep 1
    /test/target/debug/icell-amf --config /test/config.json >/tmp/amf.log 2>&1 & amf=$!
    sleep 1
    nr-gnb -c /test/gnb.yaml >/tmp/gnb.log 2>&1 & gnb=$!
    sleep 1
    nr-ue -c /test/ue.yaml >/tmp/ue.log 2>&1 & ue=$!
    trap "kill $amf $gnb $ue $upf $dn 2>/dev/null || true" EXIT
    pingrc=1
    for i in $(seq 1 25); do
      if grep -qi "PDU Session establishment is successful" /tmp/ue.log && ip link show uesimtun0 >/dev/null 2>&1; then
        ip -o -4 addr show dev uesimtun0
        # Route only the documentation/test destination in this disposable
        # network namespace. This is NOT the session gateway or an Internet route.
        ip route add 192.0.2.5/32 dev uesimtun0
        ping -I uesimtun0 -c 1 -W 3 192.0.2.5
        pingrc=$?
        if [ "$ICELL_EXPECT_QUOTA_DROP" = 1 ]; then
          ping -I uesimtun0 -c 1 -W 1 192.0.2.5
          drop_rc=$?
          echo "Second ping after exact local byte quota exit: $drop_rc (expected 1)"
          test "$drop_rc" = 1 || exit 1
          grep -q "UPF local usage: UL octets 84, DL octets 84, quota denied 1, rate denied 0" /tmp/upf.log || exit 1
        fi
        ip route del 192.0.2.5/32 dev uesimtun0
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
    cat /tmp/upf.log
    cat /tmp/dn.log
    grep -q "Verified authorized external local data-network ICMP echo reply" /tmp/dn.log || exit 1
    grep -q "Independent N4 PFCP Session Deletion and Association Release accepted" /tmp/amf.log || exit 1
    test "$pingrc" = 0 && test "$rc" = 0
  '
