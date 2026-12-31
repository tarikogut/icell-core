#!/bin/sh
# Independent two-UE registration, shared PFCP association, external data peer.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
fixture="$root/crates/amf-multi/fixtures"
uefixture="$root/crates/amf/fixtures"
image=${ICELL_UE_IMAGE:-hamza-ueransim:3.4.0}
: "${ICELL_TEST_K:?set public synthetic test K}"
: "${ICELL_TEST_OPC:?set public synthetic test OPc}"
: "${ICELL_TEST_SQN:=32}"
for value in "$ICELL_TEST_K" "$ICELL_TEST_OPC"; do
 case "$value" in *[!0123456789abcdefABCDEF]*) exit 2;; esac
 [ "${#value}" = 32 ] || exit 2
done
export ICELL_TEST_K ICELL_TEST_OPC ICELL_TEST_SQN
docker image inspect "$image" >/dev/null
tmp=$(mktemp -d "${TMPDIR:-/tmp}/icell-multi-ue.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
sed -e "s/__ICELL_TEST_K__/$ICELL_TEST_K/" -e "s/__ICELL_TEST_OPC__/$ICELL_TEST_OPC/" "$uefixture/ueransim-ue.template.yaml" > "$tmp/ue.yaml"
cp "$uefixture/ueransim-gnb.yaml" "$tmp/gnb.yaml"
cp "$fixture/config.json" "$tmp/config.json"
cp "$fixture/upf.json" "$tmp/upf.json"
cp "$fixture/dn.json" "$tmp/dn.json"
cp "$fixture/subscribers.json" "$tmp/subscribers.json"
mkdir "$tmp/target"
docker run --rm -v "$root:/src:ro" -v "$tmp/target:/target" -w /src \
  -e CARGO_TARGET_DIR=/target rust:1.95.0-bookworm cargo build --locked -j 2 -p icell-amf-multi -p icell-upf
docker run --rm --network none --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$tmp:/test:ro" -e ICELL_INTEGRATION_TEST=1 -e ICELL_MULTI_SUBSCRIBERS_FILE=/test/subscribers.json \
  -e ICELL_TEST_K -e ICELL_TEST_OPC -e ICELL_TEST_SQN --entrypoint sh "$image" -c '
    /test/target/debug/icell-upf --config /test/upf.json >/tmp/upf.log 2>&1 & upf=$!
    /test/target/debug/icell-dn-echo --config /test/dn.json >/tmp/dn.log 2>&1 & dn=$!
    sleep 1
    /test/target/debug/icell-amf-multi --config /test/config.json >/tmp/amf.log 2>&1 & amf=$!
    sleep 1
    nr-gnb -c /test/gnb.yaml >/tmp/gnb.log 2>&1 & gnb=$!
    sleep 1
    nr-ue -n 2 -t 300 -r -c /test/ue.yaml >/tmp/ue.log 2>&1 & ue=$!
    trap "kill $amf $gnb $ue $upf $dn 2>/dev/null || true" EXIT
    pingrc=1
    for i in $(seq 1 30); do
      if grep -q "All 2 distinct UE sessions concurrently active" /tmp/amf.log &&
        ip link show uesimtun0 >/dev/null 2>&1 && ip link show uesimtun1 >/dev/null 2>&1; then
        ip -o -4 addr show dev uesimtun0
        ip -o -4 addr show dev uesimtun1
        pingrc=0
        for iface in uesimtun0 uesimtun1; do
          ip route add 192.0.2.5/32 dev "$iface" || { pingrc=1; break; }
          ping -I "$iface" -c 1 -W 3 192.0.2.5 || pingrc=1
          ip route del 192.0.2.5/32 dev "$iface" || pingrc=1
        done
        break
      fi
      kill -0 "$amf" 2>/dev/null || break
      sleep 1
    done
    wait "$amf"; rc=$?
    echo "Both pings exit: $pingrc, multi-AMF exit: $rc"
    cat /tmp/amf.log
    cat /tmp/gnb.log
    cat /tmp/ue.log
    cat /tmp/upf.log
    cat /tmp/dn.log
    test "$(grep -c "Verified authorized external local data-network ICMP echo reply" /tmp/dn.log)" -ge 2 || exit 1
    grep -q "All 2 PFCP sessions deleted; association released" /tmp/amf.log || exit 1
    test "$pingrc" = 0 && test "$rc" = 0
  '
