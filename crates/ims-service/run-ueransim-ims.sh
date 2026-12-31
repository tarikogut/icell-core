#!/bin/sh
# Independent UERANSIM UE TUN + AMF/SMF/UPF + IMS DN gateway and independent SIP UAs.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
fixture="$root/crates/amf-multi/fixtures"
uefixture="$root/crates/amf/fixtures"
image=${ICELL_UE_IMAGE:-hamza-ueransim:3.4.0}
: "${ICELL_IMS_BIN_DIR:?explicit Linux binary directory required from isolated Rust build}"
: "${ICELL_TEST_K:?synthetic test K required}"
: "${ICELL_TEST_OPC:?synthetic test OPc required}"
: "${ICELL_TEST_SQN:=32}"
for value in "$ICELL_TEST_K" "$ICELL_TEST_OPC"; do
  case "$value" in *[!0123456789abcdefABCDEF]*) exit 2;; esac
  [ "${#value}" = 32 ] || exit 2
done
export ICELL_TEST_K ICELL_TEST_OPC ICELL_TEST_SQN
for f in icell-upf icell-smf-service icell-amf-multi-remote icell-ims-access icell-ims-ua; do
  test -x "$ICELL_IMS_BIN_DIR/$f"
done
docker image inspect "$image" >/dev/null
tmp=$(mktemp -d "${TMPDIR:-/tmp}/icell-ims-ue.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
sed -e "s/__ICELL_TEST_K__/$ICELL_TEST_K/" -e "s/__ICELL_TEST_OPC__/$ICELL_TEST_OPC/" -e 's/apn: internet/apn: ims/' "$uefixture/ueransim-ue.template.yaml" > "$tmp/ue.yaml"
cp "$uefixture/ueransim-gnb.yaml" "$tmp/gnb.yaml"
for f in config upf subscribers smf; do cp "$fixture/$f.json" "$tmp/$f.json"; done
sed -e 's/"dnn": "internet"/"dnn": "ims"/' "$fixture/config.json" > "$tmp/config.json"
sed -e 's/"dnn": "internet"/"dnn": "ims"/' "$fixture/smf.json" > "$tmp/smf.json"
sed -e 's/"dn_ipv4": "192.0.2.5"/"dn_ipv4": "10.45.1.1"/' "$fixture/upf.json" > "$tmp/upf.json"
openssl rand -hex 32 > "$tmp/smf.token"
chmod 600 "$tmp/smf.token"
docker run --rm --network none --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$tmp:/test:ro" -v "$ICELL_IMS_BIN_DIR:/bin-test:ro" \
  -e ICELL_INTEGRATION_TEST=1 -e ICELL_MULTI_SUBSCRIBERS_FILE=/test/subscribers.json \
  -e ICELL_SMF_ADDR=127.0.0.1:7782 -e ICELL_SMF_TOKEN_FILE=/test/smf.token \
  -e ICELL_IMS_PCSCF_IPV4=10.45.1.1 -e ICELL_TEST_K -e ICELL_TEST_OPC -e ICELL_TEST_SQN \
  --entrypoint sh "$image" -c '
    /bin-test/icell-upf --config /test/upf.json >/tmp/upf.log 2>&1 & upf=$!
    /bin-test/icell-ims-access >/tmp/ims.log 2>&1 & ims=$!
    sleep 1
    /bin-test/icell-smf-service --config /test/smf.json >/tmp/smf.log 2>&1 & smf=$!
    sleep 1
    /bin-test/icell-amf-multi-remote --config /test/config.json >/tmp/amf.log 2>&1 & amf=$!
    sleep 1
    nr-gnb -c /test/gnb.yaml >/tmp/gnb.log 2>&1 & gnb=$!
    sleep 1
    nr-ue -n 2 -t 300 -r -c /test/ue.yaml >/tmp/ue.log 2>&1 & ue=$!
    trap "kill $amf $gnb $ue $upf $ims $smf 2>/dev/null || true" EXIT
    uarc=1
    for i in $(seq 1 30); do
      if grep -q "All 2 distinct UE sessions concurrently active" /tmp/amf.log &&
         ip link show uesimtun0 >/dev/null 2>&1 && ip link show uesimtun1 >/dev/null 2>&1; then
        ip -o -4 addr show dev uesimtun0
        ip -o -4 addr show dev uesimtun1
        # Use actual TUN ownership, per-source route to sole authorized private DN.
        for iface in uesimtun0 uesimtun1; do
          addr=$(ip -o -4 addr show dev "$iface" | awk "{print \$4}" | cut -d/ -f1)
          case "$addr" in 10.45.0.2) tab=102;; 10.45.0.3) tab=103;; *) exit 1;; esac
          ip route add 10.45.1.1/32 dev "$iface" table "$tab" || exit 1
          ip rule add from "$addr"/32 table "$tab" || exit 1
          ip route get 10.45.1.1 from "$addr" || exit 1
        done
        /bin-test/icell-ims-ua bob >/tmp/bob.log 2>&1 & bob=$!
        for j in $(seq 1 30); do
          grep -q "verified AUTN and SIP AKA REGISTER 200" /tmp/bob.log && break
          kill -0 "$bob" 2>/dev/null || break
          sleep 0.05
        done
        /bin-test/icell-ims-ua alice >/tmp/alice.log 2>&1 & alice=$!
        wait "$alice"; arc=$?; wait "$bob"; brc=$?
        [ "$arc" = 0 ] && [ "$brc" = 0 ] && uarc=0
        break
      fi
      kill -0 "$amf" 2>/dev/null || break
      sleep 0.2
    done
    wait "$amf"; rc=$?
    echo "IMS UAs exit: $uarc, multi-AMF exit: $rc"
    cat /tmp/amf.log /tmp/smf.log /tmp/gnb.log /tmp/ue.log /tmp/upf.log /tmp/ims.log
    cat /tmp/bob.log /tmp/alice.log 2>/dev/null || true
    grep -q "All 2 PFCP sessions deleted; association released" /tmp/amf.log || exit 1
    test "$uarc" = 0 && test "$rc" = 0
  '
