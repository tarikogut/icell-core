#!/bin/sh
# Independent UE + gNB + AMF/AUSF, with durable PostgreSQL between two attaches.
# Requires already built local UERANSIM and cached Rust dependency image.
# All runtime namespaces are network-none; no host port or live RF.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
builder=${ICELL_AUTH_BUILD_IMAGE:-icell-core:tests}
ueimage=${ICELL_UE_IMAGE:-hamza-ueransim:3.4.0}
pgimage=${ICELL_PG_IMAGE:-postgres:16-bookworm}
for image in "$builder" "$ueimage" "$pgimage"; do docker image inspect "$image" >/dev/null; done
tmp=$(mktemp -d "${TMPDIR:-/tmp}/icell-auth-restart.XXXXXX")
tag="icell-auth-restart-$(basename "$tmp" | sed 's/.*\.//')"
pg="$tag-pg";sock="$tag-socket";data="$tag-data"
cleanup(){
 docker rm -f "$pg" >/dev/null 2>&1 || true
 docker volume rm "$sock" "$data" >/dev/null 2>&1 || true
 rm -rf "$tmp"
 echo "Private test Docker PG, socket/data volumes and files removed"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
# Reuse cached build artifacts only inside disposable image; no repo writes.
docker run --rm --network none -v "$root:/src:ro" -v "$tmp:/out" -w /src \
 -e CARGO_TARGET_DIR=/source/target "$builder" sh -ec '
 cargo build --offline --locked -j 2 -p icell-amf -p icell-auth --bins
 cp /source/target/debug/icell-amf /source/target/debug/icell-ausf /out/'
docker volume create "$sock" >/dev/null
docker volume create "$data" >/dev/null
docker run -d --name "$pg" --network none -v "$sock:/var/run/postgresql" \
 -v "$data:/var/lib/postgresql/data" -e POSTGRES_HOST_AUTH_METHOD=trust \
 -e POSTGRES_DB=icell_auth_test "$pgimage" -c "listen_addresses=" >/dev/null
ready(){
 for i in $(seq 1 30); do
  if docker exec "$pg" pg_isready -h /var/run/postgresql -U postgres -d icell_auth_test >/dev/null 2>&1; then
   sleep 1
   return
  fi
  sleep 1
 done
 return 1
}
ready
openssl rand -hex 32 > "$tmp/auth.token"
# Public synthetic test keys, not actual subscriber credentials.
key=11111111111111111111111111111111
opc=22222222222222222222222222222222
# Start below the UERANSIM SQN window to force genuine AUTS when requested.
initial_sqn=32
if [ "${ICELL_AUTH_RESYNC_TEST:-0}" = 1 ]; then initial_sqn=1; fi
sed -e "s/__ICELL_TEST_K__/$key/" -e "s/__ICELL_TEST_OPC__/$opc/" crates/amf/fixtures/ueransim-ue.template.yaml > "$tmp/ue.yaml"
cp crates/amf/fixtures/ueransim-gnb.yaml "$tmp/gnb.yaml"
python3 - "$tmp" <<'PY'
import json,sys
p=json.load(open("crates/amf/fixtures/integration-ue-data.json"))
for k in ["upf_gtpu","upf_pfcp","smf_pfcp","upf_dn_adapter"]:p["planned"].pop(k,None)
json.dump(p,open(sys.argv[1]+"/config.json","w"))
PY
run_round(){
 docker run --rm --network none --cap-add NET_ADMIN --device /dev/net/tun -v "$tmp:/test:ro" -v "$sock:/var/run/postgresql" \
 -e ICELL_INTEGRATION_TEST=1 -e 'ICELL_5G_AUTH_PG_DSN=host=/var/run/postgresql user=postgres dbname=icell_auth_test' \
 -e ICELL_AUTH_TENANT=lab-a -e ICELL_AUTH_PEER=amf-a -e ICELL_AUTH_SNN=5G:mnc070.mcc999.3gppnetwork.org \
 -e ICELL_AUTH_BIND=127.0.0.1:7784 -e ICELL_AUTH_ADDR=127.0.0.1:7784 -e ICELL_AUTH_TOKEN_FILE=/test/auth.token \
 -e ICELL_AUTH_IMSI=999701234567890 -e ICELL_AUTH_DNN=internet \
 -e FIRST="$1" -e ICELL_TEST_K="$key" -e ICELL_TEST_OPC="$opc" -e ICELL_TEST_SQN="$initial_sqn" -e ICELL_AUTH_RESYNC_TEST="${ICELL_AUTH_RESYNC_TEST:-0}" \
 --entrypoint sh "$ueimage" -ec '
 if [ "$FIRST" = 1 ]; then /test/icell-ausf provision; fi
 unset ICELL_TEST_K ICELL_TEST_OPC ICELL_TEST_SQN
 /test/icell-ausf serve >/tmp/ausf.log 2>&1 & ausf=$!
 trap "kill $ausf ${amf:-} ${gnb:-} ${ue:-} 2>/dev/null || true" EXIT
 sleep 1
 kill -0 "$ausf" || { cat /tmp/ausf.log;exit 1; }
 /test/icell-amf --config /test/config.json >/tmp/amf.log 2>&1 & amf=$!
 sleep 1
 nr-gnb -c /test/gnb.yaml >/tmp/gnb.log 2>&1 & gnb=$!
 sleep 1
 nr-ue -c /test/ue.yaml >/tmp/ue.log 2>&1 & ue=$!
 for i in $(seq 1 25); do
  if grep -q "Verified protected Registration Complete received" /tmp/amf.log && grep -qi "Initial Registration is successful" /tmp/ue.log; then break; fi
  kill -0 "$amf" 2>/dev/null || break
  sleep 1
 done
 rc=0;wait "$amf" || rc=$?
 cat /tmp/ausf.log /tmp/amf.log
 grep -Ei "received SQN|synch|initial registration|security mode|registration accept|registration complete|authentication response|MM-REGISTERED" /tmp/ue.log || true
 test "$rc" = 0
 grep -q "Verified protected Registration Complete received" /tmp/amf.log
 grep -qi "Initial Registration is successful" /tmp/ue.log
 if [ "$FIRST" = 1 ] && [ "$ICELL_AUTH_RESYNC_TEST" = 1 ]; then
  test "$(grep -c "AMF procedure: AuthenticationRequested" /tmp/amf.log)" = 2
  grep -Fq "Received SQN [000000000001]" /tmp/ue.log
  grep -Fq "Received SQN [000000000020]" /tmp/ue.log
 fi
 '
}
run_round 1
n=$(docker exec "$pg" psql -U postgres -d icell_auth_test -Atc "SELECT next_sqn FROM icell_5g_subscriber")
[ "$n" = 33 ]; echo "after first independent attach next_sqn=$n"
docker restart "$pg" >/dev/null
ready
run_round 2
n=$(docker exec "$pg" psql -U postgres -d icell_auth_test -Atc "SELECT next_sqn FROM icell_5g_subscriber")
[ "$n" = 34 ]; echo "after DB + AMF/AUSF restart independent attach next_sqn=$n"
