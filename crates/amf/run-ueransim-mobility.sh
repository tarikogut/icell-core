#!/bin/sh
# Independent signalling-only registration, UE Context Release, Paging, Service Accept.
# Existing UERANSIM 3.4.0 image, cached Rust builder. No RF or network ports.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
builder=${ICELL_MOBILITY_BUILD_IMAGE:-icell-core:tests}
image=${ICELL_UE_IMAGE:-hamza-ueransim:3.4.0}
docker image inspect "$builder" >/dev/null
docker image inspect "$image" >/dev/null
tmp=$(mktemp -d "${TMPDIR:-/tmp}/icell-mobility-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' HUP INT TERM
# Builder alone can fetch locked dependencies. Test runtime network-none.
docker run --rm -v "$root:/src:ro" -v "$tmp:/out" -w /src -e CARGO_TARGET_DIR=/source/target "$builder" sh -ec '
 cargo build --locked -j 2 -p icell-amf --bin icell-amf-mobility
 cp /source/target/debug/icell-amf-mobility /out/'
key=11111111111111111111111111111111;opc=22222222222222222222222222222222
sed -e "s/__ICELL_TEST_K__/$key/" -e "s/__ICELL_TEST_OPC__/$opc/" crates/amf/fixtures/ueransim-ue.template.yaml > "$tmp/ue.full.yaml"
python3 - "$tmp" <<'PY'
import sys,json,pathlib
p=pathlib.Path(sys.argv[1])
s=(p/'ue.full.yaml').read_text();a,b=s.index('sessions:'),s.index('configured-nssai:')
(p/'ue.yaml').write_text(s[:a]+'sessions: []\n'+s[b:])
c=json.load(open('crates/amf/fixtures/integration-ue-data.json'))
for k in ['smf_pfcp','upf_pfcp','upf_gtpu','upf_dn_adapter']:c['planned'].pop(k,None)
# Independent UERANSIM 3.4.0 gNB reads a 6-bit AMF pointer using 10 bits
# when forwarding paging; zero is a valid profile that avoids this mismatch.
c['network']['amf_pointer']=0
json.dump(c,open(p/'config.json','w'))
PY
cp crates/amf/fixtures/ueransim-gnb.yaml "$tmp/gnb.yaml"
docker run --rm --network none --cap-add NET_ADMIN --device /dev/net/tun -v "$tmp:/test:ro" \
 -e ICELL_INTEGRATION_TEST=1 -e ICELL_TEST_K="$key" -e ICELL_TEST_OPC="$opc" -e ICELL_TEST_SQN=32 \
 --entrypoint sh "$image" -c '
 /test/icell-amf-mobility --config /test/config.json >/tmp/amf.log 2>&1 & amf=$!
 sleep 1; nr-gnb -c /test/gnb.yaml >/tmp/gnb.log 2>&1 & gnb=$!
 sleep 1; nr-ue -c /test/ue.yaml >/tmp/ue.log 2>&1 & ue=$!
 trap "kill $amf $gnb $ue 2>/dev/null || true" EXIT
 rc=0; wait "$amf" || rc=$?
 cat /tmp/amf.log /tmp/gnb.log /tmp/ue.log; echo "AMF exit $rc"
 test "$rc" = 0
 grep -q "NGAP UE Context Release Complete verified" /tmp/amf.log
 grep -q "Authenticated paging Service Request verified" /tmp/amf.log
 grep -q "CM-IDLE" /tmp/ue.log
 grep -q "Responding to received Paging" /tmp/ue.log
 grep -q "Service Accept received" /tmp/ue.log
 '
