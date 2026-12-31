#!/usr/bin/env bash
# Explicit independent LTE test only: no RF, no device mount, no host networking.
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
docker=${DOCKER:-docker}
image=${ICELL_SRSRAN_IMAGE:-icell-independent-srsran4g:23.11}
: "${ICELL_MME_LINUX_BINARY:?set explicit aarch64 Linux MME binary path}"
binary=$(cd "$(dirname "$ICELL_MME_LINUX_BINARY")" && pwd)/$(basename "$ICELL_MME_LINUX_BINARY")
test -x "$binary"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 - "$root/config/integration.json" "$tmp/profile.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
c["network"].update(mcc="001",mnc="01",tac=7)
c["subscriber"].update(msin="1234567890",dnn="internet")
with open(sys.argv[2],"w") as f:json.dump(c,f)
PY
# Do not pull or start any external or production network service.
"$docker" run --rm --pull never --network none --entrypoint /bin/bash \
  -v "$binary:/mme/icell-mme:ro" -v "$tmp/profile.json:/mme/profile.json:ro" "$image" -c '
set -euo pipefail
mkdir -p /tmp/icell-lte-test;cd /tmp/icell-lte-test
for f in enb rb rr sib;do cp /srsran/srsenb/$f.conf.example $f.conf;done
cp /srsran/srsue/ue.conf.example ue.conf
# Synthetic one-cell eNB; reduced bandwidth profile, explicit PRACH offset.
sed -i -e "s/^mme_addr = .*/mme_addr = 127.0.0.1/" -e "s/^gtp_bind_addr = .*/gtp_bind_addr = 127.0.0.2/" -e "s/^s1c_bind_addr = .*/s1c_bind_addr = 127.0.0.2/" -e "s/^n_prb = .*/n_prb = 6/" enb.conf
sed -i -e "s/prach_freq_offset = 4;/prach_freq_offset = 0;/" sib.conf
# Ephemeral synthetic credentials never printed or written outside container.
ICELL_TEST_K=$(od -An -N16 -tx1 /dev/urandom|tr -d " \n")
ICELL_TEST_OPC=$(od -An -N16 -tx1 /dev/urandom|tr -d " \n")
sed -i -e "s/^opc  = .*/opc  = $ICELL_TEST_OPC/" -e "s/^k    = .*/k    = $ICELL_TEST_K/" -e "s/^imsi = .*/imsi = 001011234567890/" ue.conf
export ICELL_CONFIG=/mme/profile.json ICELL_LTE_ENB_ID=411 ICELL_LTE_MME_GROUP_ID=1 ICELL_LTE_MME_CODE=1 ICELL_TEST_SQN=0 ICELL_TEST_K ICELL_TEST_OPC
stdbuf -oL -eL /mme/icell-mme >mme.out 2>&1 & mp=$!
ep=;up=
cleanup(){ kill "$mp" 2>/dev/null||true;if [ -n "$ep" ];then kill "$ep" 2>/dev/null||true;fi;if [ -n "$up" ];then kill "$up" 2>/dev/null||true;fi;wait 2>/dev/null||true; }
trap cleanup EXIT
for i in $(seq 1 50);do grep -q "SCTP S1AP listening" mme.out&&break;kill -0 "$mp"||break;sleep .1;done
stdbuf -oL -eL /srsran/build/srsenb/src/srsenb enb.conf --rf.device_name=zmq --rf.device_args="fail_on_disconnect=false,tx_port=tcp://127.0.0.1:2000,rx_port=tcp://127.0.0.1:2001,id=enb,base_srate=1.92e6" >enb.out 2>&1 & ep=$!
for i in $(seq 1 50);do grep -q "SetupComplete" mme.out&&break;kill -0 "$mp"||break;kill -0 "$ep"||break;sleep .2;done
cat mme.out
if ! grep -q "SetupComplete" mme.out;then echo "Independent S1 Setup failed";tail -12 enb.out;exit 2;fi
stdbuf -oL -eL /srsran/build/srsue/src/srsue ue.conf --rf.device_name=zmq --rf.device_args="tx_port=tcp://127.0.0.1:2001,rx_port=tcp://127.0.0.1:2000,id=ue,base_srate=1.92e6" --nas.apn=internet --nas.apn_protocol=ipv4 --nas.force_imsi_attach=true --nas.eia=2 --nas.eea=0,2 >ue.out 2>&1 & up=$!
for i in $(seq 1 190);do grep -q "SecurityVerified" mme.out&&break;kill -0 "$mp" 2>/dev/null||break;kill -0 "$up" 2>/dev/null||break;sleep .2;done
echo "MME evidence:";cat mme.out
echo "Independent eNB:";tail -20 enb.out
echo "Independent UE:";tail -20 ue.out
if ! grep -q "SecurityVerified" mme.out;then echo "Independent LTE UE security proof not achieved";exit 3;fi
echo "Independent LTE UE verified SMC; attachment is not asserted."
'
