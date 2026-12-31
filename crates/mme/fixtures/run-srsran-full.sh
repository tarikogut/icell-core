#!/usr/bin/env bash
# No RF, no published ports, no host networking. Synthetic only.
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
docker=${DOCKER:-docker}
image=${ICELL_SRSRAN_IMAGE:-icell-independent-srsran4g:23.11}
: "${ICELL_MME_LINUX_BINARY:?explicit Linux MME binary is required}"
binary=$(cd "$(dirname "$ICELL_MME_LINUX_BINARY")" && pwd)/$(basename "$ICELL_MME_LINUX_BINARY")
test -x "$binary"
estimate=${ICELL_FFTW_ESTIMATE:-0}
test "$estimate" = 0 || test "$estimate" = 1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
chmod 700 "$tmp"
diag=()
if [ -n "${ICELL_LTE_DIAG_DIR:-}" ];then test -d "$ICELL_LTE_DIAG_DIR";diag=(-v "$ICELL_LTE_DIAG_DIR:/diag-out" -e ICELL_LTE_PCAP=1);fi
python3 - "$root/config/integration.json" "$tmp/profile.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
c["network"].update(mcc="001",mnc="01",tac=7)
c["subscriber"].update(msin="1234567890",dnn="internet")
json.dump(c,open(sys.argv[2],"w"))
PY
"$docker" run --rm --pull never --network none --cap-add NET_ADMIN --device /dev/net/tun \
  --entrypoint /bin/bash -e ICELL_FFTW_ESTIMATE="$estimate" "${diag[@]}" -v "$binary:/mme/icell-mme:ro" -v "$tmp/profile.json:/mme/profile.json:ro" \
  -v "$root/crates/mme/fixtures/fftw-estimate.c:/diag/fftw-estimate.c:ro" "$image" -c '
set -eu
mkdir -p /tmp/icell-full;cd /tmp/icell-full
if [ "$ICELL_FFTW_ESTIMATE" = 1 ];then cc -shared -fPIC -O2 /diag/fftw-estimate.c -ldl -o estimate.so;planner="$PWD/estimate.so";else planner=;fi
for f in enb rb rr sib;do cp /srsran/srsenb/$f.conf.example $f.conf;done
cp /srsran/srsue/ue.conf.example ue.conf
sed -i -e "s/^mme_addr = .*/mme_addr = 127.0.0.1/" -e "s/^gtp_bind_addr = .*/gtp_bind_addr = 127.0.0.2/" -e "s/^s1c_bind_addr = .*/s1c_bind_addr = 127.0.0.2/" -e "s/^n_prb = .*/n_prb = 6/" -e "s/^all_level = .*/all_level = info/" enb.conf
sed -i "s/prach_freq_offset = 4;/prach_freq_offset = 0;/" sib.conf
ICELL_TEST_K=$(od -An -N16 -tx1 /dev/urandom | tr -d " \n");ICELL_TEST_OPC=$(od -An -N16 -tx1 /dev/urandom | tr -d " \n")
sed -i -e "s/^opc  = .*/opc  = $ICELL_TEST_OPC/" -e "s/^k    = .*/k    = $ICELL_TEST_K/" -e "s/^imsi = .*/imsi = 001011234567890/" -e "s/^all_level = .*/all_level = info/" ue.conf
export ICELL_CONFIG=/mme/profile.json ICELL_LTE_ENB_ID=411 ICELL_LTE_MME_GROUP_ID=1 ICELL_LTE_MME_CODE=1 ICELL_TEST_SQN=0 ICELL_TEST_K ICELL_TEST_OPC ICELL_LTE_FULL_ATTACH=1 ICELL_LTE_ENB_GTPU=127.0.0.2:2152 ICELL_LTE_DATA_SECONDS=20
mp=;ep=;up=;cleanup(){ for p in "$mp" "$ep" "$up";do if [ -n "$p" ];then kill -INT "$p" 2>/dev/null||true;fi;done;sleep 1;for p in "$mp" "$ep" "$up";do if [ -n "$p" ];then kill -9 "$p" 2>/dev/null||true;fi;done;wait 2>/dev/null||true;};trap cleanup EXIT
stdbuf -oL -eL /mme/icell-mme >mme.out 2>&1 & mp=$!
for i in $(seq 1 50);do grep -q "SCTP S1AP listening" mme.out&&break;kill -0 "$mp"||{ cat mme.out;exit 1;};sleep .1;done
pcap=();if [ "${ICELL_LTE_PCAP:-0}" = 1 ];then pcap=(--pcap.s1ap_enable=true --pcap.s1ap_filename=/diag-out/s1.pcap);fi
LD_PRELOAD="$planner" stdbuf -oL -eL /srsran/build/srsenb/src/srsenb enb.conf "${pcap[@]}" --expert.nof_phy_threads=1 --rf.device_name=zmq --rf.device_args="fail_on_disconnect=false,tx_port=tcp://127.0.0.1:2000,rx_port=tcp://127.0.0.1:2001,id=enb,base_srate=1.92e6" >enb.out 2>&1 & ep=$!
for i in $(seq 1 50);do grep -q "SetupComplete" mme.out&&break;kill -0 "$mp"||break;kill -0 "$ep"||break;sleep .2;done
cat mme.out
if ! grep -q SetupComplete mme.out;then tail -25 enb.out;exit 2;fi
LD_PRELOAD="$planner" stdbuf -oL -eL /srsran/build/srsue/src/srsue ue.conf --phy.nof_phy_threads=1 --rf.device_name=zmq --rf.device_args="fail_on_disconnect=false,tx_port=tcp://127.0.0.1:2001,rx_port=tcp://127.0.0.1:2000,id=ue,base_srate=1.92e6" --nas.apn=internet --nas.apn_protocol=ipv4 --nas.force_imsi_attach=true --nas.eia=2 --nas.eea=0,2 >ue.out 2>&1 & up=$!
for i in $(seq 1 75);do grep -q "MME procedure: Attached" mme.out&&break;kill -0 "$mp" 2>/dev/null||break;kill -0 "$up" 2>/dev/null||break;sleep .5;done
ping_ok=0
if grep -q "MME procedure: Attached" mme.out;then
   ip addr show tun_srsue || true
   if ping -I tun_srsue -c 2 -W 2 10.45.0.1;then ping_ok=1;fi
   for i in $(seq 1 25);do kill -0 "$mp" 2>/dev/null||break;sleep 1;done
fi
echo "--- MME ---";cat mme.out;echo "--- eNB ---";tail -20 enb.out;echo "--- UE ---";tail -25 ue.out
if [ "${ICELL_LTE_PCAP:-0}" = 1 ];then cp /tmp/enb.log /diag-out/enb.log 2>/dev/null||true;cp /tmp/ue.log /diag-out/ue.log 2>/dev/null||true;fi
if [ "$ping_ok" = 1 ]&&grep -q "Verified S11/S8 Delete Session" mme.out&&grep -Eq "ICMP replies forwarded: [1-9]" mme.out;then echo "Independent LTE Attach Complete and GTP-U data proved";exit 0;fi
echo "Independent full LTE attach/data acceptance not proven";exit 3
'
