#!/bin/sh
# Only runs inside the new disposable Docker network-none namespace.
set -eu
umask 077
count=${ICELL_5GC_UE_COUNT:-2}
case "$count" in 2|4|8|16) ;; *) exit 2;; esac
pids=""
cleanup(){ for pid in $pids; do kill "$pid" 2>/dev/null || true; done; for pid in $pids; do wait "$pid" 2>/dev/null || true; done; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Independent namespace, no external interface or fallback/default route.
[ "$(ip -o link show | wc -l | tr -d ' ')" = 1 ] && ip link show lo >/dev/null
[ -z "$(ip -4 route show default)" ] && [ -z "$(ip -6 route show default)" ]
echo 'ICELL_5GC_ISOLATED_START=1'
wait_label(){ file=$1; label=$2; pid=$3; n=0; while ! grep -Fq "$label" "$file"; do kill -0 "$pid" 2>/dev/null || return 1; n=$((n+1)); [ "$n" -lt 100 ] || return 1; sleep 0.1; done; }
/test/bin/icell-upf --config /test/upf.json >/tmp/upf.log 2>&1 & upf=$!; pids="$pids $upf"
/test/bin/icell-dn-echo --config /test/dn.json >/tmp/dn.log 2>&1 & dn=$!; pids="$pids $dn"
wait_label /tmp/upf.log 'iCell independent UPF:' "$upf"
wait_label /tmp/dn.log 'iCell isolated data-network echo:' "$dn"
/test/bin/icell-smf-service --config /test/smf.json >/tmp/smf.log 2>&1 & smf=$!; pids="$pids $smf"
wait_label /tmp/smf.log 'iCell independent SMF ready' "$smf"
/test/bin/icell-amf-multi-remote --config /test/config.json >/tmp/amf.log 2>&1 & amf=$!; pids="$pids $amf"
wait_label /tmp/amf.log 'iCell multi-UE AMF with independent SMF ready' "$amf"
nr-gnb -c /test/gnb.yaml >/tmp/gnb.log 2>&1 & gnb=$!; pids="$pids $gnb"
wait_label /tmp/gnb.log 'NG Setup procedure is successful' "$gnb"
nr-ue -n "$count" -t 300 -r -c /test/ue.yaml >/tmp/ue.log 2>&1 & ue=$!; pids="$pids $ue"
# The bounded AMF active interval begins after both protected sessions commit.
if [ "$count" = 2 ]; then
ready=0
for i in $(seq 1 300); do
    if grep -Fq 'All 2 distinct UE sessions concurrently active' /tmp/amf.log && ip link show uesimtun0 >/dev/null 2>&1 && ip link show uesimtun1 >/dev/null 2>&1; then ready=1; break; fi
    kill -0 "$amf" 2>/dev/null && kill -0 "$ue" 2>/dev/null || break
    sleep 0.1
done
pingrc=1
if [ "$ready" = 1 ] && [ -z "$(ip -4 route show default)" ] && [ -z "$(ip -6 route show default)" ]; then
    # Exactly two distinct authorized TUN IPv4 addresses; order may differ.
    addr0=$(ip -o -4 addr show dev uesimtun0 | awk '$3=="inet" {split($4,a,"/");print a[1]}')
    addr1=$(ip -o -4 addr show dev uesimtun1 | awk '$3=="inet" {split($4,a,"/");print a[1]}')
    case "$addr0:$addr1" in 10.45.0.2:10.45.0.3|10.45.0.3:10.45.0.2) echo 'ICELL_5GC_DISTINCT_TUNS=2'; pingrc=0;; esac
    if [ "$pingrc" = 0 ]; then
        for idx in 0 1; do
            iface="uesimtun$idx"; if [ "$idx" = 0 ]; then addr=$addr0; else addr=$addr1; fi
            # Source-qualified, documentation-only destination. No auto/default route.
            if ! ip route add 192.0.2.5/32 dev "$iface" src "$addr"; then pingrc=1; break; fi
            if ip -4 route get 192.0.2.5 from "$addr" | awk -v iface="$iface" '{for(i=1;i<NF;i++)if($i=="dev"&&$(i+1)==iface)good=1} END{exit !good}' && ping -I "$addr" -c 1 -W 3 192.0.2.5; then echo "ICELL_5GC_TUN_DATA_OK=$idx"; else pingrc=1; fi
            ip route del 192.0.2.5/32 dev "$iface" || pingrc=1
        done
    fi
fi
else
ready=0
for i in $(seq 1 300); do
    if grep -Fq "All $count distinct UE sessions concurrently active" /tmp/amf.log; then
        all=1
        for idx in $(seq 0 $((count-1))); do ip link show "uesimtun$idx" >/dev/null 2>&1 || all=0; done
        if [ "$all" = 1 ]; then ready=1; break; fi
    fi
    kill -0 "$amf" 2>/dev/null && kill -0 "$ue" 2>/dev/null || break
    sleep 0.1
done
pingrc=1
if [ "$ready" = 1 ] && [ -z "$(ip -4 route show default)" ] && [ -z "$(ip -6 route show default)" ]; then
    # Exactly N distinct authorized source addresses, no extra TUN aliases.
    actual=""
    expected=""
    for idx in $(seq 0 $((count-1))); do
        addr=$(ip -o -4 addr show dev "uesimtun$idx" | awk '$3=="inet" {split($4,a,"/");print a[1]}')
        actual="$actual
$addr"
        expected="$expected
10.45.0.$((idx+2))"
    done
    if [ "$(printf '%b' "$actual" | sort)" = "$(printf '%b' "$expected" | sort)" ]; then
        echo "ICELL_5GC_DISTINCT_TUNS=$count"; pingrc=0
    fi
    if [ "$pingrc" = 0 ]; then
        for idx in $(seq 0 $((count-1))); do
            iface="uesimtun$idx"
            addr=$(ip -o -4 addr show dev "$iface" | awk '$3=="inet" {split($4,a,"/");print a[1]}')
            if ! ip route add 192.0.2.5/32 dev "$iface" src "$addr"; then pingrc=1; break; fi
            if ip -4 route get 192.0.2.5 from "$addr" | awk -v iface="$iface" '{for(i=1;i<NF;i++)if($i=="dev"&&$(i+1)==iface)good=1} END{exit !good}' && ping -I "$addr" -c 1 -W 3 192.0.2.5; then echo "ICELL_5GC_TUN_DATA_OK=$idx"; else pingrc=1; fi
            ip route del 192.0.2.5/32 dev "$iface" || pingrc=1
        done
    fi
fi
fi
rc=0; wait "$amf" || rc=$?
# AMF must have explicitly finished all remote leases and released association;
# persistent SMF/UPF/DN must still be alive to prove final counters, not exit.
roles_ok=1; for pid in "$smf" "$upf" "$dn"; do kill -0 "$pid" 2>/dev/null || roles_ok=0; done
[ -z "$(ip -4 route show default)" ] && [ -z "$(ip -6 route show default)" ] && [ -z "$(ip -4 route show 192.0.2.5/32)" ] && echo 'ICELL_5GC_ROUTE_CLEAN=1' || pingrc=1
if [ "$count" = 2 ]; then echo "Both pings exit: $pingrc, multi-AMF exit: $rc"; elif [ "$count" = 4 ]; then echo "Four pings exit: $pingrc, multi-AMF exit: $rc"; elif [ "$count" = 8 ]; then echo "Eight pings exit: $pingrc, multi-AMF exit: $rc"; else echo "Sixteen pings exit: $pingrc, multi-AMF exit: $rc"; fi
echo "ICELL_5GC_ROLES_ALIVE=$roles_ok"
# These sections are captured into a private host file, never echoed as artifact.
for component in amf smf gnb ue upf dn; do
    echo "@@ICELL_5GC_${component}@@"
    cat "/tmp/$component.log"
done
echo '@@ICELL_5GC_END@@'
[ "$pingrc" = 0 ] && [ "$rc" = 0 ] && [ "$roles_ok" = 1 ]
