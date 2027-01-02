#!/usr/bin/env bash
# Build (or use explicitly staged Linux binaries) then run only in Docker network none.
set -euo pipefail
umask 077
count=${ICELL_5GC_UE_COUNT:-2}
case "$count" in 2|4|8|16) ;; *) echo 'FAIL unsupported 5GC staged count'; exit 2;; esac
four_env=(-e ICELL_5GC_UE_COUNT="$count")
if [[ $count == 4 ]]; then four_env+=(-e ICELL_5GC_FOUR_UE_TEST=1); elif [[ $count == 8 ]]; then four_env+=(-e ICELL_5GC_EIGHT_UE_TEST=1); elif [[ $count == 16 ]]; then four_env+=(-e ICELL_5GC_SIXTEEN_UE_TEST=1); fi
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
work=$(mktemp -d "${TMPDIR:-/tmp}/icell-5gc-multi.XXXXXX")
run_id=$(od -An -N16 -tx1 /dev/urandom|tr -d ' \n')
cleanup(){ local cid; cid=$(docker ps -aq --filter "label=icell.5gc-run=$run_id" 2>/dev/null || true); if [[ -n $cid ]]; then docker rm -f $cid >/dev/null 2>&1 || true; fi; rm -rf "$work"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
image=${ICELL_UE_IMAGE:-icell-ci-ueransim:e22e057}
image_id=$(docker image inspect --format '{{.Id}}' "$image") || { echo 'FAIL cached UERANSIM image unavailable'; exit 1; }
[[ "$image_id" == sha256:* ]] || { echo 'FAIL invalid image identity'; exit 1; }
if [[ -n ${ICELL_UE_EXPECTED_IMAGE_ID:-} && $image_id != "$ICELL_UE_EXPECTED_IMAGE_ID" ]]; then echo 'FAIL UERANSIM image identity mismatch'; exit 1; fi
# Credentials generated fresh only for explicitly synthetic fixtures; never printed.
export ICELL_TEST_K ICELL_TEST_OPC ICELL_TEST_SQN=32
ICELL_TEST_K=$(od -An -N16 -tx1 /dev/urandom|tr -d ' \n')
ICELL_TEST_OPC=$(od -An -N16 -tx1 /dev/urandom|tr -d ' \n')
mkdir "$work/bin"
fixture="$root/crates/amf-multi/fixtures"
sed -e "s/__ICELL_TEST_K__/$ICELL_TEST_K/" -e "s/__ICELL_TEST_OPC__/$ICELL_TEST_OPC/" "$root/crates/amf/fixtures/ueransim-ue.template.yaml" > "$work/ue.yaml"
cp "$root/crates/amf/fixtures/ueransim-gnb.yaml" "$work/gnb.yaml"
cp "$fixture/config.json" "$work/config.json"
for f in upf dn subscribers smf; do
    if [[ $count == 4 ]]; then cp "$fixture/$f-four.json" "$work/$f.json"; elif [[ $count == 8 ]]; then cp "$fixture/$f-eight.json" "$work/$f.json"; elif [[ $count == 16 ]]; then cp "$fixture/$f-sixteen.json" "$work/$f.json"; else cp "$fixture/$f.json" "$work/$f.json"; fi
done
cp "$root/ci/5gc-multi-runtime.sh" "$work/run.sh"
od -An -N32 -tx1 /dev/urandom|tr -d ' \n' > "$work/smf.token"
# Token parser takes exactly 64 hex digits. No generated values are emitted.
printf '\n' >> "$work/smf.token"
chmod 600 "$work/smf.token"
if [[ -n ${ICELL_5GC_BIN_DIR:-} ]]; then
    [[ $ICELL_5GC_BIN_DIR = /* && -d $ICELL_5GC_BIN_DIR ]] || { echo 'FAIL staged binary directory'; exit 1; }
    binaries=$ICELL_5GC_BIN_DIR
else
    mkdir "$work/target"
    docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_HOME=/tmp/icell-cargo -v "$root:/src:ro" -v "$work/target:/target" -w /src -e CARGO_TARGET_DIR=/target rust:1.95.0-bookworm cargo build --locked -j 2 -p icell-amf-multi -p icell-upf -p icell-smf-service > "$work/build.log" 2>&1 || { echo 'FAIL independent 5GC Linux role build'; exit 1; }
    binaries="$work/target/debug"
fi
for exe in icell-amf-multi-remote icell-smf-service icell-upf icell-dn-echo; do
    [[ -f $binaries/$exe && ! -L $binaries/$exe && -x $binaries/$exe ]] || { echo 'FAIL required staged role executable missing'; exit 1; }
    cp "$binaries/$exe" "$work/bin/$exe"; chmod 700 "$work/bin/$exe"
done
# No host network, published ports, external routes, RF, host devices except TUN.
rc=0
docker run --rm --name "icell-5gc-$run_id" --label "icell.5gc-run=$run_id" --pull never --network none --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --cap-add DAC_OVERRIDE --security-opt no-new-privileges --device /dev/net/tun -v "$work:/test:ro" -e ICELL_INTEGRATION_TEST=1 "${four_env[@]}" -e ICELL_MULTI_SUBSCRIBERS_FILE=/test/subscribers.json -e ICELL_SMF_ADDR=127.0.0.1:7782 -e ICELL_SMF_TOKEN_FILE=/test/smf.token -e ICELL_TEST_K -e ICELL_TEST_OPC -e ICELL_TEST_SQN --entrypoint sh "$image_id" -c 'timeout 120 sh /test/run.sh' > "$work/runtime.log" 2>&1 || rc=$?
# Optional explicit private diagnostic directory for authorized local work.
# CI never sets it. No raw log is printed to stdout or uploaded.
if [[ -n ${ICELL_5GC_PRIVATE_LOG_DIR:-} ]]; then
    dir=$ICELL_5GC_PRIVATE_LOG_DIR
    [[ $dir = /* && -d $dir && ! -L $dir && -O $dir ]] || { echo 'FAIL private diagnostic directory'; exit 1; }
    if [[ $(uname -s) == Darwin ]]; then permissions=$(stat -f '%Lp' "$dir"); else permissions=$(stat -c '%a' "$dir"); fi
    [[ $permissions =~ ^[0-7]+$ ]] && (( (8#$permissions & 077) == 0 )) || { echo 'FAIL private diagnostic directory permissions'; exit 1; }
    saved=$(mktemp "$dir/5gc-multi-runtime.XXXXXX"); chmod 600 "$saved"; cp "$work/runtime.log" "$saved"
fi
# The private raw log is never copied into a CI artifact or printed to stdout.
if [[ $count == 16 ]]; then
    "$root/ci/gate-5gc-sixteen.sh" "$rc" "$work/runtime.log"
elif [[ $count == 8 ]]; then
    "$root/ci/gate-5gc-eight.sh" "$rc" "$work/runtime.log"
elif [[ $count == 4 ]]; then
    "$root/ci/gate-5gc-four.sh" "$rc" "$work/runtime.log"
else
    "$root/ci/gate-5gc-multi.sh" "$rc" "$work/runtime.log"
fi
