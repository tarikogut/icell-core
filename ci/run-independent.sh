#!/usr/bin/env bash
# Builds publicly pinned independent peers; runtime has --network none.
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
kind=${1:-}
work=$(mktemp -d "${TMPDIR:-/tmp}/icell-independent.XXXXXX")
real_docker=$(command -v docker) || { echo "FAIL Docker unavailable"; rm -rf "$work"; exit 2; }
export ICELL_CI_DOCKER="$real_docker"
ICELL_CI_RUN_ID=$(od -An -N16 -tx1 /dev/urandom|tr -d ' \n')
export ICELL_CI_RUN_ID
cleanup(){
  # Only containers bearing this fresh run's random label; no unrelated
  # images, volumes or services are touched on failure or cancellation.
  containers=$("$real_docker" ps -aq --filter "label=icell.ci-run=$ICELL_CI_RUN_ID" 2>/dev/null || true)
  if [ -n "$containers" ]; then "$real_docker" rm -f $containers >/dev/null 2>&1 || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
mkdir "$work/bin"
cat >"$work/bin/docker" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = run ]; then
  shift
  exec "$ICELL_CI_DOCKER" run --label "icell.ci-run=$ICELL_CI_RUN_ID" "$@"
fi
exec "$ICELL_CI_DOCKER" "$@"
SH
chmod 700 "$work/bin/docker"
export PATH="$work/bin:$PATH" DOCKER="$work/bin/docker"
command -v timeout >/dev/null || { echo "FAIL GNU timeout required (Linux)"; exit 2; }
trap 'exit 130' INT
trap 'exit 143' TERM
case "$kind" in
5g)
  echo "Independent UERANSIM e22e057c6c460ccc5df0d8604b53f1e2dc0890c2"
  docker build -f ci/Dockerfile.ueransim -t icell-ci-ueransim:e22e057 ci >"$work/build.log" 2>&1 || { echo "FAIL pinned UERANSIM image build"; exit 1; }
  test -c /dev/net/tun || { echo "FAIL TUN device unavailable"; exit 1; }
  # Generate fresh synthetic subscriber credentials, never emit or upload.
  export ICELL_TEST_K ICELL_TEST_OPC
  ICELL_TEST_K=$(od -An -N16 -tx1 /dev/urandom|tr -d ' \n')
  ICELL_TEST_OPC=$(od -An -N16 -tx1 /dev/urandom|tr -d ' \n')
  export ICELL_TEST_SQN=32 ICELL_UE_IMAGE=icell-ci-ueransim:e22e057
  rc=0
  timeout 1200 sh crates/amf/run-ueransim.sh >"$work/runtime.log" 2>&1 || rc=$?
  ci/gate-evidence.sh 5g "$rc" "$work/runtime.log"
  ;;
5g-multi)
  echo "Independent UERANSIM e22e057c6c460ccc5df0d8604b53f1e2dc0890c2 two UE / separate AMF SMF UPF"
  image=icell-ci-ueransim:e22e057
  revision=$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' "$image" 2>/dev/null || true)
  if [[ $revision != e22e057c6c460ccc5df0d8604b53f1e2dc0890c2 ]]; then
    docker build -f ci/Dockerfile.ueransim -t "$image" ci >"$work/build.log" 2>&1 || { echo "FAIL pinned UERANSIM image build"; exit 1; }
  fi
  test -c /dev/net/tun || { echo "FAIL TUN device unavailable"; exit 1; }
  export ICELL_UE_IMAGE="$image"
  export ICELL_UE_EXPECTED_IMAGE_ID=$(docker image inspect --format '{{.Id}}' "$image")
  unset ICELL_5GC_BIN_DIR ICELL_5GC_PRIVATE_LOG_DIR
  timeout 1200 ci/run-5gc-multi.sh
  ;;
lte)
  echo "Independent srsRAN 4G eea87b1d893ae58e0b08bc381730c502024ae71f (ZMQ only)"
  docker build -f ci/Dockerfile.srsran -t icell-ci-srsran:eea87b1 ci >"$work/build.log" 2>&1 || { echo "FAIL pinned srsRAN image build"; exit 1; }
  mkdir "$work/target"
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_HOME=/tmp/icell-cargo -v "$root:/src:ro" -v "$work/target:/target" -w /src -e CARGO_TARGET_DIR=/target rust:1.95.0-bookworm cargo build --locked -j 2 -p icell-mme >"$work/core-build.log" 2>&1 || { echo "FAIL Linux MME build"; exit 1; }
  test -c /dev/net/tun || { echo "FAIL TUN device unavailable"; exit 1; }
  export ICELL_FFTW_ESTIMATE=1
  unset ICELL_LTE_DIAG_DIR
  export ICELL_MME_LINUX_BINARY="$work/target/debug/icell-mme" ICELL_SRSRAN_IMAGE=icell-ci-srsran:eea87b1
  rc=0
  timeout 600 bash crates/mme/fixtures/run-srsran-full.sh >"$work/runtime.log" 2>&1 || rc=$?
  ci/gate-evidence.sh lte "$rc" "$work/runtime.log"
  ;;
*) echo "usage: ci/run-independent.sh {5g|5g-multi|lte}"; exit 2;;
esac
