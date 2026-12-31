#!/usr/bin/env bash
# Dedicated Unix-only throwaway cluster. Never connect to ambient PG.
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
: "${PG_BINDIR:=$(pg_config --bindir)}"
: "${CARGO_BIN:=cargo}"
for binary in initdb pg_ctl createdb; do
  test -x "$PG_BINDIR/$binary" || { echo "Required PostgreSQL binary missing: $binary" >&2; exit 2; }
done
if [ "$(id -u)" = 0 ]; then echo "Run database test as unprivileged user" >&2; exit 2; fi
unset PGHOST PGHOSTADDR PGPORT PGUSER PGPASSWORD PGPASSFILE PGDATABASE PGSERVICE PGSERVICEFILE PGOPTIONS
export USER
USER=$(id -un)
work=$(mktemp -d /tmp/icell-ci-db.XXXXXX)
data="$work/data"
sock="$work/socket"
port=55439
mkdir -m 700 "$sock"
started=0
cleanup(){
  local status=$?
  if [ "$status" != 0 ]; then echo "FAIL disposable PostgreSQL suite or setup (exit $status)"; fi
  if [ "$started" = 1 ]; then "$PG_BINDIR/pg_ctl" -D "$data" -m immediate -w stop >/dev/null 2>&1 || true; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"$PG_BINDIR/initdb" -D "$data" --auth-local=trust --auth-host=reject --no-locale -E UTF8 -U "$USER" >"$work/init.log" 2>&1
started=1
"$PG_BINDIR/pg_ctl" -D "$data" -l "$work/postgres.log" -o "-c listen_addresses='' -c unix_socket_directories='$sock' -c unix_socket_permissions=0700 -p $port" -w start >/dev/null
for db in icell_hss_test icell_hss_wire_test icell_charging_test icell_chf_test icell_interop_test icell_mvno_test icell_mvno_gate_test icell_5g_auth_test icell_smsc_test icell_bss_test icell_rcs_test icell_usage_test icell_native_test icell_smsf_test; do
  "$PG_BINDIR/createdb" -h "$sock" -p "$port" -U "$USER" "$db"
done
dsn(){ printf 'host=%s port=%s user=%s dbname=%s' "$sock" "$port" "$USER" "$1"; }
export ICELL_5G_AUTH_TEST_DSN="$(dsn icell_5g_auth_test)"
export ICELL_SMSC_TEST_PG_URL="$(dsn icell_smsc_test)"
export ICELL_BSS_TEST_DSN="$(dsn icell_bss_test)"
export ICELL_RCS_TEST_PG_URL="$(dsn icell_rcs_test)"
export ICELL_USAGE_TEST_PG="$(dsn icell_usage_test)"
export ICELL_NATIVE_TEST_PG="$(dsn icell_native_test)"
export ICELL_SMSF_TEST_PG_URL="$(dsn icell_smsf_test)"
export ICELL_HSS_TEST_PG_SOCKET="$sock"
export ICELL_HSS_TEST_PG_PORT="$port"
export ICELL_HSS_WIRE_TEST_DSN="$(dsn icell_hss_wire_test)"
export ICELL_CHARGING_TEST_DATABASE_URL="$(dsn icell_charging_test)"
export ICELL_CHARGING_PG_TEST_URL="$(dsn icell_chf_test)"
export ICELL_INTEROP_TEST_DSN="$(dsn icell_interop_test)"
export ICELL_MVNO_TEST_DATABASE_URL="$(dsn icell_mvno_test)"
export ICELL_MVNO_GATE_TEST_PG_SOCKET="$sock"
export ICELL_MVNO_GATE_TEST_PG_PORT="$port"
# Existing IMS service test explicitly requires dbname=postgres. In this new
# cluster the otherwise unused default database is exclusively dedicated to it.
export ICELL_IMS_TEST_PG_URL="$(dsn postgres)"
set +e
"$CARGO_BIN" test --locked --workspace --no-fail-fast -- --ignored --test-threads=1 >"$work/tests.log" 2>&1
rc=$?
set -e
# Only cargo test result counters; no raw SQL, credentials, NAS or wire dumps.
grep -E '^test result: (ok|FAILED)\. [0-9]+ passed; [0-9]+ failed; [0-9]+ ignored; [0-9]+ measured; [0-9]+ filtered out;' "$work/tests.log" || true
# Require each explicitly known opt-in proof, not an empty ignored-test run.
for name in postgres_concurrency_and_profiles postgres_wire_end_to_end real_postgres_h2_charging_integration shared_database_chf_and_diameter_no_double_spend postgres_mvno_hss_charging_end_to_end postgres_hss_aka_register_on_actual_udp durability_concurrency_and_engine_parity tenant_isolation_and_roaming_policy postgres_sbi_restart_and_scope smpp_to_queue_durable_retry_and_final_receipt expired_lease_and_maximum_attempts_fail_closed tenant_inventory_rating_invoice_and_settlement real_msrp_transport_and_durable_imdn_ledger pg_restart_repeat actual_native_pg protected_nas_durable_sms; do
  if grep -E "^test .*::$name \.\.\. ok$|^test $name \.\.\. ok$" "$work/tests.log" >/dev/null; then
    printf 'PASS %s\n' "$name"
  else
    printf 'FAIL %s\n' "$name"; [ "$rc" != 0 ] || rc=1
  fi
done
echo "PostgreSQL ignored suite exit: $rc"
exit "$rc"
