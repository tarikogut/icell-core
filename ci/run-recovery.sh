#!/usr/bin/env bash
# Lab-only database outage + restart + logical backup/restore acceptance.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
: "${PG_BINDIR:=$(pg_config --bindir)}"
: "${CARGO_BIN:=cargo}"
for binary in initdb pg_ctl createdb psql pg_dump pg_restore; do test -x "$PG_BINDIR/$binary"; done
test "$(id -u)" != 0
unset PGHOST PGHOSTADDR PGPORT PGUSER PGPASSWORD PGPASSFILE PGDATABASE PGSERVICE PGSERVICEFILE PGOPTIONS ICELL_DB_DSN_FILE
work=$(mktemp -d /tmp/icell-recovery.XXXXXX)
sock="$work/socket"; data="$work/data"; mkdir -m 700 "$sock"
user=$(id -un); port=55448; runtime=
cleanup() {
    local result=$?
    if [ -n "$runtime" ]; then kill "$runtime" 2>/dev/null || true; wait "$runtime" 2>/dev/null || true; fi
    "$PG_BINDIR/pg_ctl" -D "$data" -m immediate -w stop >/dev/null 2>&1 || true
    rm -rf -- "$work"
    [ "$result" = 0 ] || echo "FAIL recovery acceptance (exit $result)"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
"$CARGO_BIN" build --locked -p icell-core-runtime --bin icell-core
"$PG_BINDIR/initdb" -D "$data" --auth-local=trust --auth-host=reject --no-locale -E UTF8 -U "$user" >"$work/init.log" 2>&1
start_db(){ "$PG_BINDIR/pg_ctl" -D "$data" -l "$work/postgres.log" -o "-c listen_addresses='' -c unix_socket_directories='$sock' -c unix_socket_permissions=0700 -p $port" -w start >/dev/null; }
start_db
db_args=(-h "$sock" -p "$port" -U "$user")
"$PG_BINDIR/createdb" "${db_args[@]}" icell_recovery_source
"$PG_BINDIR/createdb" "${db_args[@]}" icell_recovery_restore
python3 - "$work/profile.json" <<'PY'
import json,socket,sys
with open('config/integration.json') as f: p=json.load(f)
sockets=[]
for k in p['listen']:
    s=socket.socket(); s.bind(('127.0.0.1',0));sockets.append(s)
    p['listen'][k]='127.0.0.1:'+str(s.getsockname()[1])
with open(sys.argv[1],'w') as f:json.dump(p,f)
for s in sockets:s.close()
PY
health=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["listen"]["runtime_health"])' "$work/profile.json")
sql(){ "$PG_BINDIR/psql" "${db_args[@]}" -X -qAt -v ON_ERROR_STOP=1 -d "$1" -c "$2"; }
start_runtime(){
    ICELL_DB_DSN="host=$sock port=$port user=$user dbname=$1" target/debug/icell-core --config "$work/profile.json" >"$work/runtime.log" 2>&1 &
    runtime=$!
    for _ in $(seq 1 40); do
        [ "$(curl -s --max-time 1 -o /dev/null -w '%{http_code}' "http://$health/readyz")" = 200 ] && return 0
        kill -0 "$runtime" 2>/dev/null || return 1
        sleep .25
    done
    return 1
}
stop_runtime(){ kill "$runtime"; wait "$runtime"; runtime=; }
start_runtime icell_recovery_source
sql icell_recovery_source "INSERT INTO icell_charging.account (subscriber,available,reserved,debited) VALUES ('synthetic-recovery',100,0,0);"
# Constraint error in transaction must not leave the preceding mutation.
if sql icell_recovery_source "BEGIN; UPDATE icell_charging.account SET available=1 WHERE subscriber='synthetic-recovery'; UPDATE icell_charging.account SET available=-1 WHERE subscriber='synthetic-recovery'; COMMIT;" >"$work/rollback.log" 2>&1; then exit 1; fi
test "$(sql icell_recovery_source "SELECT available FROM icell_charging.account WHERE subscriber='synthetic-recovery'")" = 100
echo 'PASS database transaction rollback'
"$PG_BINDIR/pg_dump" "${db_args[@]}" -Fc -f "$work/source.dump" icell_recovery_source
"$PG_BINDIR/pg_restore" "${db_args[@]}" -e -d icell_recovery_restore "$work/source.dump"
test "$(sql icell_recovery_restore "SELECT available||':'||reserved||':'||debited FROM icell_charging.account WHERE subscriber='synthetic-recovery'")" = '100:0:0'
echo 'PASS PostgreSQL logical backup/restore (charging state verified)'
"$PG_BINDIR/pg_ctl" -D "$data" -m fast -w stop >/dev/null
test "$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' "http://$health/readyz")" = 503
test "$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' "http://$health/healthz")" = 200
curl -sf --max-time 5 "http://$health/v1/telemetry" >"$work/telemetry.json"
python3 - "$work/telemetry.json" <<'PY'
import json,sys
p=json.load(open(sys.argv[1]))
assert p['database_ready'] is False
assert p['failed_probes']>=1
assert 'database-unavailable' in p['events']
assert {x['name']:x['ready'] for x in p['services']}=={'NRF':True,'CHF':False,'HSS-S6a':False,'HSS-Cx':False,'OCS':False}
PY
echo 'PASS actual DB outage: liveness 200 / readiness 503 and redacted NF dependency states'
stop_runtime
start_db
start_runtime icell_recovery_source
test "$(sql icell_recovery_source "SELECT available FROM icell_charging.account WHERE subscriber='synthetic-recovery'")" = 100
curl -sf --max-time 5 "http://$health/metrics" >"$work/metrics.txt"
grep -Fx 'icell_db_ready 1' "$work/metrics.txt" >/dev/null
grep -Fx 'icell_service_ready{service="OCS"} 1' "$work/metrics.txt" >/dev/null
stop_runtime
start_runtime icell_recovery_restore
test "$(sql icell_recovery_restore "SELECT available FROM icell_charging.account WHERE subscriber='synthetic-recovery'")" = 100
echo 'PASS explicit supervisor restart and restored-database startup'
stop_runtime
