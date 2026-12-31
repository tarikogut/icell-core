#!/usr/bin/env python3
"""Real independently built Management daemon/CLI + Core reload smoke.
Creates its own isolated PostgreSQL Unix socket, ephemeral loopback listeners,
private random token file and config. No pre-existing database or live traffic.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from hot_reload_smoke import atomic_json, digest, new_handshake, wait_generation


def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main():
    parser = argparse.ArgumentParser()
    for option in ['runtime', 'validator', 'config', 'pg-bin', 'management', 'ctl']:
        parser.add_argument('--' + option, required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='icell-management-', dir='/tmp') as scratch:
        work = Path(scratch)
        sock = work/'sock'; sock.mkdir(mode=0o700)
        data = work/'db'; pg_port = 55975
        core = None; manager = None; pg_started = False
        try:
            subprocess.run([str(args.pg_bin/'initdb'), '-D', str(data), '--auth-local=trust', '--auth-host=reject', '--no-locale'], check=True, stdout=subprocess.DEVNULL)
            subprocess.run([str(args.pg_bin/'pg_ctl'), '-D', str(data), '-l', str(work/'pg.log'), '-o', f'-k {sock} -h \'\' -p {pg_port}', '-w', 'start'], check=True, stdout=subprocess.DEVNULL)
            pg_started = True
            subprocess.run([str(args.pg_bin/'createdb'), '-h', str(sock), '-p', str(pg_port), 'icell_management_smoke'], check=True)
            config = json.loads(args.config.read_text())
            held = []; ports = {}
            try:
                for key in [*config['listen'], 'management']:
                    s = socket.socket(); s.bind(('127.0.0.1', 0)); held.append(s); ports[key] = s.getsockname()[1]
                    if key!='management': config['listen'][key]=f'127.0.0.1:{ports[key]}'
            finally:
                for s in held: s.close()
            config['planned']={}
            active=work/'active.json'; candidate=work/'candidate.json'; invalid=work/'invalid.json'; atomic_json(active,config)
            initial_hash=digest(active)
            token=work/'token'; fd=os.open(token,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,'w') as f: f.write(secrets.token_urlsafe(48))
            core_env=dict(os.environ)
            for field in ['ICELL_CONFIG','ICELL_DB_DSN_FILE','ICELL_MANAGEMENT_TOKEN_FILE','ICELL_MANAGEMENT_TOKEN']:
                core_env.pop(field,None)
            core_env['ICELL_DB_DSN']=f'host={sock} port={pg_port} dbname=icell_management_smoke user={os.environ["USER"]}'
            management_env=dict(core_env); management_env.pop('ICELL_DB_DSN',None);management_env['ICELL_MANAGEMENT_TOKEN_FILE']=str(token)
            manager_addr=f'127.0.0.1:{ports["management"]}';health=ports['runtime_health']
            def ctl(*args2):
                return subprocess.run([str(args.ctl.resolve()),'--server',manager_addr,*map(str,args2)],env=management_env,capture_output=True,timeout=8)
            def wait_status(generation,hash_value):
                limit=time.monotonic()+12
                while time.monotonic()<limit:
                    if core.poll() is not None or manager.poll() is not None: raise RuntimeError('test service stopped')
                    r=ctl('status')
                    if r.returncode==0:
                        obj=json.loads(r.stdout)
                        if obj.get('applied') is True and obj.get('desiredConfigHash')==hash_value and obj.get('readiness',{}).get('body',{}).get('configGeneration')==generation and obj['readiness']['body'].get('configHash')==hash_value:
                            return obj
                    time.sleep(.1)
                raise AssertionError('management did not report applied generation/hash')
            with open(work/'core.log','wb') as core_log, open(work/'management.log','wb') as mgmt_log:
                core=subprocess.Popen([str(args.runtime.resolve()),'--config',str(active)],env=core_env,stdout=core_log,stderr=core_log)
                wait_generation(health,1,initial_hash,core)
                manager=subprocess.Popen([str(args.management.resolve()),'--bind',manager_addr,'--core',f'127.0.0.1:{health}','--config',str(active),'--validator',str(args.validator.resolve())],env=management_env,stdout=mgmt_log,stderr=mgmt_log)
                wait_status(1,initial_hash)
                got=ctl('config-get');assert got.returncode==0
                # CLI prints one trailing newline after raw HTTP body; remove
                # exactly that newline, not original file whitespace.
                assert got.stdout[:-1]==active.read_bytes()
                etag='"'+initial_hash+'"';assert f'ETag: {etag}'.encode() in got.stderr
                changed=copy.deepcopy(config);changed['diameter']['mme_host']='mgmt-mme.icell.invalid';changed['diameter']['scscf_host']='mgmt-scscf.icell.invalid';changed['diameter']['charging_peer_host']='mgmt-pgw.icell.invalid'
                atomic_json(candidate,changed);desired=digest(candidate)
                accepted=ctl('config-put',candidate,etag);assert accepted.returncode==0, 'CLI permitted reload did not succeed'
                assert f'ETag: "{desired}"'.encode() in accepted.stderr
                assert active.read_bytes()==candidate.read_bytes()
                wait_status(2,desired)
                for service,field,app in [('hss_s6a','mme_host',16777251),('hss_cx','scscf_host',16777216),('ocs_diameter','charging_peer_host',4)]:
                    assert not new_handshake(ports[service],config['diameter'][field],app)
                    assert new_handshake(ports[service],changed['diameter'][field],app)
                bad=copy.deepcopy(changed);bad['network']['tac']=42;atomic_json(invalid,bad)
                rejected=ctl('config-put',invalid,'"'+desired+'"');assert rejected.returncode!=0
                assert digest(active)==desired;wait_status(2,desired)
                malformed=work/'malformed.json';malformed.write_text('{broken')
                rejected=ctl('config-put',malformed,'"'+desired+'"');assert rejected.returncode!=0
                assert digest(active)==desired;wait_status(2,desired)
                stale=ctl('config-put',candidate,etag);assert stale.returncode!=0
                assert digest(active)==desired;wait_status(2,desired)
                print('PASS actual Management + icellctl raw GET/ETag; approved peer reload applied at generation 2 and exact SHA256; immutable/malformed/stale PUTs denied; HSS S6a/Cx/OCS enforce new peers')
        finally:
            stop(manager);stop(core)
            if pg_started:
                subprocess.run([str(args.pg_bin/'pg_ctl'),'-D',str(data),'-m','fast','-w','stop'],check=True,stdout=subprocess.DEVNULL)
                assert subprocess.run([str(args.pg_bin/'pg_ctl'),'-D',str(data),'status'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode!=0
            print('Private Management, Core and PostgreSQL terminated; temporary token/config removed')

if __name__=='__main__':main()
