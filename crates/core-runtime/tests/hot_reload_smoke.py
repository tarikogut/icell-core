#!/usr/bin/env python3
"""Real local PostgreSQL/runtime reload test, no live network, no existing DB.
Requires compiled icell-core and icell-config-reload-check plus local PG tools.
All temporary files, processes and sockets are created and removed by this test.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def atomic_json(path, obj):
    tmp = path.with_suffix('.candidate')
    tmp.write_text(json.dumps(obj, indent=2) + '\n')
    os.replace(tmp, path)


def state(port):
    with urllib.request.urlopen(f'http://127.0.0.1:{port}/readyz', timeout=2) as r:
        return json.load(r)


def wait_generation(port, n, hash_value, process):
    limit = time.monotonic() + 12
    while time.monotonic() < limit:
        if process.poll() is not None:
            raise RuntimeError('runtime stopped unexpectedly')
        try:
            response = state(port)
            if response['configGeneration'] == n and response['configHash'] == hash_value:
                return
        except (OSError, KeyError, ValueError):
            pass
        time.sleep(0.1)
    raise AssertionError('expected config snapshot not ready')


def avp(code, data, mandatory=True):
    length = len(data) + 8
    return struct.pack('!I', code) + bytes([0x40 if mandatory else 0]) + length.to_bytes(3, 'big') + data + bytes((-length) % 4)


def cer(host, app):
    fields = [avp(264, host.encode('ascii')), avp(296, b'icell.invalid'),
              avp(257, bytes([0, 1, 127, 0, 0, 1])), avp(266, bytes(4)),
              avp(269, b'iCell synthetic hot reload test', False)]
    if app == 4:
        fields += [avp(258, struct.pack('!I', app))]
    else:
        fields += [avp(260, avp(266, struct.pack('!I', 10415)) + avp(258, struct.pack('!I', app)))]
    payload = b''.join(fields)
    return bytes([1]) + (20 + len(payload)).to_bytes(3, 'big') + bytes([0x80]) + (257).to_bytes(3, 'big') + struct.pack('!III', 0, 1, 2) + payload


def read_exact(stream, n):
    value = b''
    while len(value) < n:
        part = stream.recv(n - len(value))
        if not part:
            break
        value += part
    return value


def handshake(stream, host, app):
    try:
        stream.sendall(cer(host, app))
        prefix = read_exact(stream, 4)
        if not prefix:
            return False
        assert prefix[0] == 1
        frame = prefix + read_exact(stream, int.from_bytes(prefix[1:], 'big') - 4)
        if len(frame) < 20 or frame[4] & 0x80 or int.from_bytes(frame[5:8], 'big') != 257:
            return False
        cursor = 20
        while cursor < len(frame):
            code = int.from_bytes(frame[cursor:cursor+4], 'big')
            n = int.from_bytes(frame[cursor+5:cursor+8], 'big')
            if n < 8 or cursor+n > len(frame):
                return False
            if code == 268:
                return frame[cursor+8:cursor+n] == (2001).to_bytes(4, 'big')
            cursor += (n+3)//4*4
        return False
    except (ConnectionResetError, BrokenPipeError):
        return False


def new_handshake(port, host, app):
    with socket.create_connection(('127.0.0.1', port), timeout=2) as s:
        s.settimeout(2)
        return handshake(s, host, app)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--runtime', required=True, type=Path)
    parser.add_argument('--validator', required=True, type=Path)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('--pg-bin', required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='icell-reload-', dir='/tmp') as scratch:
        work = Path(scratch)
        sock = work / 'sock'; sock.mkdir(mode=0o700)
        data = work / 'db'
        port = 55974  # isolated Unix socket, no TCP listener
        proc = None; pg_started = False
        try:
            subprocess.run([str(args.pg_bin/'initdb'), '-D', str(data), '--auth-local=trust', '--auth-host=reject', '--no-locale'], check=True, stdout=subprocess.DEVNULL)
            subprocess.run([str(args.pg_bin/'pg_ctl'), '-D', str(data), '-l', str(work/'pg.log'), '-o', f'-k {sock} -h \'\' -p {port}', '-w', 'start'], check=True, stdout=subprocess.DEVNULL)
            pg_started = True
            subprocess.run([str(args.pg_bin/'createdb'), '-h', str(sock), '-p', str(port), 'icell_reload_smoke'], check=True)
            config = json.loads(args.config.read_text())
            # Distinct ephemeral test listener ports, never claim standard services.
            held = []; ports = {}
            try:
                for key in config['listen']:
                    s = socket.socket(); s.bind(('127.0.0.1', 0)); held.append(s); ports[key] = s.getsockname()[1]
                    config['listen'][key] = f'127.0.0.1:{ports[key]}'
                config['planned'] = {}
            finally:
                for s in held: s.close()
            active = work/'active.json'; old = work/'old.json'; candidate = work/'candidate.json'; invalid = work/'invalid.json'
            atomic_json(active, config); old.write_bytes(active.read_bytes())
            environment = dict(os.environ)
            environment.pop('ICELL_DB_DSN_FILE', None); environment.pop('ICELL_CONFIG', None)
            environment['ICELL_DB_DSN'] = f'host={sock} port={port} dbname=icell_reload_smoke user={os.environ["USER"]}'
            with open(work/'runtime.log', 'wb') as log:
                proc = subprocess.Popen([str(args.runtime.resolve()), '--config', str(active)], env=environment, stdout=log, stderr=log)
                health = ports['runtime_health']; wait_generation(health, 1, digest(old), proc)
                assert new_handshake(ports['hss_s6a'], config['diameter']['mme_host'], 16777251)
                assert new_handshake(ports['hss_cx'], config['diameter']['scscf_host'], 16777216)
                assert new_handshake(ports['ocs_diameter'], config['diameter']['charging_peer_host'], 4)
                # Accepted old connection before the reload; delay CER until it
                # has observed the new config generation. It must retain old policy.
                established = socket.create_connection(('127.0.0.1', ports['hss_s6a']), timeout=2)
                established.settimeout(2)
                try:
                    time.sleep(0.15)
                    changed = copy.deepcopy(config)
                    changed['diameter']['mme_host'] = 'mme2.icell.invalid'
                    changed['diameter']['scscf_host'] = 'scscf2.icell.invalid'
                    changed['diameter']['charging_peer_host'] = 'pgw2.icell.invalid'
                    atomic_json(candidate, changed)
                    res = subprocess.run([str(args.validator.resolve()), '--current', str(old), '--candidate', str(candidate)], check=True, capture_output=True)
                    assert json.loads(res.stdout)['configHash'] == digest(candidate)
                    os.replace(candidate, active); new_hash = digest(active)
                    wait_generation(health, 2, new_hash, proc)
                    assert handshake(established, config['diameter']['mme_host'], 16777251)
                finally:
                    established.close()
                for service, field, app in [('hss_s6a','mme_host',16777251),('hss_cx','scscf_host',16777216),('ocs_diameter','charging_peer_host',4)]:
                    assert not new_handshake(ports[service], config['diameter'][field], app)
                    assert new_handshake(ports[service], changed['diameter'][field], app)
                bad = copy.deepcopy(changed); bad['network']['tac'] = 42
                atomic_json(invalid, bad)
                assert subprocess.run([str(args.validator.resolve()), '--current', str(active), '--candidate', str(invalid)], capture_output=True).returncode != 0
                os.replace(invalid, active);time.sleep(0.8)
                assert state(health)['configGeneration'] == 2 and state(health)['configHash'] == new_hash
                malformed = work/'malformed.json'; malformed.write_text('{not json'); os.replace(malformed, active); time.sleep(0.8)
                assert state(health)['configGeneration'] == 2 and state(health)['configHash'] == new_hash
                assert new_handshake(ports['hss_s6a'], changed['diameter']['mme_host'], 16777251)
                print('PASS raw hash/generation, HSS S6a/Cx + OCS new-peer reload, existing-connection snapshot, immutable/invalid LKG; no subscriber secrets or live traffic')
        finally:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
            if pg_started:
                subprocess.run([str(args.pg_bin/'pg_ctl'), '-D', str(data), '-m', 'fast', '-w', 'stop'], check=True, stdout=subprocess.DEVNULL)
                assert subprocess.run([str(args.pg_bin/'pg_ctl'), '-D', str(data), 'status'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0
            print('Private runtime and PostgreSQL terminated')


if __name__ == '__main__':
    main()
