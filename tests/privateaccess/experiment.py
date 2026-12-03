"""Loopback-only official frp 0.72.0 protocol experiment; no product imports.
Run: PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests/privateaccess -v
Raw payloads/configs stay in memory or a mode-0700 TemporaryDirectory, never Git.
"""
import concurrent.futures
import hashlib
import http.server
import json
import os
import platform
from pathlib import Path
import secrets
import socket
import socketserver
import struct
import subprocess
import tempfile
import tarfile
import threading
import time

BASE = Path(os.environ.get('YQ_FRP_BIN_DIR', '/tmp/yunqiao-frp-v0.72.0/frp_0.72.0_linux_amd64'))
EXPECTED = {'frpc': '522352244a4872beaa0ad6fa136c8cc8d2e993e72bcf49f9c8a1d9683770d80e', 'frps': '4ad311e0630cf12945041143b926f515458836e896ff93c253d43c98cf304b89'}
OUT = Path(__file__).resolve().parents[1] / 'fixtures/privateaccess/result-v072.json'


def wait_for(fn, timeout=7):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if fn():
            return True
        time.sleep(.05)
    return False


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Lab:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.processes = []
        self.servers = []
        self.ports = set()
        self.next_port = 37400
        self.events = []
        self.lock = threading.RLock()
        self.policy_present = True
        self.policy_expires = time.monotonic() + 120
        self.credentials = {x: secrets.token_hex(32) for x in ('provider-a', 'provider-b', 'visitor-a', 'visitor-b')}
        self.admission = secrets.token_hex(32)
        self.keys = {x: secrets.token_hex(32) for x in ('a', 'b')}
        self.sessions = {}
        self.counts = {'a': 0, 'b': 0}
        self.active_targets = 0
        self.target_connections = 0
        self.results = {'scope': 'local_loopback_logical_identities_only', 'platform': platform.system() + '/' + platform.machine(), 'sampled_at_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'checks': {}, 'binaries': {}, 'xtcp_direct': 'not_run', 'archive_integrity': 'verified_sha256_and_members'}

    def port(self):
        while self.next_port <= 37599:
            p = self.next_port
            self.next_port += 1
            try:
                with socket.socket() as s:
                    s.bind(('127.0.0.1', p))
            except OSError:
                continue
            self.ports.add(p)
            return p
        raise RuntimeError('No free loopback port in assigned range')

    def serve(self, server):
        self.servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def plugin(self):
        lab = self
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                payload = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                op, content = payload['op'], payload['content']
                accepted, reason, identity = False, 'invalid_identity', None
                with lab.lock:
                    if op == 'Login':
                        metadata = content.get('metas') or {}
                        identity = metadata.get('identity')
                        role = metadata.get('role')
                        accepted = identity in lab.credentials and secrets.compare_digest(metadata.get('credential', ''), lab.credentials.get(identity, 'missing')) and role == identity.split('-')[0] and content.get('user') == identity
                        if accepted:
                            accepted = lab.policy_present and time.monotonic() < lab.policy_expires
                            reason = 'allowed' if accepted else ('policy_missing' if not lab.policy_present else 'policy_expired')
                    elif op == 'NewProxy':
                        user = content.get('user') or {}
                        metadata = user.get('metas') or {}
                        identity = metadata.get('identity')
                        authenticated = identity in lab.credentials and secrets.compare_digest(metadata.get('credential', ''), lab.credentials.get(identity, 'missing')) and metadata.get('role') == identity.split('-')[0] and user.get('user') == identity
                        if authenticated and user.get('run_id'):
                            lab.sessions[user['run_id']] = identity
                        suffix = identity[-1:] if identity else ''
                        accepted = authenticated and identity in ('provider-a', 'provider-b') and content.get('proxy_type') == 'stcp' and content.get('proxy_name') == identity + '.grant-' + suffix and lab.policy_present and time.monotonic() < lab.policy_expires
                        reason = 'allowed' if accepted else 'proxy_policy_denied'
                    user_record = content.get('user') if isinstance(content.get('user'), dict) else {}
                    event = {'seq': len(lab.events) + 1, 'op': op, 'identity': identity, 'allowed': accepted, 'reason': reason, 'fields': sorted(content), 'metadata_fields': sorted((content.get('metas') or {}).keys()), 'user_fields': sorted(user_record), 'run_id_present': bool(content.get('run_id') or user_record.get('run_id')), 'proxy_name': content.get('proxy_name')}
                    lab.events.append(event)
                response = json.dumps({'reject': not accepted, 'reject_reason': reason, 'unchange': True}).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(response)))
                self.end_headers()
                self.wfile.write(response)
        self.plugin_port = self.port()
        self.plugin_server = http.server.ThreadingHTTPServer(('127.0.0.1', self.plugin_port), Handler)
        self.serve(self.plugin_server)

    def target(self, label):
        lab = self
        class Echo(socketserver.BaseRequestHandler):
            def handle(self):
                lab.handle_target(self.request, label)
        p = self.port()
        self.serve(Server(('127.0.0.1', p), Echo))
        return p

    def handle_target(self, request, label):
        with self.lock:
            self.active_targets += 1
            self.target_connections += 1
        request.settimeout(2)
        data = b''
        try:
            while len(data) < 128:
                chunk = request.recv(128 - len(data))
                if not chunk:
                    break
                data += chunk
                with self.lock:
                    self.counts[label] += len(chunk)
            if data:
                request.sendall(label.encode() + b':' + data)
        except OSError:
            pass
        finally:
            with self.lock:
                self.active_targets -= 1

    def launch(self, binary, config):
        process_dir = self.directory / ('process-' + str(len(self.processes)))
        process_dir.mkdir(mode=0o700)
        path = process_dir / 'frp.toml'
        path.write_text(config)
        path.chmod(0o600)
        # Output is ephemeral; do not persist or return secret-bearing errors.
        verified = subprocess.run([str(BASE / binary), 'verify', '-c', str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.results.setdefault('config_verify', []).append({'binary': binary, 'exit_code': verified.returncode})
        assert verified.returncode == 0, 'fixed-version configuration verify failed'
        proc = subprocess.Popen([str(BASE / binary), '-c', str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=process_dir)
        self.processes.append(proc)
        return proc

    def client(self, identity, server_port, extra='', credential=None, role=None, admission=None):
        conf = f'''serverAddr = "127.0.0.1"
serverPort = {server_port}
user = "{identity}"
loginFailExit = true
transport.tcpMux = false
auth.method = "token"
auth.token = "{self.admission if admission is None else admission}"
metadatas.identity = "{identity}"
metadatas.role = "{role or identity.split('-')[0]}"
metadatas.credential = "{self.credentials[identity] if credential is None else credential}"
log.to = "console"
log.level = "error"
''' + extra
        return self.launch('frpc', conf)

    def provider(self, label, server_port, target, name=None, identity=None):
        identity = identity or 'provider-' + label
        return self.client(identity, server_port, f'''[[proxies]]
name = "{name or ('grant-' + label)}"
type = "stcp"
allowUsers = ["visitor-{label}"]
secretKey = "{self.keys[label]}"
localIP = "127.0.0.1"
localPort = {target}
''')

    def visitor(self, label, server_port, key=None, server_user=None, name=None, client_identity=None):
        bind = self.port()
        proc = self.client(client_identity or ('visitor-' + label), server_port, f'''[[visitors]]
name = "visit-{bind}"
type = "stcp"
serverUser = "{server_user or ('provider-' + label)}"
serverName = "{name or ('grant-' + label)}"
secretKey = "{self.keys[label] if key is None else key}"
bindAddr = "127.0.0.1"
bindPort = {bind}
''')
        assert wait_for(lambda: self.listening(bind)), 'visitor listener failed'
        return proc, bind

    @staticmethod
    def listening(p):
        try:
            with socket.create_connection(('127.0.0.1', p), .1):
                return True
        except OSError:
            return False

    def targets_idle(self):
        with self.lock:
            return self.active_targets == 0

    def target_snapshot(self):
        # A full target timeout with no active handler or new connection is a
        # bounded completion barrier, not an inference from client timeout.
        deadline = time.monotonic() + 6
        stable_since = time.monotonic()
        previous = None
        while time.monotonic() < deadline:
            with self.lock:
                current = (self.active_targets, self.target_connections, tuple(self.counts.items()))
                counts = dict(self.counts)
            if current != previous or current[0]:
                stable_since = time.monotonic()
                previous = current
            if not current[0] and time.monotonic() - stable_since >= 2.2:
                return counts
            time.sleep(.02)
        raise AssertionError('target completion barrier did not settle')

    def challenge(self, p, label):
        data = secrets.token_bytes(128)
        try:
            with socket.create_connection(('127.0.0.1', p), 1) as s:
                s.settimeout(1)
                s.sendall(data)
                received = b''
                while len(received) < len(data) + 2:
                    chunk = s.recv(512)
                    if not chunk:
                        break
                    received += chunk
            return received == label.encode() + b':' + data
        except OSError:
            return False

    @staticmethod
    def raw_read(sock, count):
        data = b''
        while len(data) < count:
            chunk = sock.recv(count - len(data))
            if not chunk:
                raise RuntimeError('incomplete native frame')
            data += chunk
        return data

    @classmethod
    def raw_exchange(cls, sock, kind, payload):
        data = json.dumps(payload).encode()
        sock.sendall(kind + struct.pack('>q', len(data)) + data)
        header = cls.raw_read(sock, 9)
        size = struct.unpack('>q', header[1:])[0]
        assert 0 < size <= 10240
        return header[:1], json.loads(cls.raw_read(sock, size))

    def raw_visitors(self, server_port):
        timestamp = int(time.time())
        # Native protocol only, independent of official frpc Login behavior.
        with socket.create_connection(('127.0.0.1', server_port), 2) as control:
            control.settimeout(2)
            kind, login = self.raw_exchange(control, b'o', {
                'version': '0.72.0', 'user': 'visitor-a', 'timestamp': timestamp,
                'privilege_key': hashlib.md5((self.admission + str(timestamp)).encode()).hexdigest(),
                'metas': {'identity': 'visitor-a', 'role': 'visitor', 'credential': self.credentials['visitor-a']},
                'pool_count': 1,
            })
            assert kind == b'1' and not login.get('error') and login.get('run_id'), 'native Login positive control failed'
            signature = hashlib.md5((self.keys['a'] + str(timestamp)).encode()).hexdigest()
            request = {'proxy_name': 'provider-a.grant-a', 'timestamp': timestamp, 'sign_key': signature, 'use_encryption': False, 'use_compression': False}
            for anonymous in (False, True):
                before = dict(self.counts)
                with socket.create_connection(('127.0.0.1', server_port), 2) as visitor:
                    visitor.settimeout(2)
                    payload = dict(request)
                    if not anonymous:
                        payload['run_id'] = login['run_id']
                    kind, response = self.raw_exchange(visitor, b'v', payload)
                    assert kind == b'3' and response.get('proxy_name') == request['proxy_name'], 'native visitor frame positive control failed'
                    if anonymous:
                        denied = bool(response.get('error'))
                        after = self.target_snapshot()
                        self.check('anonymous_visitor', denied and before == after, native_response_type='3', error_present=denied, target_bytes=sum(after.values()) - sum(before.values()), target_deltas={x: after[x] - before[x] for x in before}, target_barrier='idle_and_stable_2.2s', correct_signature=True, run_id_omitted=True)
                    else:
                        assert not response.get('error'), 'authenticated native visitor positive control rejected'
                        data = secrets.token_bytes(128)
                        visitor.sendall(data)
                        received = self.raw_read(visitor, 130)
                        self.check('raw_visitor_positive', received == b'a:' + data, native_response_type='3', target_bytes=self.counts['a'] - before['a'], correct_signature=True)

    def check(self, name, passed, **evidence):
        self.results['checks'][name] = {'passed': bool(passed), **evidence}

    def stop(self, proc):
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)

    def cleanup(self):
        for proc in reversed(self.processes):
            self.stop(proc)
        for server in self.servers:
            server.shutdown()
            server.server_close()
        released = True
        for p in self.ports:
            try:
                with socket.socket() as s:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind(('127.0.0.1', p))
            except OSError:
                released = False
        self.results['cleanup'] = {'all_processes_reaped': all(p.poll() is not None for p in self.processes), 'all_ports_released': released, 'process_count': len(self.processes), 'processes': [{'pid': p.pid, 'exit_code': p.poll()} for p in self.processes], 'ports': sorted(self.ports)}

    def execute(self):
        archive = Path(__file__).resolve().parents[2] / 'dist/frp_0.72.0_linux_amd64.tar.gz.api'
        archive_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        assert archive_digest == 'daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804'
        assert archive.stat().st_size == 14564595
        members = {}
        with tarfile.open(archive, 'r:gz') as package:
            for binary in EXPECTED:
                member = package.extractfile('frp_0.72.0_linux_amd64/' + binary)
                digest = hashlib.sha256(member.read()).hexdigest()
                assert digest == EXPECTED[binary]
                members[binary] = digest
        self.results['archive'] = {'sha256': archive_digest, 'size': archive.stat().st_size, 'members_sha256': members, 'metadata_reference': 'GitHub metadata SHA256 and size supplied by lead'}
        for binary in EXPECTED:
            path = BASE / binary
            version = subprocess.check_output([str(path), '--version'], text=True).strip()
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            assert version == '0.72.0' and digest == EXPECTED[binary]
            self.results['binaries'][binary] = {'version': version, 'sha256': digest, 'size': path.stat().st_size}
        self.plugin()
        targets = {x: self.target(x) for x in ('a', 'b')}
        instances = {}
        for label in ('a', 'b'):
            p = self.port()
            instances[label] = p
            self.launch('frps', f'''bindAddr = "127.0.0.1"
bindPort = {p}
proxyBindAddr = "127.0.0.1"
transport.tcpMux = false
auth.method = "token"
auth.token = "{self.admission}"
log.level = "error"
[[httpPlugins]]
name = "private-lab"
addr = "127.0.0.1:{self.plugin_port}"
path = "/"
ops = ["Login", "NewProxy"]
''')
            assert wait_for(lambda: self.listening(p))
        providers = {x: self.provider(x, instances[x], targets[x]) for x in ('a', 'b')}
        assert wait_for(lambda: sum(e['op'] == 'NewProxy' and e['allowed'] for e in self.events) == 2), 'provider registration not accepted'
        binds = {x: self.visitor(x, instances[x])[1] for x in ('a', 'b')}
        self.results['routing'] = [{'provider': 'provider-' + x, 'device': 'logical-device-' + x, 'client': 'visitor-' + x, 'grant': 'grant-' + x, 'instance': 'private-instance-' + x, 'endpoint': '127.0.0.1:' + str(instances[x]), 'serverUser': 'provider-' + x, 'serverName': 'grant-' + x, 'epoch': 1, 'revision': 1, 'target': '127.0.0.1:' + str(targets[x]), 'visitor_bind': '127.0.0.1:' + str(binds[x])} for x in ('a', 'b')]
        for x in ('a', 'b'):
            before = self.counts[x]
            self.check('stcp_' + x, self.challenge(binds[x], x), target_bytes=self.counts[x] - before, challenge_bytes=128)
        with concurrent.futures.ThreadPoolExecutor(2) as executor:
            outcomes = list(executor.map(lambda x: self.challenge(binds[x], x), ('a', 'b')))
        self.check('concurrent_isolation', all(outcomes), exact_target_echo=outcomes)
        self.raw_visitors(instances['a'])
        for name, kwargs in [('wrong_secret', {'key': secrets.token_hex(32)}), ('wrong_server_user', {'server_user': 'provider-b'}), ('wrong_server_name', {'name': 'absent'}), ('cross_instance', {}), ('cross_visitor', {'client_identity': 'visitor-b'})]:
            before = dict(self.counts)
            proc, bind = self.visitor('a', instances['b' if name == 'cross_instance' else 'a'], **kwargs)
            ok = self.challenge(bind, 'a')
            self.stop(proc)
            after = self.target_snapshot()
            self.check(name, not ok and before == after, target_bytes=sum(after.values()) - sum(before.values()), target_deltas={x: after[x] - before[x] for x in before}, target_barrier='idle_and_stable_2.2s')
        for name, kwargs in [('wrong_metadata', {'credential': 'incorrect'}), ('wrong_role', {'role': 'provider'}), ('wrong_admission', {'admission': 'incorrect'})]:
            before = dict(self.counts)
            proc = self.client('visitor-a', instances['a'], **kwargs)
            exited = wait_for(lambda: proc.poll() is not None)
            after = self.target_snapshot()
            self.check(name, exited and proc.returncode != 0 and before == after, client_exit=proc.poll(), target_bytes=sum(after.values()) - sum(before.values()), target_deltas={x: after[x] - before[x] for x in before}, target_barrier='idle_and_stable_2.2s')
        for name, identity, proxy_name in [('visitor_new_proxy', 'visitor-a', 'grant-a'), ('forged_provider', 'provider-a', 'grant-b')]:
            before = len(self.events)
            counts_before = dict(self.counts)
            proc = self.provider('a', instances['a'], targets['a'], name=proxy_name, identity=identity)
            found = wait_for(lambda: any(e['op'] == 'NewProxy' and e['identity'] == identity and not e['allowed'] for e in self.events[before:]))
            self.stop(proc)
            after = self.target_snapshot()
            self.check(name, found and counts_before == after, target_bytes=sum(after.values()) - sum(counts_before.values()), target_deltas={x: after[x] - counts_before[x] for x in after}, target_barrier='idle_and_stable_2.2s')
        for name in ('policy_missing', 'policy_expired'):
            self.policy_present = name != 'policy_missing'
            self.policy_expires = time.monotonic() - 1
            proc = self.client('visitor-a', instances['a'])
            exited = wait_for(lambda: proc.poll() is not None)
            self.check(name, exited and proc.returncode != 0, client_exit=proc.poll())
        self.policy_present = True
        self.policy_expires = time.monotonic() + 120
        first_ids = {rid for rid, identity in self.sessions.items() if identity == 'provider-a'}
        self.stop(providers['a'])
        time.sleep(.2)
        self.provider('a', instances['a'], targets['a'])
        changed = wait_for(lambda: bool({rid for rid, identity in self.sessions.items() if identity == 'provider-a'} - first_ids))
        self.check('run_id_lifecycle', changed and all(first_ids), initial_nonempty=bool(first_ids) and all(bool(x) for x in first_ids), distinct_on_restart=changed)
        # Fixed-version parser check only; never claim a real XTCP connection.
        config = self.directory / 'xtcp-verify.toml'
        config.write_text(f'''serverAddr = "127.0.0.1"
serverPort = {instances['a']}
[[visitors]]
name = "xtcp"
type = "xtcp"
serverName = "grant-a"
serverUser = "provider-a"
secretKey = "{self.keys['a']}"
bindAddr = "127.0.0.1"
bindPort = {self.port()}
fallbackTo = "stcp"
fallbackTimeoutMs = 3000
[[visitors]]
name = "stcp"
type = "stcp"
serverName = "grant-a"
serverUser = "provider-a"
secretKey = "{self.keys['a']}"
bindAddr = "127.0.0.1"
bindPort = -1
''')
        config.chmod(0o600)
        verified = subprocess.run([str(BASE / 'frpc'), 'verify', '-c', str(config)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.check('verify_xtcp_fallback', verified.returncode == 0, exit_code=verified.returncode, fallbackTimeoutMs=3000, stcp_bindPort=-1, scope='parser_only')
        self.plugin_server.shutdown()
        self.plugin_server.server_close()
        self.servers.remove(self.plugin_server)
        proc = self.client('visitor-b', instances['b'])
        exited = wait_for(lambda: proc.poll() is not None)
        self.check('plugin_offline', exited and proc.returncode != 0, client_exit=proc.poll())
        self.results['events'] = self.events
        self.results['target_bytes'] = dict(self.counts)


def run():
    with tempfile.TemporaryDirectory(prefix='yq-private-v072-') as directory:
        lab = Lab(directory)
        try:
            lab.execute()
        finally:
            lab.results['events'] = lab.events
            lab.cleanup()
            OUT.parent.mkdir(parents=True, exist_ok=True)
            OUT.write_text(json.dumps(lab.results, indent=2, ensure_ascii=False) + '\n')
        return lab.results


if __name__ == '__main__':
    result = run()
    print(json.dumps({'checks': result['checks'], 'cleanup': result['cleanup']}, indent=2))
    raise SystemExit(not all(x['passed'] for x in result['checks'].values()))
