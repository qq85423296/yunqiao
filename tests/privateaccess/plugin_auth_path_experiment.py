"""Loopback-only official frp v0.72.0 HTTP plugin secret-path experiment.

The unit tests import this module without opening sockets. The real experiment is
opt-in through the CLI and uses only the explicitly assigned 37050-37069 range.
No product package is imported and no raw callback, URL, process output, or secret
is included in the persisted evidence.
"""
import argparse
import datetime
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import platform
import secrets
import socket
import subprocess
import tempfile
import threading
import time


ENV_PLUGIN = "YUNQIAO_PRIVATE_PLUGIN"
ENV_ADMISSION = "YUNQIAO_PRIVATE_TOKEN"
ENV_CREDENTIAL = "YUNQIAO_PRIVATE_CREDENTIAL"
ENV_GRANT = "YUNQIAO_PRIVATE_GRANT_SECRET"
PLUGIN_PORT = 37050
FRPS_PORT = 37051
TARGET_PORT = 37052
ASSIGNED_PORTS = tuple(range(37050, 37070))
INSTANCE_ID = "plugin_auth_path_i"
EXPECTED_BINARIES = {
    "frpc": "522352244a4872beaa0ad6fa136c8cc8d2e993e72bcf49f9c8a1d9683770d80e",
    "frps": "4ad311e0630cf12945041143b926f515458836e896ff93c253d43c98cf304b89",
}
DEFAULT_BIN_DIR = Path("/tmp/yunqiao-frp-v0.72.0/frp_0.72.0_linux_amd64")
DEFAULT_OUTPUT = Path(__file__).resolve().parents[1] / "fixtures/privateaccess/plugin-auth-v072.json"
MAX_BODY = 64 << 10


class ExperimentFailure(RuntimeError):
    """A sanitized expected experiment failure."""


class NotRun(RuntimeError):
    """The assigned environment cannot run without interfering with others."""


def render_configs():
    server = f'''bindAddr = "127.0.0.1"
bindPort = {FRPS_PORT}
proxyBindAddr = "127.0.0.1"
transport.tcpMux = false
transport.tls.force = false
auth.method = "token"
auth.token = "{{{{ .Envs.{ENV_ADMISSION} }}}}"
log.to = "console"
log.level = "error"
log.disablePrintColor = true

[[httpPlugins]]
name = "private-access"
addr = "127.0.0.1:{PLUGIN_PORT}"
path = "/private-access/{INSTANCE_ID}/{{{{ .Envs.{ENV_PLUGIN} }}}}"
ops = ["Login"]
'''
    client = f'''serverAddr = "127.0.0.1"
serverPort = {FRPS_PORT}
user = "provider_device"
loginFailExit = true
transport.protocol = "tcp"
transport.tcpMux = false
auth.method = "token"
auth.token = "{{{{ .Envs.{ENV_ADMISSION} }}}}"
metadatas.purpose = "private-access"
metadatas.instance_id = "{INSTANCE_ID}"
metadatas.device_id = "device"
metadatas.client_id = "client"
metadatas.grant_id = "g1"
metadatas.role = "provider"
metadatas.epoch = "1"
metadatas.credential = "{{{{ .Envs.{ENV_CREDENTIAL} }}}}"
log.to = "console"
log.level = "error"
log.disablePrintColor = true

[[proxies]]
name = "grant_g1_s"
type = "stcp"
localIP = "127.0.0.1"
localPort = {TARGET_PORT}
secretKey = "{{{{ .Envs.{ENV_GRANT} }}}}"
allowUsers = ["visitor_client"]
'''
    return server, client


def environments(values):
    server = {
        ENV_PLUGIN: values["plugin"],
        ENV_ADMISSION: values["admission"],
    }
    client = {
        ENV_ADMISSION: values["admission"],
        ENV_CREDENTIAL: values["credential"],
        ENV_GRANT: values["grant"],
    }
    return server, client


def expected_path(instance_id, plugin_secret):
    return f"/private-access/{instance_id}/{plugin_secret}"


def path_matches(expected, actual):
    return secrets.compare_digest(expected, actual)


def json_type(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "unknown"


def describe_login(payload, expected_path_match):
    content = payload.get("content")
    return {
        "op": payload.get("op") if payload.get("op") == "Login" else "invalid",
        "expected_path_match": bool(expected_path_match),
        "envelope_key_types": {str(key): json_type(value) for key, value in sorted(payload.items())},
        "content_key_types": {str(key): json_type(value) for key, value in sorted(content.items())} if isinstance(content, dict) else {},
    }


def assert_secret_free(value, secret_values):
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True)
    for secret in tuple(secret_values):
        if secret and secret in encoded:
            raise AssertionError("secret material reached an output boundary")


def unavailable_ports(ports, socket_factory=socket.socket):
    conflicts = []
    for port in ports:
        try:
            with socket_factory() as sock:
                sock.bind(("127.0.0.1", port))
        except OSError:
            conflicts.append(port)
    return conflicts


def all_checks_passed(result):
    if result.get("failure") or result.get("temporary_directory_removed") is False:
        return False
    checks = result.get("checks") or {}
    if not checks or not all(check.get("passed") is True for check in checks.values()):
        return False
    cleanup = result.get("cleanup") or {}
    if cleanup.get("cleanup_errors", 0) != 0:
        return False
    return all(value is not False for value in cleanup.values() if isinstance(value, bool))


def binary_info(bin_dir, binary):
    path = Path(bin_dir) / binary
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    completed = subprocess.run(
        [str(path), "--version"],
        env={},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        timeout=5,
        check=False,
    )
    if completed.returncode != 0 or completed.stdout.strip() != "0.72.0" or digest != EXPECTED_BINARIES[binary]:
        raise ExperimentFailure("official_binary_mismatch")
    return {"version": "0.72.0", "sha256": digest, "size": path.stat().st_size}


def write_config(path, content):
    path = Path(path)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            descriptor = -1
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if path.stat().st_mode & 0o777 != 0o600:
        raise ExperimentFailure("unsafe_config_mode")


def verify_config(bin_dir, binary, config_path, env):
    argv = [str(Path(bin_dir) / binary), "verify", "--strict-config=true", "-c", str(config_path)]
    completed = subprocess.run(
        argv,
        env=dict(env),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
        check=False,
    )
    return argv, completed.returncode


def post_status(port, path):
    body = json.dumps({"version": "0.1.0", "op": "Login", "content": {}}).encode()
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("POST", path, body=body, headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        status = response.status
        response.read(1024)
        return status
    finally:
        connection.close()


class PluginState:
    def __init__(self, secret_path):
        self.secret_path = secret_path
        self.events = []
        self.lock = threading.Lock()
        self.callback_completed = threading.Event()

    def add_event(self, event):
        with self.lock:
            self.events.append(event)

    def snapshot(self):
        with self.lock:
            return list(self.events)


def plugin_handler(state):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def log_message(self, *args):
            return

        def respond(self, status, payload):
            encoded = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(encoded)
            self.wfile.flush()

        def do_POST(self):
            if not path_matches(state.secret_path, self.path.split("?", 1)[0]):
                self.respond(403, {"reject": True, "reject_reason": "forbidden", "unchange": True})
                return
            try:
                length = int(self.headers.get("Content-Length", "-1"))
                if length < 0 or length > MAX_BODY:
                    self.respond(400, {"reject": True, "reject_reason": "invalid_body", "unchange": True})
                    return
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict) or payload.get("version") != "0.1.0" or payload.get("op") != "Login" or not isinstance(payload.get("content"), dict):
                    self.respond(200, {"reject": True, "reject_reason": "invalid_callback", "unchange": True})
                    return
            except (ValueError, TypeError, json.JSONDecodeError, OSError):
                self.respond(400, {"reject": True, "reject_reason": "invalid_body", "unchange": True})
                return
            state.add_event(describe_login(payload, True))
            self.respond(200, {"reject": False, "unchange": True})
            state.callback_completed.set()

        def do_GET(self):
            self.respond(403, {"reject": True, "reject_reason": "forbidden", "unchange": True})

    return Handler


def start_plugin(secret_path):
    state = PluginState(secret_path)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", PLUGIN_PORT), plugin_handler(state))
    server.daemon_threads = False
    server.block_on_close = True
    thread = threading.Thread(target=server.serve_forever, name="plugin-auth-path", daemon=True)
    thread.start()
    return state, server, thread


def wait_for_frps(process, timeout=7):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise ExperimentFailure("frps_exited_before_ready")
        try:
            with socket.create_connection(("127.0.0.1", FRPS_PORT), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise ExperimentFailure("frps_ready_timeout")


def stop_process(process):
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=4)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=4)


def ports_released(ports):
    for port in ports:
        try:
            with socket.socket() as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def base_result():
    return {
        "schema": 1,
        "scope": "official_v0.72.0_loopback_http_plugin_env_path_only",
        "status": "fail",
        "sampled_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "platform": platform.system() + "/" + platform.machine(),
        "assigned_ports": {"first": 37050, "last": 37069, "precheck_count": len(ASSIGNED_PORTS)},
        "used_ports": [PLUGIN_PORT, FRPS_PORT],
        "checks": {},
        "login_events": [],
        "limitations": [
            "Login callback precedes native admission verification and is not connected or RunID authentication evidence.",
            "A secret URL path is a bearer capability and does not defend against root or same-UID readers.",
            "This experiment does not implement or validate latest-ledger authorization, visitor binding, data flow, or public reachability.",
        ],
    }


def run(output_path=DEFAULT_OUTPUT, bin_dir=None):
    output_path = Path(output_path)
    bin_dir = Path(bin_dir or os.environ.get("YQ_FRP_BIN_DIR", DEFAULT_BIN_DIR))
    result = base_result()
    values = {name: secrets.token_hex(32) for name in ("plugin", "admission", "credential", "grant")}
    wrong_plugin = secrets.token_hex(32)
    all_secret_values = list(values.values()) + [wrong_plugin]
    if len(set(all_secret_values)) != len(all_secret_values):
        raise ExperimentFailure("random_secret_collision")
    processes = []
    plugin_server = None
    plugin_thread = None
    plugin_state = None
    stage = "port_precheck"
    temporary_directory = None

    try:
        conflicts = unavailable_ports(ASSIGNED_PORTS)
        result["assigned_ports"]["conflicts"] = conflicts
        if conflicts:
            result["status"] = "not_run"
            result["failure"] = {"stage": stage, "kind": "assigned_port_conflict"}
            result["checks"]["port_precheck"] = {"passed": False, "conflict_count": len(conflicts)}
        else:
            result["checks"]["port_precheck"] = {"passed": True, "checked": len(ASSIGNED_PORTS)}
            stage = "binary_verification"
            result["binaries"] = {name: binary_info(bin_dir, name) for name in ("frpc", "frps")}
            server_env, client_env = environments(values)
            server_config, client_config = render_configs()
            secret_path = expected_path(INSTANCE_ID, values["plugin"])
            argv_server = [str(bin_dir / "frps"), "--strict-config=true", "-c", "private-frps.toml"]
            argv_client = [str(bin_dir / "frpc"), "--strict-config=true", "-c", "private-frpc.toml"]
            assert_secret_free([server_config, client_config, argv_server, argv_client], all_secret_values)
            result["checks"]["secret_isolation"] = {
                "passed": True,
                "plugin_bits": 256,
                "plugin_distinct_from_admission": values["plugin"] != values["admission"],
                "plugin_in_frps_env": server_env.get(ENV_PLUGIN) == values["plugin"],
                "plugin_in_frpc_env": ENV_PLUGIN in client_env or values["plugin"] in client_env.values(),
                "role_credentials_in_frps_env": ENV_CREDENTIAL in server_env or ENV_GRANT in server_env,
                "plaintext_secret_in_config_or_argv": False,
                "process_output": "discarded",
            }
            # Invert the two negative fields into the actual predicate immediately.
            isolation_ok = not result["checks"]["secret_isolation"]["plugin_in_frpc_env"] and not result["checks"]["secret_isolation"]["role_credentials_in_frps_env"]
            if not isolation_ok:
                raise ExperimentFailure("secret_environment_isolation")

            with tempfile.TemporaryDirectory(prefix="yq-plugin-auth-path-") as directory:
                temporary_directory = Path(directory)
                temporary_directory.chmod(0o700)
                if temporary_directory.stat().st_mode & 0o777 != 0o700:
                    raise ExperimentFailure("unsafe_temp_directory_mode")
                server_path = temporary_directory / "private-frps.toml"
                client_path = temporary_directory / "private-frpc.toml"
                write_config(server_path, server_config)
                write_config(client_path, client_config)
                result["checks"]["private_files"] = {"passed": True, "directory_mode": "0700", "config_modes": ["0600", "0600"]}

                stage = "official_config_verify"
                result["config_verify"] = []
                for binary, config_path, env in (("frps", server_path, server_env), ("frpc", client_path, client_env)):
                    argv, returncode = verify_config(bin_dir, binary, config_path, env)
                    assert_secret_free(argv, all_secret_values)
                    result["config_verify"].append({"binary": binary, "exit_code": returncode})
                    if returncode != 0:
                        raise ExperimentFailure("official_config_verify")

                stage = "direct_path_rejection"
                plugin_state, plugin_server, plugin_thread = start_plugin(secret_path)
                missing_status = post_status(PLUGIN_PORT, f"/private-access/{INSTANCE_ID}")
                wrong_status = post_status(PLUGIN_PORT, expected_path(INSTANCE_ID, wrong_plugin))
                result["checks"]["missing_secret_path_403"] = {"passed": missing_status == 403, "http_status": missing_status}
                result["checks"]["wrong_secret_path_403"] = {"passed": wrong_status == 403, "http_status": wrong_status}
                if missing_status != 403 or wrong_status != 403:
                    raise ExperimentFailure("direct_path_rejection")

                stage = "official_main"
                frps_argv = [str(bin_dir / "frps"), "--strict-config=true", "-c", str(server_path)]
                frps = subprocess.Popen(frps_argv, env=dict(server_env), cwd=directory, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                processes.append(("frps", frps))
                wait_for_frps(frps)
                frpc_argv = [str(bin_dir / "frpc"), "--strict-config=true", "-c", str(client_path)]
                frpc = subprocess.Popen(frpc_argv, env=dict(client_env), cwd=directory, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                processes.append(("frpc", frpc))
                if not plugin_state.callback_completed.wait(timeout=12):
                    raise ExperimentFailure("official_login_callback_timeout")
                events = plugin_state.snapshot()
                result["login_events"] = events
                callback_ok = len(events) == 1 and events[0]["op"] == "Login" and events[0]["expected_path_match"] is True
                result["checks"]["official_env_path_callback"] = {
                    "passed": callback_ok,
                    "callback_count": len(events),
                    "http_response_completed": True,
                    "expected_path_match": callback_ok,
                    "processes_alive_after_callback": frps.poll() is None and frpc.poll() is None,
                }
                if not callback_ok:
                    raise ExperimentFailure("official_env_path_callback")
    except NotRun:
        result["status"] = "not_run"
        result["failure"] = {"stage": stage, "kind": "not_run"}
    except Exception as error:
        result["status"] = "fail"
        result["failure"] = {"stage": stage, "kind": type(error).__name__}
        if isinstance(error, ExperimentFailure) and str(error):
            result["failure"]["check"] = str(error)
    finally:
        cleanup_errors = 0
        process_records = []
        for role, process in reversed(processes):
            try:
                stop_process(process)
            except Exception:
                cleanup_errors += 1
            process_records.append({"role": role, "exit_code": process.poll(), "reaped": process.poll() is not None})
        if plugin_server is not None:
            try:
                plugin_server.shutdown()
                plugin_server.server_close()
            except Exception:
                cleanup_errors += 1
        if plugin_thread is not None:
            plugin_thread.join(timeout=5)
        result["cleanup"] = {
            "processes": process_records,
            "all_processes_reaped": all(process.poll() is not None for _, process in processes),
            "plugin_thread_stopped": plugin_thread is None or not plugin_thread.is_alive(),
            "all_ports_released": ports_released((PLUGIN_PORT, FRPS_PORT)),
            "cleanup_errors": cleanup_errors,
        }
        result["temporary_directory_removed"] = temporary_directory is None or not temporary_directory.exists()
        result["login_events"] = plugin_state.snapshot() if plugin_state is not None else result["login_events"]
        result["checks"]["evidence_secret_free"] = {"passed": True}

    if result["status"] != "not_run":
        result["status"] = "pass" if all_checks_passed(result) else "fail"
    try:
        assert_secret_free(result, all_secret_values)
    except Exception:
        result = {"schema": 1, "status": "fail", "failure": {"stage": "evidence_redaction", "kind": "secret_scan"}}
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin-dir", default=os.environ.get("YQ_FRP_BIN_DIR", str(DEFAULT_BIN_DIR)))
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    arguments = parser.parse_args()
    result = run(arguments.output, arguments.bin_dir)
    print(json.dumps({"status": result["status"], "output": str(arguments.output), "checks": result.get("checks", {}), "cleanup": result.get("cleanup", {})}, sort_keys=True))
    if result["status"] == "pass":
        return 0
    if result["status"] == "not_run":
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
