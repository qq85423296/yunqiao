#!/usr/bin/env python3
"""Offline dry-run tests for signed-update installation integration.

The supervisor mock records argv and generated JSON only. It does not verify a
signature, extract a package, execute a release, open a listener, or prove that
an application is healthy. The systemctl mock records read-only state queries;
no real service or real root installation directory is touched.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unittest

PROJECT = Path(__file__).resolve().parents[1]
SETUP = PROJECT / "scripts/setup-autoupdate.sh"
LEGACY_INSTALLER = PROJECT / "scripts/install-manager.sh"
TEMPLATES = PROJECT / "packaging/autoupdate"
PUBLIC_KEY = base64.b64encode(bytes(range(32))).decode("ascii").rstrip("=")

SUPERVISOR_MOCK = r'''#!/usr/bin/env python3
import json
import os
import sys

entry = {"argv": sys.argv[1:]}
if len(sys.argv) > 1 and sys.argv[1] == "init":
    config_path = sys.argv[sys.argv.index("-config") + 1]
    with open(config_path, "r", encoding="utf-8") as source:
        entry["config"] = json.load(source)
with open(os.environ["MOCK_SUPERVISOR_LOG"], "a", encoding="utf-8") as output:
    output.write(json.dumps(entry, ensure_ascii=False) + "\n")
'''

SYSTEMCTL_MOCK = r'''#!/usr/bin/env python3
import json
import os
import sys

with open(os.environ["MOCK_SYSTEMCTL_LOG"], "a", encoding="utf-8") as output:
    output.write(json.dumps({"argv": sys.argv[1:]}) + "\n")
state = os.environ.get("MOCK_SYSTEMCTL_STATE", "inactive")
print(state)
raise SystemExit(0 if state == "active" else 3)
'''


class AutoUpdateInstallTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="yunqiao-autoupdate-install-test-")
        self.base = Path(self.temporary.name)
        self.downloads = self.base / "downloaded files; not shell code"
        self.downloads.mkdir()
        self.config_parent = self.base / "config parent with spaces"
        self.config_parent.mkdir()
        self.mock_bin = self.base / "mock commands"
        self.mock_bin.mkdir()

        # These deliberately exercise quoting without creating a service path.
        self.root = self.base / "root with spaces 'single' \"double\" $dollar `tick`"
        self.data = self.base / "external data with spaces \"quoted\""
        self.config = self.config_parent / "supervisor 'config' $.json"
        self.child_uid = 65534 if os.getuid() == 0 else os.getuid()
        self.child_gid = 65534 if os.getgid() == 0 else os.getgid()
        self.package = self.downloads / "package with spaces.tar.gz"
        self.manifest = self.downloads / "update manifest.json"
        self.signature = self.downloads / "update manifest.sig"
        self.public_key_file = self.downloads / "verified public key.txt"
        self.supervisor = self.downloads / "trusted supervisor 'source'"

        self.package.write_bytes(b"fixture only: the mock does not inspect this package\n")
        self.manifest.write_bytes(b'{"fixture":"not-a-signed-manifest"}\n')
        self.signature.write_bytes(b"fixture-only-detached-signature")
        self.public_key_file.write_text(PUBLIC_KEY + "\n", encoding="ascii")
        self.write_executable(self.supervisor, SUPERVISOR_MOCK)
        self.write_executable(self.mock_bin / "systemctl", SYSTEMCTL_MOCK)

        self.supervisor_log = self.base / "supervisor calls.jsonl"
        self.systemctl_log = self.base / "systemctl calls.jsonl"
        self.env = os.environ.copy()
        self.env.update({
            "PATH": str(self.mock_bin) + os.pathsep + self.env.get("PATH", ""),
            "MOCK_SUPERVISOR_LOG": str(self.supervisor_log),
            "MOCK_SYSTEMCTL_LOG": str(self.systemctl_log),
            "MOCK_SYSTEMCTL_STATE": "inactive",
            "PYTHONDONTWRITEBYTECODE": "1",
        })

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def write_executable(path: Path, content: str) -> None:
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)

    @staticmethod
    def records(path: Path) -> list[dict]:
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def arguments(self, role: str = "manager", **overrides: object) -> list[str]:
        values: dict[str, object] = {
            "role": role,
            "package": self.package,
            "manifest": self.manifest,
            "signature": self.signature,
            "public-key-file": self.public_key_file,
            "supervisor": self.supervisor,
            "root": self.root,
            "data-dir": self.data,
            "config": self.config,
            "uid": self.child_uid,
            "gid": self.child_gid,
        }
        values.update(overrides)
        result = ["--role", role]
        for option in (
            "package", "manifest", "signature", "public-key-file", "supervisor",
            "root", "data-dir", "config", "uid", "gid",
        ):
            result.extend(("--" + option, str(values[option])))
        return result

    def run_setup(self, role: str = "manager", state: str = "inactive", **overrides: object) -> subprocess.CompletedProcess[str]:
        env = self.env.copy()
        env["MOCK_SYSTEMCTL_STATE"] = state
        return subprocess.run(
            [str(SETUP), *self.arguments(role, **overrides)],
            cwd=PROJECT,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def assert_no_supervisor_call(self) -> None:
        self.assertEqual(self.records(self.supervisor_log), [])

    def assert_only_legacy_state_query(self, role: str) -> None:
        self.assertEqual(
            self.records(self.systemctl_log),
            [{"argv": ["is-active", f"yunqiao-{role}.service"]}],
        )

    def test_manager_success_exact_argv_config_and_stable_copy(self) -> None:
        result = self.run_setup("manager")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.records(self.supervisor_log)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["argv"], [
            "init", "-config", str(self.config),
            "-manifest", str(self.manifest),
            "-signature", str(self.signature),
            "-package", str(self.package),
        ])
        config = json.loads(self.config.read_text(encoding="utf-8"))
        self.assertEqual(set(config), {
            "root", "role", "data_dir", "public_key", "check_interval",
            "health_timeout", "stop_timeout", "child_uid", "child_gid", "args",
        })
        self.assertEqual(config, {
            "root": os.path.normpath(str(self.root)),
            "role": "manager",
            "data_dir": os.path.normpath(str(self.data)),
            "public_key": PUBLIC_KEY,
            "check_interval": "6h",
            "health_timeout": "30s",
            "stop_timeout": "15s",
            "child_uid": self.child_uid,
            "child_gid": self.child_gid,
            "args": [
                "-db-path", "{data}/manager.db",
                "-frps-binary", "{release}/bin/frps",
                "-work-dir", "{data}/work",
            ],
        })
        self.assertEqual(calls[0]["config"], config)
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)
        stable = self.root / "libexec/yunqiao-supervisor"
        self.assertEqual(stable.read_bytes(), self.supervisor.read_bytes())
        self.assertEqual(stat.S_IMODE(stable.stat().st_mode), 0o755)
        self.assertEqual(self.package.read_bytes(), b"fixture only: the mock does not inspect this package\n")
        self.assert_only_legacy_state_query("manager")
        self.assertIn("no service was enabled, started, stopped, or disabled", result.stdout)

    def test_connector_success_uses_external_data_and_release_engine(self) -> None:
        result = self.run_setup("connector")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        config = json.loads(self.config.read_text(encoding="utf-8"))
        self.assertEqual(config["role"], "connector")
        self.assertEqual(config["args"], [
            "-data-dir", "{data}",
            "-platform", "linux",
            "-frpc-binary", "{release}/bin/frpc",
        ])
        self.assertFalse(any("yunqiao-connector" in item for item in config["args"]))
        self.assert_only_legacy_state_query("connector")

    def test_existing_config_is_never_overwritten_or_followed(self) -> None:
        for symlink in (False, True):
            with self.subTest(symlink=symlink):
                config = self.config_parent / ("config-link.json" if symlink else "config-existing.json")
                target = self.base / ("target-link.txt" if symlink else "target-existing.txt")
                target.write_bytes(b"original trusted bytes\n")
                if symlink:
                    config.symlink_to(target)
                else:
                    config.write_bytes(b"original config bytes\n")
                result = self.run_setup(config=config)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Config already exists", result.stderr)
                self.assertEqual(target.read_bytes(), b"original trusted bytes\n")
                if not symlink:
                    self.assertEqual(config.read_bytes(), b"original config bytes\n")
                self.assert_no_supervisor_call()

    def test_old_root_and_existing_stable_binary_fail_closed(self) -> None:
        self.root.mkdir()
        old_state = self.root / "state.json"
        old_state.write_bytes(b"old state must survive\n")
        result = self.run_setup()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("existing/old layout", result.stderr)
        self.assertEqual(old_state.read_bytes(), b"old state must survive\n")
        self.assert_no_supervisor_call()

        second_root = self.base / "second root"
        (second_root / "libexec").mkdir(parents=True)
        stable = second_root / "libexec/yunqiao-supervisor"
        stable.write_bytes(b"do not replace this binary\n")
        result = self.run_setup(root=second_root, config=self.config_parent / "second.json")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("libexec is not empty", result.stderr)
        self.assertEqual(stable.read_bytes(), b"do not replace this binary\n")
        self.assert_no_supervisor_call()

    def test_active_or_unknown_legacy_service_blocks_before_writes(self) -> None:
        for state in ("active", "activating", "offline", ""):
            with self.subTest(state=state):
                root = self.base / f"root-{state or 'empty'}"
                config = self.config_parent / f"config-{state or 'empty'}.json"
                result = self.run_setup(state=state, root=root, config=config)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(root.exists())
                self.assertFalse(config.exists())
                self.assert_no_supervisor_call()
        calls = self.records(self.systemctl_log)
        self.assertEqual(len(calls), 4)
        for call in calls:
            self.assertEqual(call["argv"], ["is-active", "yunqiao-manager.service"])

    def test_nested_root_data_and_untrusted_config_locations_are_rejected(self) -> None:
        cases = (
            {"data-dir": self.root / "data inside root"},
            {"root": self.data / "root inside data"},
            {"config": self.data / "config inside data.json"},
            {"config": self.root / "config inside root.json"},
        )
        for index, override in enumerate(cases):
            with self.subTest(index=index):
                result = self.run_setup(**override)
                self.assertNotEqual(result.returncode, 0)
                self.assert_no_supervisor_call()

    def test_unclean_and_symlink_root_paths_fail_before_writes(self) -> None:
        cases = [str(self.root) + "/", str(self.base / "unused" / ".." / "unclean-root")]
        for index, root in enumerate(cases):
            with self.subTest(kind="unclean", index=index):
                result = self.run_setup(root=root, config=self.config_parent / f"unclean-{index}.json")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("clean absolute path", result.stderr)
                self.assert_no_supervisor_call()

        actual = self.base / "actual root"
        actual.mkdir()
        alias = self.base / "root symlink"
        alias.symlink_to(actual, target_is_directory=True)
        config = self.config_parent / "symlink-root.json"
        result = self.run_setup(root=alias, config=config)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symlink component", result.stderr)
        self.assertEqual(list(actual.iterdir()), [])
        self.assertFalse(config.exists())
        self.assert_no_supervisor_call()

    def test_nonroot_cannot_name_another_uid_or_gid(self) -> None:
        if os.getuid() == 0:
            self.skipTest("this non-root identity check requires a non-root test process")
        for option, value in (("uid", os.getuid() + 1), ("gid", os.getgid() + 1)):
            with self.subTest(option=option):
                result = self.run_setup(**{option: value})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("only its own current UID and GID", result.stderr)
                self.assert_no_supervisor_call()

    def test_malformed_public_keys_do_not_reach_init(self) -> None:
        malformed = (
            PUBLIC_KEY + "=",
            base64.b64encode(bytes(31)).decode("ascii").rstrip("="),
            "*" * 43,
        )
        for value in malformed:
            with self.subTest(length=len(value)):
                self.public_key_file.write_text(value + "\n", encoding="ascii")
                result = self.run_setup(config=self.config_parent / f"bad-key-{len(value)}-{len(self.records(self.systemctl_log))}.json")
                self.assertNotEqual(result.returncode, 0)
                self.assert_no_supervisor_call()

    def test_existing_external_data_is_not_moved_or_populated(self) -> None:
        self.data.mkdir()
        sentinel = self.data / "existing database and credentials.txt"
        sentinel.write_bytes(b"existing data must remain byte-identical\n")
        result = self.run_setup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(list(self.data.iterdir()), [sentinel])
        self.assertEqual(sentinel.read_bytes(), b"existing data must remain byte-identical\n")

    def test_help_does_not_query_or_change_services(self) -> None:
        result = subprocess.run(
            [str(SETUP), "--help"], cwd=PROJECT, env=self.env,
            capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("--public-key-file", result.stdout)
        self.assertEqual(self.records(self.systemctl_log), [])
        self.assert_no_supervisor_call()

    def test_legacy_installer_always_fails_without_side_effects(self) -> None:
        forbidden_log = self.base / "forbidden commands.jsonl"
        forbidden_bin = self.base / "forbidden commands"
        forbidden_bin.mkdir()
        mock = """#!/bin/sh\nprintf '%s\\n' \"$0 $*\" >> \"$FORBIDDEN_COMMAND_LOG\"\nexit 99\n"""
        for command in ("curl", "wget", "pkill", "pgrep", "fuser", "tar", "systemctl", "sudo", "useradd"):
            self.write_executable(forbidden_bin / command, mock)
        env = self.env.copy()
        env.update({
            "PATH": str(forbidden_bin) + os.pathsep + self.env.get("PATH", ""),
            "FORBIDDEN_COMMAND_LOG": str(forbidden_log),
            "YUNQIAO_YES": "1",
            "YUNQIAO_VERSION": "v9.9.9",
        })
        result = subprocess.run(
            [str(LEGACY_INSTALLER)], cwd=PROJECT, env=env,
            capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(forbidden_log.exists())
        self.assertIn("setup-autoupdate.sh --help", result.stderr)
        self.assertIn("update-manifest.json", result.stderr)
        self.assertIn("update-manifest.sig", result.stderr)
        self.assertIn("independently trusted", result.stderr)
        legacy_source = LEGACY_INSTALLER.read_text(encoding="utf-8")
        for token in ("pkill", "pgrep", "fuser", "curl ", "wget ", "tar -"):
            self.assertNotIn(token, legacy_source)

    def test_autoupdate_units_are_independent_and_preserve_required_permissions(self) -> None:
        required = {
            "User=root",
            "Group=root",
            "ExecStart=\"@ROOT@/libexec/yunqiao-supervisor\" run -config \"@CONFIG@\"",
            "WorkingDirectory=\"@ROOT@\"",
            "ReadWritePaths=\"@ROOT@\" \"@DATA_DIR@\"",
            "Restart=on-failure",
            "KillMode=control-group",
            "NoNewPrivileges=true",
            "ProtectSystem=strict",
            "ProtectHome=true",
            "PrivateTmp=true",
            "CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_KILL CAP_SETGID CAP_SETUID CAP_SYS_PTRACE",
            "AmbientCapabilities=",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        }
        for role in ("manager", "connector"):
            with self.subTest(role=role):
                template_path = TEMPLATES / f"yunqiao-{role}-autoupdate.service"
                template = template_path.read_text(encoding="utf-8")
                lines = {line.strip() for line in template.splitlines() if line.strip() and not line.startswith("#")}
                self.assertTrue(required <= lines, required - lines)
                self.assertIn(f"EnvironmentFile=-/etc/yunqiao-{role}/{role}.env", lines)
                self.assertNotIn(f"ExecStart=/opt/yunqiao-{role}/scripts/run.sh", lines)
                self.assertFalse(any(line.startswith("ExecStop=") for line in lines))
                self.assertFalse(any(line.startswith("Conflicts=") for line in lines))
                self.assertFalse(re.search(r"^\s*(?:pkill|pgrep|fuser|systemctl\s+(?:start|stop|enable|disable))", template, re.M))
                self.assertEqual(stat.S_IMODE(template_path.stat().st_mode), 0o644)

    def test_documentation_does_not_claim_signed_online_release_or_fnos_support(self) -> None:
        document = (PROJECT / "docs/deployment/automatic-updates.md").read_text(encoding="utf-8")
        for text in (
            "不得宣称“线上已自动更新”", "fnOS 原生签名包与升级（当前不支持）",
            "数据库和外部数据不会随二进制回滚", "rollback_safe=true",
            "data_schema", "不得同时启动旧单元与新 autoupdate 单元",
            "CAP_DAC_OVERRIDE", "不用于读取业务数据库", "不继承 supervisor 的 permitted/effective capabilities",
            "CAP_SYS_PTRACE", "PTRACE_MODE_READ_FSCREDS", "CAP_KILL", "只用于向已核验的 child 及其私有 PGID 发送 SIGTERM/SIGKILL",
            "当前982环境未执行 root 专项",
            "假 supervisor **不验证真实签名", "不让 setup 自动 move",
        ):
            self.assertIn(text, document)
        readme = (PROJECT / "README.md").read_text(encoding="utf-8")
        self.assertIn("## 签名自动更新", readme)
        self.assertNotIn("## 一键安装管理中心", readme)
        self.assertNotRegex(readme, r"curl[^\n]*\|\s*sudo\s+bash")
        self.assertIn("显式 opt-in", readme)
        self.assertIn("docs/deployment/automatic-updates.md", readme)
        self.assertIn("YUNQIAO_RELEASE_SEQUENCE", readme)
        self.assertIn("签名 CLI 不能自动证明", readme)


if __name__ == "__main__":
    unittest.main(verbosity=2)
