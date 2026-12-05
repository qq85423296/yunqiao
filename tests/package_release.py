#!/usr/bin/env python3
"""Structural and real-archive checks for the Cloudbridge packaging scaffold.

With no arguments, source checks always run. Real compilation and package
inspection run only when both official frp archive variables name existing
files; otherwise that portion is an explicit SKIP. No substitute archives or
binaries are generated.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tarfile
import ast
import shutil
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ROOT / "packaging"
FNOS = PACKAGING / "fnos-connector"
ARCHIVE_LOCKS = {
    "amd64": ("frp_0.72.0_linux_amd64.tar.gz", "daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804", 62),
    "arm64": ("frp_0.72.0_linux_arm64.tar.gz", "02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf", 183),
}
HOOKS = (
    "main", "install_init", "install_callback", "config_init", "config_callback",
    "upgrade_init", "upgrade_callback", "uninstall_init", "uninstall_callback",
)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def parse_manifest_bytes(content: bytes) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw in content.decode("utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        require("=" in line, f"invalid manifest line: {raw}")
        key, value = line.split("=", 1)
        require(key.strip() not in result, f"duplicate manifest key: {key}")
        result[key.strip()] = value.strip()
    return result


def sha256_bytes(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_elf(content: bytes, arch: str, label: str) -> None:
    require(len(content) >= 20 and content[:4] == b"\x7fELF", f"{label}: not ELF")
    require(content[4:6] == b"\x02\x01", f"{label}: not little-endian ELF64")
    machine = struct.unpack_from("<H", content, 18)[0]
    require(machine == ARCHIVE_LOCKS[arch][2], f"{label}: machine {machine} does not match {arch}")


def check_no_temp_name(name: str) -> None:
    for component in Path(name).parts:
        require(component not in {".DS_Store", "__pycache__"}, f"temporary path in package: {name}")
        require(not component.endswith(("~", ".tmp", ".swp", ".pyc")), f"temporary path in package: {name}")


def test_required_sources() -> None:
    required = [
        "scripts/build_release.sh", "scripts/build_release.py", "tests/package_release.py",
        "cmd/yunqiao-release-sign/main.go", "cmd/yunqiao-release-sign/packages.go",
        "packaging/autoupdate/yunqiao-manager-autoupdate.service", "packaging/autoupdate/yunqiao-connector-autoupdate.service",
        "packaging/common/LICENSE", "packaging/common/NOTICE", "packaging/quickstart.sh", "packaging/start.sh", "packaging/stop.sh", "scripts/install-manager.sh",
        "packaging/fnos-connector/manifest", "packaging/fnos-connector/ICON.PNG",
        "packaging/fnos-connector/ICON_256.PNG", "packaging/fnos-connector/config/privilege",
        "packaging/fnos-connector/config/resource", "packaging/fnos-connector/app/config/connector.env",
        "packaging/fnos-connector/app/scripts/start-stop-status",
        "packaging/fnos-connector/app/scripts/lib/package-common.sh",
        "packaging/fnos-connector/app/ui/config", "packaging/fnos-connector/app/ui/index.html",
        "packaging/fnos-connector/app/ui/style.css",
    ]
    required.extend(f"packaging/fnos-connector/cmd/{hook}" for hook in HOOKS)
    for role in ("manager", "connector"):
        required.extend([
            f"packaging/linux/{role}/install.sh", f"packaging/linux/{role}/run.sh",
            f"packaging/linux/{role}/yunqiao-{role}.service", f"packaging/linux/{role}/{role}.env.example",
            f"packaging/web/{role}/index.html",
        ])
    for relative in required:
        path = ROOT / relative
        require(path.is_file() and not path.is_symlink(), f"missing or unsafe required source: {relative}")
    for relative in (
        "scripts/build_release.sh",
        "scripts/install-manager.sh",
        "scripts/setup-autoupdate.sh",
        "scripts/sync-gitee-release.sh",
    ):
        mode = (ROOT / relative).stat().st_mode
        require(bool(mode & stat.S_IXUSR), f"directly executed script lacks owner execute bit: {relative}")


def test_script_syntax() -> None:
    shell_scripts = [ROOT / "scripts/build_release.sh", ROOT / "packaging/quickstart.sh", ROOT / "packaging/start.sh", ROOT / "packaging/stop.sh", ROOT / "scripts/install-manager.sh"]
    shell_scripts.extend(PACKAGING.glob("linux/*/*.sh"))
    shell_scripts.extend(FNOS.glob("cmd/*"))
    shell_scripts.extend(FNOS.glob("app/scripts/**/*.sh"))
    shell_scripts.append(FNOS / "app/scripts/start-stop-status")
    for script in shell_scripts:
        result = subprocess.run(["/bin/sh", "-n", str(script)], capture_output=True, text=True)
        require(result.returncode == 0, f"shell syntax failed for {script}: {result.stderr}")
    for script in (ROOT / "scripts/build_release.py", ROOT / "tests/package_release.py"):
        ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
    result = subprocess.run(["/bin/bash", "-n", str(ROOT / "scripts/sync-gitee-release.sh")], capture_output=True, text=True)
    require(result.returncode == 0, f"bash syntax failed for Gitee sync: {result.stderr}")


def test_locked_archives_and_fail_closed() -> None:
    shell = (ROOT / "scripts/build_release.sh").read_text(encoding="utf-8")
    builder = (ROOT / "scripts/build_release.py").read_text(encoding="utf-8")
    for _, (name, digest, _) in ARCHIVE_LOCKS.items():
        require(name in shell or name in builder, f"official archive name missing: {name}")
        require(digest in shell and digest in builder, f"SHA256 must be locked in both build layers: {digest}")
    require('GO_BIN=${GO_BIN:-go}' in shell, "GO_BIN must default to go")
    require('SKIP_BUILD:-0' in shell and '--structure-only' in shell, "SKIP_BUILD=1 structure path missing")
    require("sha256sum" in shell and "TemporaryDirectory" in builder, "hashing or secure temporary directory missing")
    require("curl" not in shell and "wget" not in shell, "build must not download inputs")
    require("yunqiao-supervisor" in shell, "Linux release build must compile the supervisor")
    for linked in ("buildinfo.Version", "buildinfo.Commit", "buildinfo.ReleaseSeq"):
        require(linked in shell, f"release identity injection missing: {linked}")
    require("UNSIGNED DEVELOPMENT BUILD" in shell, "local development artifacts must be explicitly unsigned")
    require("bin/yunqiao-supervisor" in builder and "systemd/yunqiao-{role}-autoupdate.service" in builder, "Linux package supervisor or unit is missing")
    require("RELEASE_VERSION.removeprefix" in builder, "fnOS outer version must be derived from the release version")
    env = os.environ.copy()
    env.pop("FRP_AMD64_ARCHIVE", None)
    env.pop("FRP_ARM64_ARCHIVE", None)
    env.pop("SKIP_BUILD", None)
    result = subprocess.run([str(ROOT / "scripts/build_release.sh")], cwd=ROOT, env=env, capture_output=True, text=True)
    require(result.returncode != 0, "missing official archives must fail the real build")
    require("FRP_AMD64_ARCHIVE" in result.stderr and "never implicit" in result.stderr, "missing-archive error is not explicit")


def test_release_signing_and_publication_contract() -> None:
    signer = (ROOT / "cmd/yunqiao-release-sign/main.go").read_text(encoding="utf-8")
    require("autoupdate.VerifyManifest" in signer and "ed25519.Sign" in signer, "signed release must self-verify with the shared core")
    require("O_EXCL" in signer and "rollback-safe" in signer, "signature output overwrite and rollback attestation policy missing")
    require("GenerateKey" not in signer, "production signer must never generate keys")
    workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    sync = (ROOT / "scripts/sync-gitee-release.sh").read_text(encoding="utf-8")
    assets = [f"yunqiao-{role}-linux-{arch}.tar.gz" for role in ("manager", "connector") for arch in ARCHIVE_LOCKS]
    assets += [f"yunqiao-connector-fnos-{arch}.fpk" for arch in ARCHIVE_LOCKS]
    assets += ["SHA256SUMS", "update-manifest.json", "update-manifest.sig"]
    for name in assets:
        require(name in workflow and name in sync, f"release pipeline does not handle {name}")
    require("YUNQIAO_RELEASE_SIGNING_KEY_PKCS8_PEM" in workflow and "YUNQIAO_RELEASE_SEQUENCE" in workflow, "release signing inputs are not explicit")
    require("YUNQIAO_ROLLBACK_SAFE" in workflow, "release rollback compatibility attestation is not explicit")
    require("skipping the Gitee mirror sync" not in workflow, "Gitee sync must fail rather than silently skip")
    require("target_commitish=main" not in sync, "Gitee release must not float on main")
    require("cmp -s" in sync and "sha256sum" in sync, "dual-source readback must compare bytes and digests")
    require("overwrite_files: false" in workflow and "fail_on_unmatched_files: true" in workflow, "GitHub publication must not overwrite or silently miss assets")


def test_no_temporary_sources() -> None:
    for path in list(PACKAGING.rglob("*")) + [ROOT / "scripts/build_release.sh", ROOT / "scripts/build_release.py", Path(__file__)]:
        check_no_temp_name(str(path.relative_to(ROOT)))
        require(not path.is_symlink(), f"source symlink is not allowed: {path}")


def test_sync_release_mock() -> None:
    """Exercise public readback and fail-closed resume without any network."""
    package_names = [f"yunqiao-{role}-linux-{arch}.tar.gz" for role in ("manager", "connector") for arch in ARCHIVE_LOCKS]
    package_names += [f"yunqiao-connector-fnos-{arch}.fpk" for arch in ARCHIVE_LOCKS]
    asset_names = package_names + ["SHA256SUMS", "update-manifest.json", "update-manifest.sig"]
    with tempfile.TemporaryDirectory(prefix="yunqiao-release-sync-test-") as temporary_name:
        temporary = Path(temporary_name)
        dist = temporary / "dist"
        dist.mkdir()
        assets = []
        checksum_rows = []
        for name in package_names:
            role = "manager" if name.startswith("yunqiao-manager") else "connector"
            goos = "fnos" if name.endswith(".fpk") else "linux"
            arch = "arm64" if "-arm64." in name else "amd64"
            payload = ("fixture:" + name).encode("utf-8")
            (dist / name).write_bytes(payload)
            digest = sha256_bytes(payload)
            schema = "manager-m1-http-tcp-private-ledger-6" if role == "manager" else "connector-local-state-syncmodel-1-credential-1"
            assets.append({"name": name, "role": role, "os": goos, "arch": arch, "sha256": digest, "size": len(payload), "data_schema": schema, "rollback_safe": False})
            checksum_rows.append(f"{digest}  {name}")
        (dist / "SHA256SUMS").write_text("\n".join(checksum_rows) + "\n", encoding="utf-8")
        commit = "a" * 40
        manifest = {"schema": 1, "app": "yunqiao", "version": "v1.2.3", "release_seq": 7, "channel": "stable", "published_at": "2026-12-04T03:00:00Z", "expires_at": "2027-01-03T03:00:00Z", "commit": commit, "assets": assets}
        (dist / "update-manifest.json").write_text(json.dumps(manifest, separators=(",", ":")), encoding="utf-8")
        (dist / "update-manifest.sig").write_bytes(bytes(range(64)))
        mock_bin = temporary / "bin"
        mock_bin.mkdir()
        log = temporary / "requests.jsonl"
        mock_curl = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
urls = [arg for arg in args if arg.startswith("https://")]
if len(urls) != 1:
    raise SystemExit(90)
url = urls[0]
dist = pathlib.Path(os.environ["FIXTURE_DIST"])
log = pathlib.Path(os.environ["FIXTURE_LOG"])
post = "-X" in args and args[args.index("-X") + 1] == "POST"
with log.open("a", encoding="utf-8") as handle:
    handle.write(json.dumps({"url": url, "post": post, "token_on_download": "/releases/download/" in url and any("fixture-github-token" in arg for arg in args)}) + "\n")
if post:
    raise SystemExit(91)  # These resumable fixtures must not need an upload.
output = None
if "-o" in args:
    output = pathlib.Path(args[args.index("-o") + 1])
def emit(payload):
    if output is not None:
        output.write_bytes(payload)
    else:
        sys.stdout.buffer.write(payload)
    if "-w" in args:
        sys.stdout.write("200")
def release():
    records = []
    for name in os.environ["FIXTURE_ASSETS"].split("\n"):
        if not name:
            continue
        path = dist / name
        size = path.stat().st_size
        if name == os.environ.get("FIXTURE_BAD_ASSET"):
            size = 0  # Force the content check rather than an early size-only rejection.
        records.append({"name": name, "size": size})
    return {"id": 123, "tag_name": "v1.2.3", "name": "Yunqiao v1.2.3", "body": "fixture", "draft": False, "prerelease": False, "assets": records}
if "/releases/download/" in url:
    name = url.rsplit("/", 1)[-1]
    payload = (dist / name).read_bytes()
    if name == os.environ.get("FIXTURE_BAD_ASSET") and "gitee.com/" in url:
        payload = b"stale-remote-content"
    emit(payload)
elif "/commits/" in url:
    emit(json.dumps({"sha": os.environ["FIXTURE_COMMIT"]}).encode())
elif "api.github.com/" in url and "/releases/tags/" in url or "gitee.com/api" in url and "/releases/" in url:
    emit(json.dumps(release()).encode())
else:
    raise SystemExit(92)
'''
        curl_path = mock_bin / "curl"
        curl_path.write_text(mock_curl, encoding="utf-8")
        curl_path.chmod(0o755)
        environment = os.environ.copy()
        environment.update({
            "PATH": str(mock_bin) + os.pathsep + os.environ.get("PATH", ""),
            "GITEE_TOKEN": "fixture-gitee-token",
            "GITHUB_TOKEN": "fixture-github-token",
            "FIXTURE_DIST": str(dist),
            "FIXTURE_LOG": str(log),
            "FIXTURE_COMMIT": commit,
            "FIXTURE_ASSETS": "\n".join(asset_names),
        })
        command = ["/bin/bash", str(ROOT / "scripts/sync-gitee-release.sh"), "v1.2.3", str(dist)]
        result = subprocess.run(command, env=environment, capture_output=True, text=True)
        require(result.returncode == 0, f"mock dual-source readback failed: {result.stdout}{result.stderr}")
        requests = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        require(requests and not any(request["post"] or request["token_on_download"] for request in requests), "readback unexpectedly uploaded or leaked token")
        require("Verified signed release v1.2.3" in result.stdout, "final dual-source evidence missing")

        environment["FIXTURE_BAD_ASSET"] = "update-manifest.sig"
        result = subprocess.run(command, env=environment, capture_output=True, text=True)
        require(result.returncode != 0 and "refusing to overwrite" in result.stderr, "same-name stale asset was not rejected")
        requests = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        require(not any(request["post"] for request in requests), "stale same-name asset triggered an overwrite/upload")


def test_fnos_manifest_and_privilege() -> None:
    manifest = parse_manifest_bytes((FNOS / "manifest").read_bytes())
    required = {
        "appname", "version", "display_name", "desc", "platform", "source", "maintainer",
        "desktop_uidir", "desktop_applaunchname", "os_min_version", "disable_authorization_path",
    }
    require(required <= manifest.keys(), f"manifest fields missing: {sorted(required - manifest.keys())}")
    require(manifest["appname"] == "yunqiao-connector", "FPK must be connector-only")
    require(manifest["desktop_applaunchname"] == "yunqiao-connector.Application", "desktop launch name mismatch")
    require(manifest["disable_authorization_path"] == "false", "fnOS authorization must not be disabled")
    privilege = json.loads((FNOS / "config/privilege").read_text(encoding="utf-8"))
    require(privilege == {"defaults": {"run-as": "package"}}, "privilege must be package-user only")
    require(json.loads((FNOS / "config/resource").read_text(encoding="utf-8")) == {}, "no API scopes should be requested")
    ui = json.loads((FNOS / "app/ui/config").read_text(encoding="utf-8"))
    app = ui[".url"]["yunqiao-connector.Application"]
    require(app["allUsers"] is False and app["url"] == "/app/yunqiao-connector", "UI must use the live connector gateway")
    require(app.get("gatewaySocket") == "app.sock", "fnOS gateway must use app.sock")


def test_fnos_lifecycle_safety() -> None:
    common = (FNOS / "app/scripts/lib/package-common.sh").read_text(encoding="utf-8")
    lifecycle = (FNOS / "app/scripts/start-stop-status").read_text(encoding="utf-8")
    install = (FNOS / "cmd/install_callback").read_text(encoding="utf-8")
    uninstall = (FNOS / "cmd/uninstall_callback").read_text(encoding="utf-8")
    require("yunqiao_backup_config install" in install, "install must back up configuration")
    require("yunqiao_backup_config stop" in lifecycle, "stop must back up configuration")
    require("yunqiao_backup_config uninstall" in uninstall, "uninstall must back up configuration")
    require('cp -a -- "${TRIM_PKGVAR}/data"' in common, "credential-bearing data directory must be backed up")
    require('YUNQIAO_CONNECTOR_ADDR=' in (FNOS / "app/config/connector.env").read_text(encoding="utf-8"), "production address config missing")
    require('-frpc-binary "${TRIM_APPDEST}/bin/frpc"' in lifecycle, "start must launch the packaged official frpc")
    require('-gateway-socket "${TRIM_APPDEST}/app.sock"' in lifecycle, "start must expose the fnOS gateway socket")
    require(': "${YUNQIAO_CONNECTOR_ADDR:?' in lifecycle, "start must fail without an explicit production address")
    require("-enrollment-secret" not in lifecycle, "enrollment secret must not appear in process arguments")
    for text in (install, (FNOS / "cmd/install_init").read_text(encoding="utf-8")):
        require(not re.search(r"(?:cmd/main|start-stop-status)\"?\s+start", text), "install must not start a listener")
    for script in list(FNOS.glob("cmd/*")) + [FNOS / "app/scripts/start-stop-status", FNOS / "app/scripts/lib/package-common.sh"]:
        for line in script.read_text(encoding="utf-8").splitlines():
            if re.match(r"\s*rm\s", line):
                require("PID_FILE" in line, f"only PID files may be removed by lifecycle hooks: {script}: {line}")


def test_fnos_hook_simulation() -> None:
    """Exercise hooks without installing a package or opening a listener."""
    with tempfile.TemporaryDirectory(prefix="yunqiao-hook-test-") as temporary_name:
        temporary = Path(temporary_name)
        appdest = temporary / "app"
        pkgvar = temporary / "var"
        shutil.copytree(FNOS / "app", appdest)
        env = os.environ.copy()
        env.update({"TRIM_APPDEST": str(appdest), "TRIM_PKGVAR": str(pkgvar)})

        def run_hook(script: Path, *args: str) -> None:
            result = subprocess.run(["/bin/sh", str(script), *args], env=env, capture_output=True, text=True)
            require(result.returncode == 0, f"isolated hook failed: {script}: {result.stdout}{result.stderr}")

        run_hook(FNOS / "cmd/install_callback")
        config = pkgvar / "connector.env"
        config.write_text("YUNQIAO_CONNECTOR_ADDR=127.0.0.1:8443\n", encoding="utf-8")
        config.chmod(0o600)
        credential_fixture = pkgvar / "data/credentials.json"
        credential_fixture.write_text('{"fixture":"not-a-real-credential"}\n', encoding="utf-8")
        credential_fixture.chmod(0o600)
        original_config = config.read_bytes()
        original_credentials = credential_fixture.read_bytes()

        run_hook(FNOS / "cmd/install_callback")
        run_hook(appdest / "scripts/start-stop-status", "stop")
        run_hook(FNOS / "cmd/uninstall_callback")
        require(config.read_bytes() == original_config, "hooks changed the existing configuration")
        require(credential_fixture.read_bytes() == original_credentials, "hooks deleted or changed credential data")
        require(stat.S_IMODE(config.stat().st_mode) == 0o600, "config mode must remain 0600")
        backups = [path for path in (pkgvar / "backups").iterdir() if path.is_dir()]
        require({path.name.split(".", 1)[0] for path in backups} >= {"install", "stop", "uninstall"}, "install/stop/uninstall backups missing")
        for backup in backups:
            require((backup / "connector.env").read_bytes() == original_config, f"config backup mismatch: {backup}")
            require((backup / "data/credentials.json").read_bytes() == original_credentials, f"data backup mismatch: {backup}")


def test_linux_units_and_installers() -> None:
    for role in ("manager", "connector"):
        base = PACKAGING / f"linux/{role}"
        unit_path = base / f"yunqiao-{role}.service"
        unit = unit_path.read_text(encoding="utf-8")
        required_lines = {
            f"User=yunqiao-{role}", f"Group=yunqiao-{role}",
            f"EnvironmentFile=/etc/yunqiao-{role}/{role}.env",
            f"ExecStart=/opt/yunqiao-{role}/scripts/run.sh",
            "NoNewPrivileges=true", "PrivateTmp=true", "ProtectSystem=strict", "ProtectHome=true",
            "UMask=0077", "CapabilityBoundingSet=", "AmbientCapabilities=",
            f"ReadWritePaths=/var/lib/yunqiao-{role}",
        }
        actual_lines = {line.strip() for line in unit.splitlines() if line.strip() and not line.startswith("#")}
        require(required_lines <= actual_lines, f"unsafe or non-canonical systemd unit for {role}: {required_lines - actual_lines}")
        require(stat.S_IMODE(unit_path.stat().st_mode) == 0o644, f"unit mode must be 0644: {unit_path}")
        install = (base / "install.sh").read_text(encoding="utf-8")
        require("mktemp -d" in install and "cp -a" in install, f"installer must back up existing config: {role}")
        require("chmod 0600" in install and "chown root:root" in install, f"installed secrets config must be root 0600: {role}")
        require(not re.search(r"^\s*(?:sudo\s+)?systemctl\s+(?:start|enable|restart)", install, re.M), f"installer auto-starts a service: {role}")
        require("Manual confirmation steps:" in install and "systemctl enable --now" in install, "manual start instructions missing")
        require(stat.S_IMODE((base / "install.sh").stat().st_mode) == 0o755, "installer must be executable")
        require(stat.S_IMODE((base / "run.sh").stat().st_mode) == 0o755, "run wrapper must be executable")
        require("curl" not in install and "wget" not in install and "eval" not in install, "unsafe installer construct")


def test_icons_and_placeholder_web() -> None:
    for relative, expected in (("ICON.PNG", 64), ("ICON_256.PNG", 256)):
        content = (FNOS / relative).read_bytes()
        require(content[:8] == b"\x89PNG\r\n\x1a\n", f"invalid PNG: {relative}")
        width, height = struct.unpack_from(">II", content, 16)
        require((width, height) == (expected, expected), f"wrong icon dimensions: {relative}")
    for relative in ("app/ui/images/icon_64.png", "app/ui/images/icon_256.png"):
        require((FNOS / relative).read_bytes()[:8] == b"\x89PNG\r\n\x1a\n", f"invalid UI icon: {relative}")
    for role in ("manager", "connector"):
        html = (ROOT / f"web/{role}/index.html").read_text(encoding="utf-8")
        require("<html" in html and "prototype" not in html and "静态占位" not in html, f"web must contain production UI: {role}")
    require("/app/yunqiao-connector" in (FNOS / "app/ui/index.html").read_text(encoding="utf-8"), "fnOS UI must open the live connector")


def read_tar(path: Path) -> tuple[dict[str, tarfile.TarInfo], tarfile.TarFile]:
    bundle = tarfile.open(path, "r:gz")
    members = bundle.getmembers()
    names = [member.name.rstrip("/") for member in members]
    require(len(names) == len(set(names)), f"duplicate entries in {path}")
    result = {member.name.rstrip("/"): member for member in members}
    for name, member in result.items():
        check_no_temp_name(name)
        require(not member.issym() and not member.islnk(), f"link entry is forbidden: {path}: {name}")
        require(member.uid == 0 and member.gid == 0, f"host ownership leaked into {path}: {name}")
    return result, bundle


def member_bytes(bundle: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    extracted = bundle.extractfile(member)
    require(extracted is not None, f"cannot read archive member {member.name}")
    return extracted.read()


def check_linux_artifact(role: str, arch: str) -> None:
    path = ROOT / f"dist/yunqiao-{role}-linux-{arch}.tar.gz"
    require(path.is_file(), f"built package is missing: {path}")
    members, bundle = read_tar(path)
    with bundle:
        prefix = f"yunqiao-{role}-linux-{arch}"
        engine = "frps" if role == "manager" else "frpc"
        expected = {
            "LICENSE", "NOTICE", "LICENSE.frp", "FRP_ARCHIVE_SHA256", "yunqiao-version",
            f"bin/yunqiao-{role}", f"bin/{engine}", "bin/yunqiao-supervisor", f"config/{role}.env.example",
            "scripts/install.sh", "scripts/run.sh", f"systemd/yunqiao-{role}.service", f"systemd/yunqiao-{role}-autoupdate.service", "web/index.html", "web/styles.css", "web/app.js",
        }
        actual = {name[len(prefix) + 1:] for name, member in members.items() if member.isreg() and name.startswith(prefix + "/")}
        if role == "manager":
            expected.update({"quickstart.sh", "start.sh", "stop.sh"})
        require(actual == expected, f"file manifest mismatch for {path.name}: extra={actual-expected}, missing={expected-actual}")
        for name, member in members.items():
            if member.isdir():
                require(member.mode == 0o755, f"directory mode must be 0755: {path.name}: {name}")
            elif member.isreg():
                relative = name[len(prefix) + 1:]
                expected_mode = 0o755 if relative.startswith("bin/") or relative in {"scripts/install.sh", "scripts/run.sh", "quickstart.sh", "start.sh", "stop.sh"} else 0o644
                require(member.mode == expected_mode, f"unsafe mode {member.mode:o} for {path.name}: {relative}")
        for binary in (f"bin/yunqiao-{role}", f"bin/{engine}", "bin/yunqiao-supervisor"):
            content = member_bytes(bundle, members[f"{prefix}/{binary}"])
            check_elf(content, arch, f"{path.name}:{binary}")
        evidence = member_bytes(bundle, members[f"{prefix}/FRP_ARCHIVE_SHA256"]).decode("utf-8")
        require(ARCHIVE_LOCKS[arch][1] in evidence and ARCHIVE_LOCKS[arch][0] in evidence, f"archive hash evidence mismatch: {path.name}")
        version_text = member_bytes(bundle, members[f"{prefix}/yunqiao-version"]).decode("utf-8").strip()
        require(version_text != "", f"package lacks a release version: {version_text!r}")
        expected_version = os.environ.get("YUNQIAO_RELEASE_VERSION")
        if expected_version:
            require(version_text == expected_version, f"package version {version_text!r} does not match build identity {expected_version!r}")
        if expected_version and expected_version != "dev":
            require(re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", expected_version) is not None, "formal package version must be strict stable vX.Y.Z")
        require(b"Apache License" in member_bytes(bundle, members[f"{prefix}/LICENSE.frp"]), "upstream frp license missing")
        source_unit = PACKAGING / f"linux/{role}/yunqiao-{role}.service"
        require(member_bytes(bundle, members[f"{prefix}/systemd/yunqiao-{role}.service"]) == source_unit.read_bytes(), "packaged unit differs from reviewed source")
        autoupdate_unit = PACKAGING / f"autoupdate/yunqiao-{role}-autoupdate.service"
        require(member_bytes(bundle, members[f"{prefix}/systemd/yunqiao-{role}-autoupdate.service"]) == autoupdate_unit.read_bytes(), "packaged autoupdate unit differs from reviewed source")
        if role == "manager":
            quickstart = member_bytes(bundle, members[f"{prefix}/quickstart.sh"])
            require(quickstart == (PACKAGING / "quickstart.sh").read_bytes(), "packaged quickstart differs from reviewed source")
            require(b"-dev-insecure" in quickstart and b"quickstart-secrets.env" in quickstart, "quickstart must persist secrets and use the explicit development flag")


def check_fnos_artifact(arch: str) -> None:
    path = ROOT / f"dist/yunqiao-connector-fnos-{arch}.fpk"
    require(path.is_file(), f"built FPK is missing: {path}")
    outer, bundle = read_tar(path)
    with bundle:
        expected_outer = {"app.tgz", "manifest", "ICON.PNG", "ICON_256.PNG", "config/privilege", "config/resource"}
        expected_outer.update(f"cmd/{hook}" for hook in HOOKS)
        actual_outer = {name for name, member in outer.items() if member.isreg()}
        require(actual_outer == expected_outer, f"FPK outer manifest mismatch: {actual_outer ^ expected_outer}")
        manifest = parse_manifest_bytes(member_bytes(bundle, outer["manifest"]))
        require(manifest["appname"] == "yunqiao-connector", "FPK contains wrong role")
        require(manifest["platform"] == ("x86" if arch == "amd64" else "arm"), "FPK platform does not match architecture")
        require(manifest["disable_authorization_path"] == "false", "FPK disables fnOS authorization")
        for hook in HOOKS:
            require(member_bytes(bundle, outer[f"cmd/{hook}"]) == (FNOS / f"cmd/{hook}").read_bytes(), f"packaged hook differs: {hook}")
            require(outer[f"cmd/{hook}"].mode == 0o755, f"FPK hook must be executable: {hook}")
        require(json.loads(member_bytes(bundle, outer["config/privilege"])) == {"defaults": {"run-as": "package"}}, "FPK privilege is not minimal")
        app_content = member_bytes(bundle, outer["app.tgz"])
    with tarfile.open(fileobj=io.BytesIO(app_content), mode="r:gz") as app_bundle:
        app_members_list = app_bundle.getmembers()
        app_members = {member.name.rstrip("/"): member for member in app_members_list}
        expected_app = {
            "LICENSE", "NOTICE", "LICENSE.frp", "FRP_ARCHIVE_SHA256", "yunqiao-version", "bin/yunqiao-connector", "bin/frpc",
            "config/connector.env", "config/privilege", "config/resource", "scripts/start-stop-status",
            "scripts/lib/package-common.sh", "ui/config", "ui/index.html", "ui/style.css",
            "ui/images/icon_64.png", "ui/images/icon_256.png",
        }
        actual_app = {name for name, member in app_members.items() if member.isreg()}
        require(actual_app == expected_app, f"FPK app manifest mismatch: {actual_app ^ expected_app}")
        for name, member in app_members.items():
            check_no_temp_name(name)
            require(not member.issym() and not member.islnk(), f"FPK app link forbidden: {name}")
            lowered = name.lower()
            require("yunqiao-supervisor" not in lowered, f"Linux update supervisor leaked into fnOS FPK: {name}")
            require("yunqiao-manager" not in lowered and "frps" not in lowered, f"manager content in connector FPK: {name}")
            require(not lowered.endswith((".sqlite", ".sqlite3", ".db")), f"SQLite content in connector FPK: {name}")
        for binary in ("bin/yunqiao-connector", "bin/frpc"):
            member = app_members[binary]
            require(member.mode == 0o755, f"binary mode must be 0755: {binary}")
            check_elf(member_bytes(app_bundle, member), arch, f"{path.name}:app.tgz/{binary}")
        require(member_bytes(app_bundle, app_members["scripts/start-stop-status"]) == (FNOS / "app/scripts/start-stop-status").read_bytes(), "packaged start/stop differs from reviewed source")
        require(member_bytes(app_bundle, app_members["config/connector.env"]) == (FNOS / "app/config/connector.env").read_bytes(), "packaged connector config differs")


def check_release_version_consistency() -> None:
    versions = []
    for role in ("manager", "connector"):
        for arch in ARCHIVE_LOCKS:
            path = ROOT / f"dist/yunqiao-{role}-linux-{arch}.tar.gz"
            members, bundle = read_tar(path)
            with bundle:
                prefix = f"yunqiao-{role}-linux-{arch}"
                versions.append(member_bytes(bundle, members[f"{prefix}/yunqiao-version"]).decode("utf-8").strip())
    for arch in ARCHIVE_LOCKS:
        path = ROOT / f"dist/yunqiao-connector-fnos-{arch}.fpk"
        outer, bundle = read_tar(path)
        with bundle:
            manifest = parse_manifest_bytes(member_bytes(bundle, outer["manifest"]))
            app_content = member_bytes(bundle, outer["app.tgz"])
        with tarfile.open(fileobj=io.BytesIO(app_content), mode="r:gz") as app_bundle:
            inner_version = app_bundle.extractfile("yunqiao-version").read().decode("utf-8").strip()
        require(manifest["version"] == inner_version.removeprefix("v"), f"fnOS outer/inner version mismatch: {manifest['version']!r} vs {inner_version!r}")
        versions.append(inner_version)
    require(len(set(versions)) == 1 and versions[0], f"six packages do not share one version: {versions}")
    expected = os.environ.get("YUNQIAO_RELEASE_VERSION")
    if expected:
        require(versions[0] == expected, f"six-package version {versions[0]!r} differs from {expected!r}")


def check_sha256sums() -> None:
    path = ROOT / "dist/SHA256SUMS"
    require(path.is_file(), "dist/SHA256SUMS is missing")
    rows = [line.split("  ", 1) for line in path.read_text(encoding="utf-8").splitlines()]
    require(all(len(row) == 2 for row in rows), "invalid SHA256SUMS row")
    expected = {f"yunqiao-{role}-linux-{arch}.tar.gz" for role in ("manager", "connector") for arch in ARCHIVE_LOCKS}
    expected.update(f"yunqiao-connector-fnos-{arch}.fpk" for arch in ARCHIVE_LOCKS)
    require({row[1] for row in rows} == expected, "SHA256SUMS does not list exactly six release packages")
    for digest, name in rows:
        require(sha256_file(ROOT / "dist" / name) == digest, f"SHA256SUMS mismatch: {name}")


def check_signed_release_metadata() -> None:
    manifest_path = ROOT / "dist/update-manifest.json"
    signature_path = ROOT / "dist/update-manifest.sig"
    require(manifest_path.is_file() and not manifest_path.is_symlink(), "signed update manifest is missing or unsafe")
    require(signature_path.is_file() and not signature_path.is_symlink(), "detached signature is missing or unsafe")
    raw = manifest_path.read_bytes()
    require(0 < len(raw) <= 128 * 1024, "signed manifest size exceeds the core boundary")
    def strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = {}
        for key, value in pairs:
            require(key not in result, f"duplicate signed JSON key: {key}")
            result[key] = value
        return result
    manifest = json.loads(raw, object_pairs_hook=strict_object)
    require(set(manifest) == {"schema", "app", "version", "release_seq", "channel", "published_at", "expires_at", "commit", "assets"}, "signed manifest field set mismatch")
    require(manifest["schema"] == 1 and manifest["app"] == "yunqiao" and manifest["channel"] == "stable", "signed manifest identity mismatch")
    require(re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", manifest["version"]) is not None, "signed version is not strict stable vX.Y.Z")
    require(type(manifest["release_seq"]) is int and 1 <= manifest["release_seq"] <= 9223372036854775807, "signed release sequence is out of range")
    require(re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", manifest["commit"]) is not None, "signed commit is invalid")
    expected = {}
    for role in ("manager", "connector"):
        for arch in ARCHIVE_LOCKS:
            expected[f"yunqiao-{role}-linux-{arch}.tar.gz"] = (role, "linux", arch)
    for arch in ARCHIVE_LOCKS:
        expected[f"yunqiao-connector-fnos-{arch}.fpk"] = ("connector", "fnos", arch)
    assets = manifest["assets"]
    require(type(assets) is list and len(assets) == 6, "signed manifest must contain exactly six packages")
    seen = set()
    for asset in assets:
        require(set(asset) == {"name", "role", "os", "arch", "sha256", "size", "data_schema", "rollback_safe"}, "signed asset field set mismatch")
        name = asset["name"]
        require(name in expected and name not in seen, f"unexpected or duplicate signed asset: {name}")
        seen.add(name)
        require((asset["role"], asset["os"], asset["arch"]) == expected[name], f"signed platform mismatch: {name}")
        path = ROOT / "dist" / name
        require(path.is_file() and not path.is_symlink(), f"signed package is missing or unsafe: {name}")
        require(asset["size"] == path.stat().st_size and asset["sha256"] == sha256_file(path), f"signed size/hash mismatch: {name}")
        expected_schema = "manager-m1-http-tcp-private-ledger-6" if asset["role"] == "manager" else "connector-local-state-syncmodel-1-credential-1"
        require(asset["data_schema"] == expected_schema, f"signed data schema mismatch: {name}")
        require(type(asset["rollback_safe"]) is bool, f"rollback_safe must be an explicit boolean: {name}")
    require(seen == set(expected), "signed manifest omitted a platform package")
    require(len(signature_path.read_bytes()) == 64, "update-manifest.sig must be raw 64-byte Ed25519")


def run_checks(checks: list[tuple[str, object]]) -> int:
    passed = 0
    for name, function in checks:
        try:
            function()  # type: ignore[operator]
        except Exception as exc:
            print(f"FAIL: {name}: {exc}", file=sys.stderr)
            raise
        passed += 1
        print(f"PASS: {name}")
    return passed


def source_checks() -> int:
    return run_checks([
        ("required packaging sources", test_required_sources),
        ("shell and Python syntax", test_script_syntax),
        ("locked archives and fail-closed inputs", test_locked_archives_and_fail_closed),
        ("release signing and dual-source publication contract", test_release_signing_and_publication_contract),
        ("mock GitHub/Gitee nine-asset readback and mismatch refusal", test_sync_release_mock),
        ("no temporary source files", test_no_temporary_sources),
        ("FPK manifest and minimal privilege", test_fnos_manifest_and_privilege),
        ("FPK lifecycle backup and credential safety", test_fnos_lifecycle_safety),
        ("isolated install/stop/uninstall hook preservation", test_fnos_hook_simulation),
        ("systemd paths, modes and manual installers", test_linux_units_and_installers),
        ("icons and explicit placeholder web", test_icons_and_placeholder_web),
    ])


def artifact_checks() -> int:
    checks = []
    for arch in ARCHIVE_LOCKS:
        for role in ("manager", "connector"):
            checks.append((f"{role} linux/{arch} real package", lambda role=role, arch=arch: check_linux_artifact(role, arch)))
        checks.append((f"connector fnOS/{arch} real FPK", lambda arch=arch: check_fnos_artifact(arch)))
    checks.append(("six-package version consistency", check_release_version_consistency))
    checks.append(("release package SHA256SUMS", check_sha256sums))
    return run_checks(checks)


def main() -> int:
    structure_only = "--structure-only" in sys.argv[1:]
    artifacts_only = "--artifacts-only" in sys.argv[1:]
    signed_only = "--signed-artifacts-only" in sys.argv[1:]
    require(sum((structure_only, artifacts_only, signed_only)) <= 1, "choose only one test mode")
    if signed_only:
        passed = run_checks([
            ("signed six-asset manifest and raw64 signature", check_signed_release_metadata),
            ("release package SHA256SUMS", check_sha256sums),
        ])
        print(f"RESULT: {passed} signed-artifact checks passed")
        return 0
    if artifacts_only:
        passed = artifact_checks()
        print(f"RESULT: {passed} real-artifact checks passed")
        return 0

    passed = source_checks()
    if structure_only or os.environ.get("SKIP_BUILD") == "1":
        print("SKIP: real Go builds and official-archive package checks (SKIP_BUILD=1)")
        print(f"RESULT: {passed} source checks passed, 1 real-build group skipped")
        return 0

    amd64 = os.environ.get("FRP_AMD64_ARCHIVE")
    arm64 = os.environ.get("FRP_ARM64_ARCHIVE")
    if not amd64 or not arm64 or not Path(amd64).is_file() or not Path(arm64).is_file():
        print("SKIP: real Go builds and official-archive package checks; set both FRP_AMD64_ARCHIVE and FRP_ARM64_ARCHIVE to existing official v0.72.0 files")
        print(f"RESULT: {passed} source checks passed, 1 real-build group skipped")
        return 0

    result = subprocess.run([str(ROOT / "scripts/build_release.sh")], cwd=ROOT)
    require(result.returncode == 0, f"real release build failed with exit code {result.returncode}")
    passed += artifact_checks()
    print(f"RESULT: {passed} total checks passed, real build group executed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
