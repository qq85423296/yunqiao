#!/usr/bin/env python3
"""Build role- and architecture-specific Cloudbridge release artifacts.

No network access is performed. The caller supplies official frp archives and
both this script and build_release.sh verify their locked SHA256 values.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import tarfile
import tempfile

FRP_VERSION = "0.72.0"
ARCHIVES = {
    "amd64": {
        "name": "frp_0.72.0_linux_amd64.tar.gz",
        "root": "frp_0.72.0_linux_amd64",
        "sha256": "daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804",
        "machine": 62,
        "fnos_platform": "x86",
    },
    "arm64": {
        "name": "frp_0.72.0_linux_arm64.tar.gz",
        "root": "frp_0.72.0_linux_arm64",
        "sha256": "02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf",
        "machine": 183,
        "fnos_platform": "arm",
    },
}
ROLES = {"manager": "frps", "connector": "frpc"}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_archive(path: Path, arch: str) -> None:
    lock = ARCHIVES[arch]
    if not path.is_file():
        raise RuntimeError(f"official {arch} archive is not a regular file: {path}")
    if path.name != lock["name"]:
        raise RuntimeError(f"{path}: expected official filename {lock['name']}")
    actual = sha256(path)
    if actual != lock["sha256"]:
        raise RuntimeError(f"{path}: SHA256 {actual}, expected {lock['sha256']}")


def ensure_safe_source(path: Path) -> None:
    if path.is_symlink():
        raise RuntimeError(f"symlinks are not accepted in package inputs: {path}")
    forbidden = {".DS_Store", "__pycache__"}
    if path.name in forbidden or path.name.endswith(("~", ".tmp", ".swp", ".pyc")):
        raise RuntimeError(f"temporary input is not accepted: {path}")


def copy_file(source: Path, destination: Path, mode: int = 0o644) -> None:
    ensure_safe_source(source)
    if not source.is_file():
        raise RuntimeError(f"required package input is missing: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(mode)


def copy_tree(source: Path, destination: Path) -> None:
    ensure_safe_source(source)
    if not source.is_dir():
        raise RuntimeError(f"required package directory is missing: {source}")
    for item in sorted(source.rglob("*")):
        ensure_safe_source(item)
        target = destination / item.relative_to(source)
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            target.chmod(0o755)
        elif item.is_file():
            copy_file(item, target, stat.S_IMODE(item.stat().st_mode))
        else:
            raise RuntimeError(f"unsupported package input type: {item}")


def verify_elf(path: Path, arch: str) -> None:
    with path.open("rb") as handle:
        header = handle.read(20)
    if len(header) != 20 or header[:4] != b"\x7fELF":
        raise RuntimeError(f"not an ELF binary: {path}")
    if header[4] != 2 or header[5] != 1:
        raise RuntimeError(f"expected little-endian ELF64: {path}")
    machine = struct.unpack_from("<H", header, 18)[0]
    if machine != ARCHIVES[arch]["machine"]:
        raise RuntimeError(f"{path}: ELF machine {machine}, expected {ARCHIVES[arch]['machine']} for {arch}")


def extract_frp(archive: Path, arch: str, member: str, destination: Path, mode: int) -> None:
    member_name = f"{ARCHIVES[arch]['root']}/{member}"
    with tarfile.open(archive, "r:gz") as bundle:
        try:
            info = bundle.getmember(member_name)
        except KeyError as exc:
            raise RuntimeError(f"{archive}: required member is absent: {member_name}") from exc
        if not info.isreg():
            raise RuntimeError(f"{archive}: member is not a regular file: {member_name}")
        extracted = bundle.extractfile(info)
        if extracted is None:
            raise RuntimeError(f"{archive}: cannot read {member_name}")
        destination.parent.mkdir(parents=True, exist_ok=True)
        with extracted, destination.open("wb") as output:
            shutil.copyfileobj(extracted, output)
    destination.chmod(mode)


def archive_tree(source: Path, output: Path, include_root: bool) -> None:
    """Write a deterministic tar.gz without symlinks or host ownership data."""
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.GNU_FORMAT) as bundle:
                paths = [source] if include_root else sorted(source.iterdir())
                for base in paths:
                    descendants = [base]
                    if base.is_dir():
                        descendants.extend(sorted(base.rglob("*")))
                    for path in descendants:
                        ensure_safe_source(path)
                        arcname = path.relative_to(source.parent if include_root else source)
                        info = bundle.gettarinfo(str(path), arcname=str(arcname))
                        info.uid = 0
                        info.gid = 0
                        info.uname = ""
                        info.gname = ""
                        info.mtime = 0
                        if path.is_dir():
                            info.mode = 0o755
                            bundle.addfile(info)
                        elif path.is_file():
                            info.mode = stat.S_IMODE(path.stat().st_mode)
                            with path.open("rb") as handle:
                                bundle.addfile(info, handle)
                        else:
                            raise RuntimeError(f"unsupported archive entry type: {path}")


def atomic_copy(source: Path, destination: Path) -> None:
    fd, temporary_name = tempfile.mkstemp(prefix=".release-", dir=destination.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as output, source.open("rb") as source_handle:
            shutil.copyfileobj(source_handle, output)
        temporary.chmod(0o644)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


RELEASE_VERSION = os.environ.get("YUNQIAO_RELEASE_VERSION", "dev")


def add_common_files(root: Path, stage: Path, archive: Path, arch: str) -> None:
    copy_file(root / "packaging/common/LICENSE", stage / "LICENSE")
    copy_file(root / "packaging/common/NOTICE", stage / "NOTICE")
    extract_frp(archive, arch, "LICENSE", stage / "LICENSE.frp", 0o644)
    evidence = stage / "FRP_ARCHIVE_SHA256"
    evidence.write_text(f"{ARCHIVES[arch]['sha256']}  {ARCHIVES[arch]['name']}\n", encoding="utf-8")
    evidence.chmod(0o644)
    version_file = stage / "yunqiao-version"
    version_file.write_text(f"{RELEASE_VERSION}\n", encoding="utf-8")
    version_file.chmod(0o644)


def build_linux_package(root: Path, dist: Path, role: str, arch: str, archive: Path, temporary: Path) -> Path:
    engine = ROLES[role]
    name = f"yunqiao-{role}-linux-{arch}"
    stage = temporary / name
    stage.mkdir()
    copy_file(dist / f"go/linux-{arch}/yunqiao-{role}", stage / f"bin/yunqiao-{role}", 0o755)
    verify_elf(stage / f"bin/yunqiao-{role}", arch)
    copy_file(dist / f"go/linux-{arch}/yunqiao-supervisor", stage / "bin/yunqiao-supervisor", 0o755)
    verify_elf(stage / "bin/yunqiao-supervisor", arch)
    extract_frp(archive, arch, engine, stage / f"bin/{engine}", 0o755)
    verify_elf(stage / f"bin/{engine}", arch)

    role_files = root / f"packaging/linux/{role}"
    copy_file(role_files / "install.sh", stage / "scripts/install.sh", 0o755)
    copy_file(role_files / "run.sh", stage / "scripts/run.sh", 0o755)
    copy_file(role_files / f"yunqiao-{role}.service", stage / f"systemd/yunqiao-{role}.service")
    copy_file(root / f"packaging/autoupdate/yunqiao-{role}-autoupdate.service", stage / f"systemd/yunqiao-{role}-autoupdate.service")
    copy_file(role_files / f"{role}.env.example", stage / f"config/{role}.env.example")
    if role == "manager":
        copy_file(root / "packaging/quickstart.sh", stage / "quickstart.sh", 0o755)
        copy_file(root / "packaging/start.sh", stage / "start.sh", 0o755)
        copy_file(root / "packaging/stop.sh", stage / "stop.sh", 0o755)
    copy_tree(root / f"web/{role}", stage / "web")
    if (stage / "web/assets.go").exists():
        (stage / "web/assets.go").unlink()
    for item in (stage / "web").rglob("*"):
        if item.is_file():
            item.chmod(0o644)
    add_common_files(root, stage, archive, arch)

    built = temporary / f"{name}.tar.gz"
    archive_tree(stage, built, include_root=True)
    output = dist / built.name
    atomic_copy(built, output)
    return output


def build_fnos_connector(root: Path, dist: Path, arch: str, archive: Path, temporary: Path) -> Path:
    source = root / "packaging/fnos-connector"
    outer = temporary / f"fnos-outer-{arch}"
    app = temporary / f"fnos-app-{arch}"
    outer.mkdir()
    app.mkdir()

    copy_tree(source / "cmd", outer / "cmd")
    copy_tree(source / "config", outer / "config")
    copy_file(source / "ICON.PNG", outer / "ICON.PNG")
    copy_file(source / "ICON_256.PNG", outer / "ICON_256.PNG")
    source_manifest = (source / "manifest").read_text(encoding="utf-8")
    platform_line = f"platform              = {ARCHIVES[arch]['fnos_platform']}"
    if len(re.findall(r"(?m)^platform\s*=\s*x86\s*$", source_manifest)) != 1:
        raise RuntimeError("fnOS manifest platform template is missing or ambiguous")
    manifest = re.sub(r"(?m)^platform\s*=\s*x86\s*$", platform_line, source_manifest, count=1, flags=re.M)
    release_version = RELEASE_VERSION.removeprefix("v")
    version_line = f"version               = {release_version}"
    if len(re.findall(r"(?m)^version\s*=\s*\S+\s*$", manifest)) != 1:
        raise RuntimeError("fnOS manifest version template is missing or ambiguous")
    manifest = re.sub(r"(?m)^version\s*=\s*\S+\s*$", version_line, manifest, count=1, flags=re.M)
    (outer / "manifest").write_text(manifest, encoding="utf-8")
    (outer / "manifest").chmod(0o644)

    copy_tree(source / "app", app)
    copy_tree(source / "config", app / "config")
    copy_file(dist / f"go/linux-{arch}/yunqiao-connector", app / "bin/yunqiao-connector", 0o755)
    verify_elf(app / "bin/yunqiao-connector", arch)
    extract_frp(archive, arch, "frpc", app / "bin/frpc", 0o755)
    verify_elf(app / "bin/frpc", arch)
    add_common_files(root, app, archive, arch)

    app_archive = temporary / f"app-{arch}.tgz"
    archive_tree(app, app_archive, include_root=False)
    copy_file(app_archive, outer / "app.tgz")
    built = temporary / f"yunqiao-connector-fnos-{arch}.fpk"
    archive_tree(outer, built, include_root=False)
    output = dist / built.name
    atomic_copy(built, output)
    return output


def write_checksums(dist: Path, packages: list[Path]) -> None:
    content = "".join(f"{sha256(path)}  {path.name}\n" for path in sorted(packages))
    temporary = dist / ".SHA256SUMS.release-tmp"
    try:
        temporary.write_text(content, encoding="utf-8")
        temporary.chmod(0o644)
        os.replace(temporary, dist / "SHA256SUMS")
    finally:
        temporary.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--amd64-archive", type=Path, required=True)
    parser.add_argument("--arm64-archive", type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve()
    if RELEASE_VERSION != "dev" and re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", RELEASE_VERSION) is None:
        raise RuntimeError("formal release version must use strict stable vX.Y.Z without leading zeroes")
    dist = root / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    archives = {"amd64": args.amd64_archive.resolve(), "arm64": args.arm64_archive.resolve()}
    for arch, archive in archives.items():
        verify_archive(archive, arch)

    packages: list[Path] = []
    with tempfile.TemporaryDirectory(prefix="yunqiao-release-") as temporary_name:
        temporary = Path(temporary_name)
        for arch in ("amd64", "arm64"):
            for role in ("manager", "connector"):
                packages.append(build_linux_package(root, dist, role, arch, archives[arch], temporary))
            packages.append(build_fnos_connector(root, dist, arch, archives[arch], temporary))
        write_checksums(dist, packages)

    for package in sorted(packages):
        print(f"built {package} sha256={sha256(package)}")
    print(f"built {dist / 'SHA256SUMS'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
