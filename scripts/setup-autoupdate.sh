#!/bin/sh
# Initialize a new signed-update layout from explicitly trusted local inputs.
# This script never downloads, extracts a package itself, or starts/stops a service.
set -eu
umask 077

PROGRAM=${0##*/}

usage() {
    cat <<EOF
Usage: ${PROGRAM} \
  --role manager|connector \
  --package /absolute/path/yunqiao-ROLE-linux-ARCH.tar.gz \
  --manifest /absolute/path/update-manifest.json \
  --signature /absolute/path/update-manifest.sig \
  --public-key-file /absolute/path/verified-ed25519-public-key \
  --supervisor /absolute/path/independently-trusted-yunqiao-supervisor \
  --root /absolute/new/supervisor/root \
  --data-dir /absolute/external/data/directory \
  --config /absolute/new/supervisor.json \
  --uid CHILD_UID --gid CHILD_GID

The public key file contains one base64raw (unpadded standard base64) encoding
of a 32-byte Ed25519 public key. The supervisor must be built or authenticated
independently; do not extract it from the unverified package for this purpose.

Existing config files and old/nonempty Root layouts are never overwritten.
Only an existing empty Root, optionally containing an empty libexec directory,
is accepted. Parent directories of Root, DataDir and Config must already exist.
An absent DataDir is created empty and is never populated by migration.

The legacy yunqiao-ROLE.service must be inactive. This script checks its state
with read-only systemctl is-active and never stops or disables it. No sudo,
useradd, systemctl enable/start, listener, or foreground run is performed.
EOF
}

fail() {
    printf '%s: %s\n' "${PROGRAM}" "$*" >&2
    exit 1
}

ROLE=
PACKAGE=
MANIFEST=
SIGNATURE=
PUBLIC_KEY_FILE=
SUPERVISOR=
ROOT=
DATA_DIR=
CONFIG=
CHILD_UID=
CHILD_GID=

while [ "$#" -gt 0 ]; do
    case "$1" in
        --help|-h) usage; exit 0 ;;
    esac
    [ "$#" -ge 2 ] || fail "missing value for $1"
    case "$1" in
        --role) ROLE=$2 ;;
        --package) PACKAGE=$2 ;;
        --manifest) MANIFEST=$2 ;;
        --signature) SIGNATURE=$2 ;;
        --public-key-file) PUBLIC_KEY_FILE=$2 ;;
        --supervisor) SUPERVISOR=$2 ;;
        --root) ROOT=$2 ;;
        --data-dir) DATA_DIR=$2 ;;
        --config) CONFIG=$2 ;;
        --uid) CHILD_UID=$2 ;;
        --gid) CHILD_GID=$2 ;;
        *) fail "unknown option: $1" ;;
    esac
    shift 2
done

[ -n "${ROLE}" ] || fail "--role is required"
[ -n "${PACKAGE}" ] || fail "--package is required"
[ -n "${MANIFEST}" ] || fail "--manifest is required"
[ -n "${SIGNATURE}" ] || fail "--signature is required"
[ -n "${PUBLIC_KEY_FILE}" ] || fail "--public-key-file is required"
[ -n "${SUPERVISOR}" ] || fail "--supervisor is required"
[ -n "${ROOT}" ] || fail "--root is required"
[ -n "${DATA_DIR}" ] || fail "--data-dir is required"
[ -n "${CONFIG}" ] || fail "--config is required"
[ -n "${CHILD_UID}" ] || fail "--uid is required"
[ -n "${CHILD_GID}" ] || fail "--gid is required"

case "${ROLE}" in manager|connector) ;; *) fail "--role must be manager or connector" ;; esac
case "${CHILD_UID}" in *[!0-9]*) fail "--uid must be an unsigned decimal integer" ;; esac
case "${CHILD_GID}" in *[!0-9]*) fail "--gid must be an unsigned decimal integer" ;; esac
for path_value in "${ROOT}" "${DATA_DIR}" "${CONFIG}"; do
    case "${path_value}" in /*) ;; *) fail "--root, --data-dir and --config require absolute paths" ;; esac
done

command -v python3 >/dev/null 2>&1 || fail "python3 is required for safe JSON generation and path handling"
command -v systemctl >/dev/null 2>&1 || fail "systemctl is required to prove the legacy service is inactive"
CURRENT_UID=$(id -u)
CURRENT_GID=$(id -g)
OLD_UNIT="yunqiao-${ROLE}.service"

# Read-only mutual-exclusion check. Inactive/failed are safe; every active,
# transitional, unavailable, or unrecognized state fails closed. No stop,
# disable, kill, process-name lookup, or port-based lookup is attempted.
set +e
OLD_STATE=$(systemctl is-active "${OLD_UNIT}" 2>/dev/null)
OLD_STATUS=$?
set -e
case "${OLD_STATE}" in
    inactive|failed) ;;
    active|activating|deactivating|reloading)
        fail "${OLD_UNIT} is ${OLD_STATE}; refusing concurrent operation. Its owner must audit and stop it separately; no service was changed"
        ;;
    *)
        fail "cannot prove ${OLD_UNIT} is inactive (systemctl status ${OLD_STATUS}, state '${OLD_STATE:-unavailable}'); no files or services were changed"
        ;;
esac

# Python supplies strict base64/UID/path checks, JSON escaping, non-following
# regular-input checks, and O_EXCL creation. It does not inspect or extract the
# signed package: the independently trusted supervisor remains the verifier.
python3 - \
    "${ROLE}" "${PACKAGE}" "${MANIFEST}" "${SIGNATURE}" \
    "${PUBLIC_KEY_FILE}" "${SUPERVISOR}" "${ROOT}" "${DATA_DIR}" \
    "${CONFIG}" "${CHILD_UID}" "${CHILD_GID}" "${CURRENT_UID}" "${CURRENT_GID}" <<'PY'
import base64
import binascii
import json
import os
import shutil
import stat
import sys

(
    role, package, manifest, signature, key_file, supervisor,
    root, data_dir, config_path, uid_text, gid_text, current_uid_text,
    current_gid_text,
) = sys.argv[1:]


class SetupError(Exception):
    pass


def show_exception(kind, error, traceback):
    if kind is SetupError:
        print(f"setup-autoupdate: {error}", file=sys.stderr)
        return
    sys.__excepthook__(kind, error, traceback)


sys.excepthook = show_exception


def clean_absolute(label, value):
    if not value.startswith("/") or value.startswith("//") or "\x00" in value:
        raise SetupError(f"{label} must be an absolute path without NUL or a double leading slash")
    cleaned = os.path.normpath(value)
    if cleaned == "/":
        raise SetupError(f"{label} must not be the filesystem root")
    if cleaned != value:
        raise SetupError(f"{label} must be a clean absolute path without '.', '..' or a trailing slash")
    return cleaned


def reject_symlink_components(path):
    current = os.path.sep
    for component in path.strip(os.path.sep).split(os.path.sep):
        current = os.path.join(current, component)
        if stat.S_ISLNK(os.lstat(current).st_mode):
            raise SetupError(f"path contains a symlink component: {current}")


def lstat(path):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def regular_input(label, path, executable=False):
    info = lstat(path)
    if info is None or not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise SetupError(f"{label} must be an existing regular, non-symlink file")
    reject_symlink_components(path)
    if not os.access(path, os.R_OK):
        raise SetupError(f"{label} is not readable")
    if executable and info.st_mode & 0o111 == 0:
        raise SetupError(f"{label} must be executable")


def existing_directory(label, path):
    info = lstat(path)
    if info is None or not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise SetupError(f"{label} must be an existing non-symlink directory: {path}")
    reject_symlink_components(path)
    return info


def nested(first, second):
    try:
        return os.path.commonpath((first, second)) == first
    except ValueError:
        return False


def exclusive_write(path, data, mode):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, mode)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)
            output.flush()
            os.fchmod(output.fileno(), mode)
            os.fsync(output.fileno())
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


root = clean_absolute("--root", root)
data_dir = clean_absolute("--data-dir", data_dir)
config_path = clean_absolute("--config", config_path)
package = clean_absolute("--package", package)
manifest = clean_absolute("--manifest", manifest)
signature = clean_absolute("--signature", signature)
key_file = clean_absolute("--public-key-file", key_file)
supervisor = clean_absolute("--supervisor", supervisor)

# Check both lexical and resolved paths so an existing symlink cannot hide a
# Root/DataDir nesting violation. Existing symlink endpoints are rejected below.
for first_label, first, second_label, second in (
    ("Root", root, "DataDir", data_dir),
    ("Root", os.path.realpath(root), "DataDir", os.path.realpath(data_dir)),
):
    if nested(first, second) or nested(second, first):
        raise SetupError(f"{first_label} and {second_label} must not contain one another")
if nested(root, config_path):
    raise SetupError("Config must be outside Root so the new Root contains only libexec before init")
if nested(data_dir, config_path):
    raise SetupError("Config must be outside DataDir so the child cannot replace trusted supervisor configuration")

try:
    child_uid = int(uid_text, 10)
    child_gid = int(gid_text, 10)
    current_uid = int(current_uid_text, 10)
    current_gid = int(current_gid_text, 10)
except ValueError as error:
    raise SetupError("UID/GID values must be decimal integers") from error
for label, value in (("child UID", child_uid), ("child GID", child_gid)):
    if value < 0 or value > 4294967294:
        raise SetupError(f"{label} is outside the Linux uid_t/gid_t range")
if current_uid == 0:
    if child_uid == 0 or child_gid == 0:
        raise SetupError("a root supervisor requires nonzero child UID and GID")
else:
    if child_uid != current_uid or child_gid != current_gid:
        raise SetupError("a non-root supervisor may use only its own current UID and GID")

for label, path in (
    ("Package", package), ("Manifest", manifest), ("Signature", signature),
    ("Public key", key_file),
):
    regular_input(label, path)
regular_input("Trusted supervisor", supervisor, executable=True)
for label, path in (("Manifest", manifest), ("Signature", signature)):
    if lstat(path).st_uid != current_uid:
        raise SetupError(f"{label} must be owned by the current supervisor UID ({current_uid}) before init")
if lstat(config_path) is not None:
    raise SetupError(f"Config already exists; refusing to overwrite: {config_path}")
config_parent_info = existing_directory("Config parent", os.path.dirname(config_path))
if current_uid == 0 and (config_parent_info.st_uid != 0 or config_parent_info.st_mode & 0o022):
    raise SetupError("a root-owned Config requires a root-owned parent that is not group/world writable")
existing_directory("Root parent", os.path.dirname(root))
existing_directory("DataDir parent", os.path.dirname(data_dir))

try:
    with open(key_file, "r", encoding="ascii") as key_input:
        key_text = key_input.read().strip()
    if len(key_text) != 43 or "=" in key_text:
        raise SetupError("public key must be unpadded base64raw encoding of exactly 32 bytes")
    key_bytes = base64.b64decode(key_text + "=", validate=True)
    canonical_key = base64.b64encode(key_bytes).decode("ascii").rstrip("=")
    if len(key_bytes) != 32 or canonical_key != key_text:
        raise SetupError("public key is not canonical base64raw Ed25519 key material")
except (UnicodeError, binascii.Error) as error:
    raise SetupError("public key is not valid base64raw Ed25519 key material") from error

expected_owner = 0 if current_uid == 0 else current_uid
root_info = lstat(root)
if root_info is not None:
    reject_symlink_components(root)
    if not stat.S_ISDIR(root_info.st_mode) or stat.S_ISLNK(root_info.st_mode):
        raise SetupError("Root must be a non-symlink directory")
    if root_info.st_uid != expected_owner or root_info.st_mode & 0o022:
        raise SetupError("Root must be owned by root (or the current non-root supervisor) and not group/world writable")
    entries = set(os.listdir(root))
    if entries - {"libexec"}:
        raise SetupError("Root has an existing/old layout; refusing migration or overwrite; choose a new Root")
else:
    os.mkdir(root, 0o755)
    os.chmod(root, 0o755)

libexec = os.path.join(root, "libexec")
libexec_info = lstat(libexec)
if libexec_info is not None:
    if not stat.S_ISDIR(libexec_info.st_mode) or stat.S_ISLNK(libexec_info.st_mode):
        raise SetupError("Root/libexec must be a non-symlink directory")
    if libexec_info.st_uid != expected_owner or libexec_info.st_mode & 0o022:
        raise SetupError("Root/libexec has unsafe ownership or permissions")
    if os.listdir(libexec):
        raise SetupError("Root/libexec is not empty; refusing to overwrite a supervisor or old layout")
else:
    os.mkdir(libexec, 0o755)
    os.chmod(libexec, 0o755)

stable_supervisor = os.path.join(libexec, "yunqiao-supervisor")
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
if hasattr(os, "O_NOFOLLOW"):
    flags |= os.O_NOFOLLOW
try:
    destination = os.open(stable_supervisor, flags, 0o755)
    try:
        with os.fdopen(destination, "wb") as output, open(supervisor, "rb") as source:
            shutil.copyfileobj(source, output)
            output.flush()
            os.fchmod(output.fileno(), 0o755)
            os.fsync(output.fileno())
    except BaseException:
        try:
            os.unlink(stable_supervisor)
        except OSError:
            pass
        raise
except FileExistsError as error:
    raise SetupError("stable supervisor already exists; refusing to overwrite") from error

if lstat(data_dir) is None:
    os.mkdir(data_dir, 0o700)
    if current_uid == 0:
        os.chown(data_dir, child_uid, child_gid)
    os.chmod(data_dir, 0o700)
else:
    data_info = existing_directory("DataDir", data_dir)
    if current_uid != 0 and data_info.st_uid != current_uid:
        raise SetupError("a non-root DataDir must be owned by the current user")
    # Existing data is never recursively chowned, moved, copied, or deleted.

args = []
if role == "manager":
    args = [
        "-db-path", "{data}/manager.db",
        "-frps-binary", "{release}/bin/frps",
        "-work-dir", "{data}/work",
    ]
else:
    args = [
        "-data-dir", "{data}",
        "-platform", "linux",
        "-frpc-binary", "{release}/bin/frpc",
    ]
config = {
    "root": root,
    "role": role,
    "data_dir": data_dir,
    "public_key": canonical_key,
    "check_interval": "6h",
    "health_timeout": "30s",
    "stop_timeout": "15s",
    "child_uid": child_uid,
    "child_gid": child_gid,
    "args": args,
}
encoded = (json.dumps(config, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
exclusive_write(config_path, encoded, 0o600)
PY

STABLE_SUPERVISOR="${ROOT}/libexec/yunqiao-supervisor"
if ! "${STABLE_SUPERVISOR}" init \
    -config "${CONFIG}" \
    -manifest "${MANIFEST}" \
    -signature "${SIGNATURE}" \
    -package "${PACKAGE}"; then
    fail "trusted supervisor init failed; no service was started. Preserve the evidence and use fresh paths after review; setup will not overwrite this layout"
fi

printf 'Signed-update initialization completed; no service was enabled, started, stopped, or disabled.\n'
printf 'Review the new 0600 config and complete the application args before the first run: %s\n' "${CONFIG}"
python3 - "${STABLE_SUPERVISOR}" "${CONFIG}" "yunqiao-${ROLE}-autoupdate.service" <<'PY'
import shlex
import sys
supervisor, config, unit = sys.argv[1:]
print("Explicit foreground command (only after review):")
print("  " + " ".join(shlex.quote(part) for part in (supervisor, "run", "-config", config)))
print("After separately rendering, reviewing, and installing the autoupdate systemd template:")
print("  systemctl daemon-reload")
print("  systemctl enable --now " + shlex.quote(unit))
PY
