#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)
PYTHON_BIN=${PYTHON_BIN:-python3}
GO_BIN=${GO_BIN:-go}

if [ "${SKIP_BUILD:-0}" = "1" ]; then
    exec "${PYTHON_BIN}" "${ROOT}/tests/package_release.py" --structure-only
fi

fail() {
    printf 'build_release: %s\n' "$*" >&2
    exit 1
}

[ -n "${FRP_AMD64_ARCHIVE:-}" ] || fail "FRP_AMD64_ARCHIVE must point to frp_0.72.0_linux_amd64.tar.gz; downloads are never implicit"
[ -n "${FRP_ARM64_ARCHIVE:-}" ] || fail "FRP_ARM64_ARCHIVE must point to frp_0.72.0_linux_arm64.tar.gz; downloads are never implicit"
[ -f "${FRP_AMD64_ARCHIVE}" ] || fail "FRP_AMD64_ARCHIVE does not exist or is not a regular file: ${FRP_AMD64_ARCHIVE}"
[ -f "${FRP_ARM64_ARCHIVE}" ] || fail "FRP_ARM64_ARCHIVE does not exist or is not a regular file: ${FRP_ARM64_ARCHIVE}"
command -v "${PYTHON_BIN}" >/dev/null 2>&1 || fail "Python interpreter not found: ${PYTHON_BIN}"
command -v "${GO_BIN}" >/dev/null 2>&1 || fail "Go compiler not found: ${GO_BIN}; set GO_BIN explicitly"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required"

RELEASE_VERSION=${YUNQIAO_RELEASE_VERSION:-dev}
if [ "${RELEASE_VERSION}" = "dev" ]; then
    RELEASE_SEQUENCE=${YUNQIAO_RELEASE_SEQUENCE:-0}
    [ "${RELEASE_SEQUENCE}" = "0" ] || fail "an unsigned development build must use YUNQIAO_RELEASE_SEQUENCE=0"
    RELEASE_COMMIT=unknown
    printf 'build_release: WARNING: dev packages are unsigned, unpublishable development artifacts.\n' >&2
else
    RELEASE_SEQUENCE=${YUNQIAO_RELEASE_SEQUENCE:-}
    command -v git >/dev/null 2>&1 || fail "git is required to pin a formal release to HEAD"
    RELEASE_COMMIT=$(git -C "${ROOT}" rev-parse --verify HEAD) || fail "cannot resolve release HEAD"
fi

"${PYTHON_BIN}" - "${RELEASE_VERSION}" "${RELEASE_SEQUENCE}" "${RELEASE_COMMIT}" <<'PY'
import re
import sys
version, sequence, commit = sys.argv[1:]
if version != "dev":
    if not re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version):
        raise SystemExit("build_release: formal version must use strict stable vX.Y.Z without leading zeroes")
    if re.fullmatch(r"[0-9]+", sequence) is None or not 1 <= int(sequence) <= 9223372036854775807:
        raise SystemExit("build_release: YUNQIAO_RELEASE_SEQUENCE must be in 1..MaxInt64")
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit):
        raise SystemExit("build_release: release HEAD must be a 40/64-character lowercase commit")
PY
YUNQIAO_RELEASE_VERSION=${RELEASE_VERSION}
YUNQIAO_RELEASE_SEQUENCE=${RELEASE_SEQUENCE}
YUNQIAO_RELEASE_COMMIT=${RELEASE_COMMIT}
export YUNQIAO_RELEASE_VERSION YUNQIAO_RELEASE_SEQUENCE YUNQIAO_RELEASE_COMMIT

verify_archive() {
    archive=$1
    expected_name=$2
    expected_sha=$3
    actual_name=${archive##*/}
    [ "${actual_name}" = "${expected_name}" ] || fail "${archive}: expected official filename ${expected_name}"
    sum_output=$(sha256sum -- "${archive}") || fail "cannot hash ${archive}"
    actual_sha=${sum_output%% *}
    [ "${actual_sha}" = "${expected_sha}" ] || fail "${archive}: SHA256 ${actual_sha}, expected ${expected_sha}"
    printf 'verified %s  %s\n' "${actual_sha}" "${archive}"
}

verify_archive "${FRP_AMD64_ARCHIVE}" frp_0.72.0_linux_amd64.tar.gz daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804
verify_archive "${FRP_ARM64_ARCHIVE}" frp_0.72.0_linux_arm64.tar.gz 02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf

DIST="${ROOT}/dist"
cd "${ROOT}"
mkdir -p "${DIST}/go/linux-amd64" "${DIST}/go/linux-arm64"

LINK_FLAGS="-s -w -buildid= -X yunqiao/internal/buildinfo.Version=${YUNQIAO_RELEASE_VERSION} -X yunqiao/internal/buildinfo.Commit=${YUNQIAO_RELEASE_COMMIT} -X yunqiao/internal/buildinfo.ReleaseSeq=${YUNQIAO_RELEASE_SEQUENCE}"

build_binary() {
    arch=$1
    binary=$2
    output="${DIST}/go/linux-${arch}/${binary}"
    printf 'building linux/%s %s -> %s\n' "${arch}" "${binary}" "${output}"
    CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" \
        "${GO_BIN}" build -trimpath -ldflags="${LINK_FLAGS}" \
        -o "${output}" "./cmd/${binary}"
    chmod 0755 "${output}"
}

for arch in amd64 arm64; do
    build_binary "${arch}" yunqiao-manager
    build_binary "${arch}" yunqiao-connector
    build_binary "${arch}" yunqiao-supervisor
done

"${PYTHON_BIN}" "${ROOT}/scripts/build_release.py" \
    --root "${ROOT}" \
    --amd64-archive "${FRP_AMD64_ARCHIVE}" \
    --arm64-archive "${FRP_ARM64_ARCHIVE}"

"${PYTHON_BIN}" "${ROOT}/tests/package_release.py" --artifacts-only
printf 'release build complete; artifacts are in %s\n' "${DIST}"
if [ "${YUNQIAO_RELEASE_VERSION}" = "dev" ]; then
    printf 'UNSIGNED DEVELOPMENT BUILD: version=dev, release_seq=0; do not publish or automatically install.\n' >&2
fi
