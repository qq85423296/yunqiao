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

build_role() {
    arch=$1
    role=$2
    output="${DIST}/go/linux-${arch}/yunqiao-${role}"
    printf 'building linux/%s yunqiao-%s -> %s\n' "${arch}" "${role}" "${output}"
    CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" \
        "${GO_BIN}" build -trimpath -ldflags='-s -w -buildid=' \
        -o "${output}" "./cmd/yunqiao-${role}"
    chmod 0755 "${output}"
}

for arch in amd64 arm64; do
    build_role "${arch}" manager
    build_role "${arch}" connector
done

"${PYTHON_BIN}" "${ROOT}/scripts/build_release.py" \
    --root "${ROOT}" \
    --amd64-archive "${FRP_AMD64_ARCHIVE}" \
    --arm64-archive "${FRP_ARM64_ARCHIVE}"

YUNQIAO_RELEASE_VERSION=${YUNQIAO_RELEASE_VERSION:-dev}

"${PYTHON_BIN}" "${ROOT}/tests/package_release.py" --artifacts-only
printf 'release build complete; artifacts are in %s\n' "${DIST}"
