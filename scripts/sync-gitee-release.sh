#!/usr/bin/env bash
# Mirror one signed release and read back every public asset from both hosts.
# Usage: GITEE_TOKEN=<token> scripts/sync-gitee-release.sh <tag> [assets_dir]
set -euo pipefail
umask 077

tag=${1:?usage: GITEE_TOKEN=<token> scripts/sync-gitee-release.sh <tag> [assets_dir]}
assets_dir=${2:-dist}
gitee_repo=${GITEE_REPO:-zhpjuyun/yunqiao}
github_repo=${GITHUB_REPO:-qq85423296/yunqiao}
gitee_api="https://gitee.com/api/v5/repos/${gitee_repo}"
github_api="https://api.github.com/repos/${github_repo}"
: "${GITEE_TOKEN:?GITEE_TOKEN is required; dual-source publication cannot be skipped}"
[ -d "$assets_dir" ] || { echo "assets directory not found: $assets_dir" >&2; exit 1; }
for tool in curl python3 sha256sum cmp mktemp; do command -v "$tool" >/dev/null 2>&1 || { echo "missing tool: $tool" >&2; exit 1; }; done

packages=(
    yunqiao-manager-linux-amd64.tar.gz
    yunqiao-manager-linux-arm64.tar.gz
    yunqiao-connector-linux-amd64.tar.gz
    yunqiao-connector-linux-arm64.tar.gz
    yunqiao-connector-fnos-amd64.fpk
    yunqiao-connector-fnos-arm64.fpk
)
assets=("${packages[@]}" SHA256SUMS update-manifest.json update-manifest.sig)
expected_commit=$(python3 - "$tag" "$assets_dir" "${packages[@]}" <<'PY'
import hashlib, json, os, pathlib, re, sys
version, directory = sys.argv[1], pathlib.Path(sys.argv[2])
expected = sys.argv[3:]
if re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version) is None:
    raise SystemExit("release tag must be strict stable vX.Y.Z")
manifest_path = directory / "update-manifest.json"
signature_path = directory / "update-manifest.sig"
for metadata_path in (manifest_path, signature_path, directory / "SHA256SUMS"):
    if not metadata_path.is_file() or metadata_path.is_symlink():
        raise SystemExit(f"unsafe local release metadata: {metadata_path.name}")
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
if manifest.get("schema") != 1 or manifest.get("app") != "yunqiao" or manifest.get("channel") != "stable" or manifest.get("version") != version:
    raise SystemExit("manifest identity does not match release tag")
commit = manifest.get("commit", "")
if re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit) is None:
    raise SystemExit("manifest commit must be 40/64 lowercase hexadecimal")
sequence = manifest.get("release_seq")
if type(sequence) is not int or not 1 <= sequence <= 9223372036854775807:
    raise SystemExit("manifest release_seq is outside 1..MaxInt64")
if len(signature_path.read_bytes()) != 64:
    raise SystemExit("update-manifest.sig must contain exactly raw 64 bytes")
listed = manifest.get("assets")
if not isinstance(listed, list) or len(listed) != 6:
    raise SystemExit("manifest must contain exactly six package assets")
by_name = {}
for asset in listed:
    if not isinstance(asset, dict) or asset.get("name") in by_name:
        raise SystemExit("invalid or duplicate manifest asset")
    by_name[asset.get("name")] = asset
if set(by_name) != set(expected):
    raise SystemExit("manifest package names do not match the six-package whitelist")
checksum_rows = (directory / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
if len(checksum_rows) != 6:
    raise SystemExit("SHA256SUMS must contain exactly six package rows")
checksums = {}
for row in checksum_rows:
    digest, separator, name = row.partition("  ")
    if not separator or not re.fullmatch(r"[0-9a-f]{64}", digest) or name in checksums:
        raise SystemExit("invalid or duplicate SHA256SUMS row")
    checksums[name] = digest
if set(checksums) != set(expected):
    raise SystemExit("SHA256SUMS names differ from the six packages")
for name in expected:
    path = directory / name
    stat = path.lstat()
    if not path.is_file() or path.is_symlink() or stat.st_size < 1:
        raise SystemExit(f"unsafe local package: {name}")
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    asset = by_name[name]
    if actual != checksums[name] or asset.get("sha256") != actual or asset.get("size") != stat.st_size:
        raise SystemExit(f"local package/hash/size mismatch: {name}")
    if type(asset.get("rollback_safe")) is not bool or not asset.get("data_schema"):
        raise SystemExit(f"missing compatibility assertion: {name}")
print(commit)
PY
) || exit 1

tmp=$(mktemp -d /tmp/yunqiao-release-sync.XXXXXX)
cleanup() {
    status=$?
    trap - EXIT INT TERM
    case "$tmp" in /tmp/yunqiao-release-sync.*) rm -rf -- "$tmp" ;; esac
    exit "$status"
}
trap cleanup EXIT INT TERM

read_url() {
    curl -fsS --connect-timeout 15 --max-time 180 --retry 3 --retry-delay 2 \
        --proto '=https' --proto-redir '=https' "$@"
}
write_url() {
    # Do not blindly retry an ambiguous POST; rerunning this script is resumable.
    curl -fsS --connect-timeout 15 --max-time 600 --proto '=https' --proto-redir '=https' "$@"
}
github_get() {
    local headers=(-H 'Accept: application/vnd.github+json' -H 'X-GitHub-Api-Version: 2022-11-28')
    if [ -n "${GITHUB_TOKEN:-}" ]; then headers+=(-H "Authorization: Bearer ${GITHUB_TOKEN}"); fi
    # No -L: API credentials must never be forwarded to a redirect target.
    read_url "${headers[@]}" "$@"
}
download_public() {
    # Public release bytes never need a repository token or cookies.
    curl -fsSL --connect-timeout 15 --max-time 600 --retry 2 --retry-delay 2 \
        --proto '=https' --proto-redir '=https' -H 'Authorization:' -H 'Cookie:' \
        "$1" -o "$2"
}
json_value() {
    python3 - "$1" "$2" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
for key in sys.argv[2].split("."):
    value = value[key]
print(value)
PY
}

# Verify both tags resolve to the exact signed commit, not a floating branch.
github_get "${github_api}/releases/tags/${tag}" >"${tmp}/github-release.json"
python3 - "${tmp}/github-release.json" "$tag" <<'PY'
import json, sys
release = json.load(open(sys.argv[1], encoding="utf-8"))
assert release.get("tag_name") == sys.argv[2] and not release.get("draft") and not release.get("prerelease")
PY
github_get "${github_api}/commits/${tag}" >"${tmp}/github-commit.json"
github_commit=$(json_value "${tmp}/github-commit.json" sha)
[ "$github_commit" = "$expected_commit" ] || { echo "GitHub tag commit differs from signed manifest" >&2; exit 1; }

# Gitee can answer 200/null for a missing release; only that shape or HTTP 404
# permits creation. Network and server failures never fall through to creation.
gitee_status=$(curl -sS --connect-timeout 15 --max-time 180 --proto '=https' \
    "${gitee_api}/releases/tags/${tag}" -o "${tmp}/gitee-release.json" -w '%{http_code}')
release_id=""
if [ "$gitee_status" = 200 ]; then
    release_id=$(python3 - "${tmp}/gitee-release.json" "$tag" <<'PY'
import json, sys
release = json.load(open(sys.argv[1], encoding="utf-8"))
if release is None:
    print("")
elif isinstance(release, dict):
    assert release.get("tag_name") == sys.argv[2]
    print(release.get("id") or "")
else:
    raise SystemExit("invalid Gitee release response")
PY
)
elif [ "$gitee_status" != 404 ]; then
    echo "Gitee release query failed with HTTP $gitee_status" >&2
    exit 1
fi
if [ -z "$release_id" ]; then
    release_name=$(python3 - "${tmp}/github-release.json" "$tag" <<'PY'
import json, sys
release = json.load(open(sys.argv[1], encoding="utf-8"))
print(release.get("name") or ("Yunqiao " + sys.argv[2]))
PY
)
    release_body=$(python3 - "${tmp}/github-release.json" <<'PY'
import json, sys
release = json.load(open(sys.argv[1], encoding="utf-8"))
print(release.get("body") or "")
PY
)
    write_url -X POST "${gitee_api}/releases" \
        --data-urlencode "access_token=${GITEE_TOKEN}" \
        --data-urlencode "tag_name=${tag}" \
        --data-urlencode "name=${release_name}" \
        --data-urlencode "target_commitish=${expected_commit}" \
        --data-urlencode "body=${release_body}" >"${tmp}/gitee-created.json"
    release_id=$(json_value "${tmp}/gitee-created.json" id)
fi
case "$release_id" in ''|*[!0-9]*) echo "invalid Gitee release id" >&2; exit 1;; esac

gitee_commit_status=$(curl -sS --connect-timeout 15 --max-time 180 --proto '=https' \
    "${gitee_api}/commits/${tag}" -o "${tmp}/gitee-commit.json" -w '%{http_code}')
[ "$gitee_commit_status" = 200 ] || { echo "cannot resolve Gitee tag commit" >&2; exit 1; }
gitee_commit=$(json_value "${tmp}/gitee-commit.json" sha)
[ "$gitee_commit" = "$expected_commit" ] || { echo "Gitee tag commit differs from signed manifest" >&2; exit 1; }

remote_asset_size() {
    python3 - "$1" "$2" <<'PY'
import json, sys
release = json.load(open(sys.argv[1], encoding="utf-8")) or {}
matches = [asset for asset in release.get("assets") or [] if asset.get("name") == sys.argv[2]]
if len(matches) > 1:
    raise SystemExit("duplicate remote asset name")
if not matches:
    print("missing")
else:
    print(matches[0].get("size") or 0)
PY
}

readback_asset() {
    local host=$1 asset=$2 url
    if [ "$host" = github ]; then
        url="https://github.com/${github_repo}/releases/download/${tag}/${asset}"
    else
        url="https://gitee.com/${gitee_repo}/releases/download/${tag}/${asset}"
    fi
    local downloaded="${tmp}/readback-${host}-${asset}"
    download_public "$url" "$downloaded"
    local local_path="${assets_dir}/${asset}"
    [ "$(wc -c <"$downloaded")" -eq "$(wc -c <"$local_path")" ]
    [ "$(sha256sum "$downloaded" | awk '{print $1}')" = "$(sha256sum "$local_path" | awk '{print $1}')" ]
    cmp -s "$local_path" "$downloaded"
}

# Existing same-name assets are skipped only after actual public readback proves
# identical bytes. Stale or mismatched assets fail closed and are never replaced.
read_url "${gitee_api}/releases/${release_id}" >"${tmp}/gitee-release.json"
for asset in "${assets[@]}"; do
    local_path="${assets_dir}/${asset}"
    [ -f "$local_path" ] && [ ! -L "$local_path" ] || { echo "missing or unsafe local asset: $local_path" >&2; exit 1; }
    remote_size=$(remote_asset_size "${tmp}/gitee-release.json" "$asset")
    if [ "$remote_size" != missing ]; then
        [ "$remote_size" -eq 0 ] || [ "$remote_size" -eq "$(wc -c <"$local_path")" ] || { echo "Gitee asset size mismatch: $asset" >&2; exit 1; }
        if readback_asset gitee "$asset"; then
            echo "Verified existing Gitee asset: $asset"
            continue
        fi
        echo "Gitee asset content mismatch: $asset; refusing to overwrite" >&2
        exit 1
    fi
    echo "Uploading ${asset}..."
    write_url -X POST "${gitee_api}/releases/${release_id}/attach_files" \
        -F "access_token=${GITEE_TOKEN}" -F "file=@${local_path}" >/dev/null
done

verify_remote_asset_list() {
    python3 - "$1" "$2" "$assets_dir" "${assets[@]}" <<'PY'
import json, os, sys
release_path, host, directory = sys.argv[1], sys.argv[2], sys.argv[3]
expected = sys.argv[4:]
release = json.load(open(release_path, encoding="utf-8")) or {}
assets = release.get("assets") or []
names = [asset.get("name") for asset in assets]
if len(names) != len(set(names)) or set(names) != set(expected) or len(names) != len(expected):
    raise SystemExit(f"{host} release must contain exactly the nine signed release assets")
for asset in assets:
    local_size = os.path.getsize(os.path.join(directory, asset["name"]))
    if asset.get("size") not in (None, 0, local_size):
        raise SystemExit(f"{host} asset size mismatch: {asset['name']}")
PY
}

# Re-read by tag because GitHub and Gitee release IDs are intentionally distinct.
github_get "${github_api}/releases/tags/${tag}" >"${tmp}/github-release.json"
read_url "${gitee_api}/releases/${release_id}" >"${tmp}/gitee-release.json"
verify_remote_asset_list "${tmp}/github-release.json" github
verify_remote_asset_list "${tmp}/gitee-release.json" gitee
for asset in "${assets[@]}"; do
    readback_asset github "$asset" || { echo "GitHub readback mismatch: $asset" >&2; exit 1; }
    readback_asset gitee "$asset" || { echo "Gitee readback mismatch: $asset" >&2; exit 1; }
    echo "Verified identical GitHub/Gitee asset: $asset"
done
printf 'Verified signed release %s at commit %s with six packages, SHA256SUMS, manifest and raw64 signature on both hosts.\n' "$tag" "$expected_commit"
