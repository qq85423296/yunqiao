#!/usr/bin/env bash
# Mirror one release and its packaged assets to the Gitee repository.
#
# Usage: GITEE_TOKEN=<token> scripts/sync-gitee-release.sh <tag> [assets_dir]
# The assets directory defaults to dist. Assets already attached to the Gitee
# release are skipped, so the script can resume after a partial failure.
# The token is only passed in request bodies and is never printed.

set -euo pipefail

tag=${1:?usage: GITEE_TOKEN=<token> scripts/sync-gitee-release.sh <tag> [assets_dir]}
assets_dir=${2:-dist}
gitee_repo=${GITEE_REPO:-zhpjuyun/yunqiao}
github_repo=${GITHUB_REPO:-qq85423296/yunqiao}
gitee_api="https://gitee.com/api/v5/repos/${gitee_repo}"
: "${GITEE_TOKEN:?GITEE_TOKEN is required}"
[ -d "$assets_dir" ] || { echo "assets directory not found: $assets_dir" >&2; exit 1; }

request() {
    curl -fsS --connect-timeout 15 --max-time 180 --retry 3 --retry-delay 2 "$@"
}

# Gitee answers 200 with a `null` body when the tag has no release, so decide
# by reading the id instead of trusting the HTTP status alone.
release_id=$(request "${gitee_api}/releases/tags/${tag}" 2>/dev/null \
    | python3 -c 'import json,sys
try:
    data = json.load(sys.stdin)
except Exception:
    data = None
print(data.get("id") if isinstance(data, dict) else "") if isinstance(data, dict) else print("")' \
    | tail -n 1)
if [ -n "${release_id}" ]; then
    echo "Gitee release ${tag} already exists (id ${release_id})."
else
    github_headers=()
    if [ -n "${GITHUB_TOKEN:-}" ]; then
        github_headers=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
    fi
    github_json=$(request "${github_headers[@]}" "https://api.github.com/repos/${github_repo}/releases/tags/${tag}")
    release_name=$(printf '%s' "$github_json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("name") or "")')
    release_body=$(printf '%s' "$github_json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("body") or "")')
    create_json=$(request -X POST "${gitee_api}/releases" \
        --data-urlencode "access_token=${GITEE_TOKEN}" \
        --data-urlencode "tag_name=${tag}" \
        --data-urlencode "name=${release_name:-Yunqiao ${tag}}" \
        --data-urlencode "target_commitish=main" \
        --data-urlencode "body=${release_body}")
    release_id=$(printf '%s' "$create_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
    echo "Created Gitee release ${tag} (id ${release_id})."
fi
echo "Gitee release page: https://gitee.com/${gitee_repo}/releases/tag/${tag}"

attached_names() {
    request "${gitee_api}/releases/${release_id}" \
        | python3 -c 'import json,sys
data = json.load(sys.stdin)
for asset in (data.get("assets") or []):
    print(asset.get("name") or "")'
}

for asset in \
    SHA256SUMS \
    yunqiao-manager-linux-amd64.tar.gz \
    yunqiao-manager-linux-arm64.tar.gz \
    yunqiao-connector-linux-amd64.tar.gz \
    yunqiao-connector-linux-arm64.tar.gz \
    yunqiao-connector-fnos-amd64.fpk \
    yunqiao-connector-fnos-arm64.fpk; do
    path="${assets_dir}/${asset}"
    [ -f "$path" ] || { echo "missing asset: ${path}" >&2; exit 1; }
    if printf '%s\n' "$(attached_names)" | grep -qx "${asset}"; then
        echo "Skip ${asset}: already attached."
        continue
    fi
    echo "Uploading ${asset}..."
    request -X POST "${gitee_api}/releases/${release_id}/attach_files" \
        -F "access_token=${GITEE_TOKEN}" \
        -F "file=@${path}" >/dev/null
done

request "${gitee_api}/releases/${release_id}" | python3 -c '
import json,sys
release = json.load(sys.stdin) or {}
assets = release.get("assets") or []
print("Gitee release %s now lists %d assets:" % (release.get("tag_name"), len(assets)))
for asset in assets:
    print(" -", asset.get("name"))
'
