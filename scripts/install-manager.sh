#!/bin/sh
# The legacy one-command installer/updater is intentionally fail-closed.
# It performs no download, process operation, package extraction, or service action.
set -eu

cat >&2 <<'EOF'
scripts/install-manager.sh is disabled: it did not establish signed-release
trust and cannot safely update an arbitrary running installation. No files,
processes, services, packages, or network endpoints were touched.

Signed autoupdate initialization requires all of these local materials:
  1. An independently trusted yunqiao-supervisor binary, built from audited
     source or authenticated separately (never self-extracted from the package
     to bootstrap its own verification).
  2. The role/architecture package yunqiao-manager-linux-amd64.tar.gz or
     yunqiao-manager-linux-arm64.tar.gz downloaded from the matching release.
  3. That release's update-manifest.json and binary update-manifest.sig.
  4. A separately verified 32-byte Ed25519 public key encoded as unpadded
     standard base64 (base64raw); never trust a key introduced by the download.
  5. A new Root, an external DataDir, a new Config path, and dedicated nonzero
     child UID/GID values. Root and DataDir must not contain one another.
  6. An audit proving yunqiao-manager.service and every old foreground instance
     are stopped by their owner before the new autoupdate service is started.
     The setup checks the legacy systemd state but never stops it for you.

After reviewing docs/deployment/automatic-updates.md, invoke:
  scripts/setup-autoupdate.sh --help

This legacy entry point always exits nonzero. Repeating it is not an update
mechanism; YUNQIAO_YES and other legacy environment variables do not bypass the
safety stop. Signed releases and actual systemd installation/start/upgrade are
separate, explicitly reviewed operations.
EOF
exit 1
