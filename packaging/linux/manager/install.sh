#!/bin/sh
set -eu

ROLE=yunqiao-manager
PREFIX=/opt/yunqiao-manager
CONFIG_DIR=/etc/yunqiao-manager
CONFIG_FILE="${CONFIG_DIR}/manager.env"
DATA_DIR=/var/lib/yunqiao-manager
UNIT_FILE=/etc/systemd/system/yunqiao-manager.service
PACKAGE_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

[ "$(id -u)" = "0" ] || { printf 'Run this explicit installer as root.\n' >&2; exit 1; }
for command_name in install useradd groupadd getent mktemp; do
    command -v "${command_name}" >/dev/null 2>&1 || { printf 'Required command is missing: %s\n' "${command_name}" >&2; exit 1; }
done

install -d -m 0755 "${PREFIX}/bin" "${PREFIX}/scripts" "${PREFIX}/web" "${PREFIX}/systemd"
install -m 0755 "${PACKAGE_ROOT}/bin/yunqiao-manager" "${PREFIX}/bin/yunqiao-manager"
install -m 0755 "${PACKAGE_ROOT}/bin/frps" "${PREFIX}/bin/frps"
install -m 0755 "${PACKAGE_ROOT}/scripts/run.sh" "${PREFIX}/scripts/run.sh"
install -m 0644 "${PACKAGE_ROOT}/web/index.html" "${PREFIX}/web/index.html"
install -m 0644 "${PACKAGE_ROOT}/systemd/yunqiao-manager.service" "${UNIT_FILE}"
install -m 0644 "${PACKAGE_ROOT}/LICENSE" "${PACKAGE_ROOT}/NOTICE" "${PACKAGE_ROOT}/LICENSE.frp" "${PACKAGE_ROOT}/FRP_ARCHIVE_SHA256" "${PREFIX}/"

install -d -m 0700 "${CONFIG_DIR}"
if [ -f "${CONFIG_FILE}" ]; then
    install -d -m 0700 "${CONFIG_DIR}/backups"
    BACKUP_DIR=$(mktemp -d "${CONFIG_DIR}/backups/install.XXXXXX")
    cp -a -- "${CONFIG_FILE}" "${BACKUP_DIR}/manager.env"
    chmod 0700 "${BACKUP_DIR}"
    printf 'Existing configuration backed up to %s; it will not be replaced.\n' "${BACKUP_DIR}"
else
    install -m 0600 "${PACKAGE_ROOT}/config/manager.env.example" "${CONFIG_FILE}"
fi
chown root:root "${CONFIG_FILE}"
chmod 0600 "${CONFIG_FILE}"

if ! getent group "${ROLE}" >/dev/null 2>&1; then
    groupadd --system "${ROLE}"
fi
if ! id -u "${ROLE}" >/dev/null 2>&1; then
    NOLOGIN=$(command -v nologin || printf '%s' /sbin/nologin)
    useradd --system --gid "${ROLE}" --home-dir "${DATA_DIR}" --no-create-home --shell "${NOLOGIN}" "${ROLE}"
fi
install -d -m 0700 -o "${ROLE}" -g "${ROLE}" "${DATA_DIR}"

cat <<EOF
Installed files without enabling or starting a service.
Manual confirmation steps:
  1. Edit ${CONFIG_FILE}; set a strong YUNQIAO_ADMIN_TOKEN, YUNQIAO_MANAGER_ADDR,
     and an HTTPS YUNQIAO_PUBLIC_URL. The file remains mode 0600.
  2. Review ${UNIT_FILE}, ${PREFIX}/scripts/run.sh, firewall and backup policy.
  3. Run: systemctl daemon-reload
  4. Only after review, enable and start manually: systemctl enable --now yunqiao-manager.service
  5. Inspect: systemctl status yunqiao-manager.service and journalctl -u yunqiao-manager.service
No network download, service enable, or service start was performed.
EOF
