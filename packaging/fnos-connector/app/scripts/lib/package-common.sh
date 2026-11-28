#!/bin/sh
# Shared lifecycle helpers. This file is sourced after the caller sets -eu.
: "${TRIM_APPDEST:?TRIM_APPDEST is required}"
: "${TRIM_PKGVAR:?TRIM_PKGVAR is required}"
umask 077

yunqiao_backup_config() {
    reason=$1
    case "${reason}" in
        *[!a-z0-9-]*|'') printf 'Invalid backup reason.\n' >&2; return 1 ;;
    esac
    [ ! -L "${TRIM_PKGVAR}" ] || { printf 'Refusing symlink package data path.\n' >&2; return 1; }
    mkdir -p "${TRIM_PKGVAR}/backups"
    chmod 0700 "${TRIM_PKGVAR}" "${TRIM_PKGVAR}/backups"
    backup_dir=$(mktemp -d "${TRIM_PKGVAR}/backups/${reason}.XXXXXX") || return 1
    chmod 0700 "${backup_dir}"
    if [ -d "${TRIM_PKGVAR}/data" ] && [ ! -L "${TRIM_PKGVAR}/data" ]; then
        cp -a -- "${TRIM_PKGVAR}/data" "${backup_dir}/data"
    fi
    for name in connector.env frpc.managed.toml frpc.local.toml; do
        if [ -f "${TRIM_PKGVAR}/${name}" ] && [ ! -L "${TRIM_PKGVAR}/${name}" ]; then
            cp -p -- "${TRIM_PKGVAR}/${name}" "${backup_dir}/${name}"
        fi
    done
    chmod -R go-rwx "${backup_dir}"
    printf 'Configuration and existing connector data backed up to %s\n' "${backup_dir}"
}

yunqiao_initialize_data() {
    [ ! -L "${TRIM_PKGVAR}" ] || { printf 'Refusing symlink package data path.\n' >&2; return 1; }
    mkdir -p "${TRIM_PKGVAR}/data" "${TRIM_PKGVAR}/backups"
    chmod 0700 "${TRIM_PKGVAR}" "${TRIM_PKGVAR}/data" "${TRIM_PKGVAR}/backups"
    if [ ! -e "${TRIM_PKGVAR}/connector.env" ]; then
        cp -- "${TRIM_APPDEST}/config/connector.env" "${TRIM_PKGVAR}/connector.env"
    elif [ -L "${TRIM_PKGVAR}/connector.env" ] || [ ! -f "${TRIM_PKGVAR}/connector.env" ]; then
        printf 'Existing connector.env must be a regular, non-symlink file.\n' >&2
        return 1
    fi
    chmod 0600 "${TRIM_PKGVAR}/connector.env"
}
