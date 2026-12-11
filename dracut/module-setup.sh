#!/usr/bin/env bash
# -*- mode: shell-script -*-

# zirconium: automatically unlock ZFS volumes/datasets with the TPM

check() {
    require_binaries zfs zpool zrc || return 1
    [[ -e /etc/hostid && -e /etc/zirconium.toml ]] || return 1
    return 0
}

# Pull in the systemd initrd support
depends() {
    echo systemd
    return 0
}

install() {
    instmods zfs tpm tpm_tis_core tpm_tis tpm_crb
    inst_multiple zfs zpool mount.zfs zr
    inst_libdir_file "libtss2-tcti-device.so*"

    inst_simple "$systemdsystemunitdir/zirconium.service"
    mkdir -p "$initdir$systemdsystemunitdir/initrd-root-device.target.wants"
    ln -sfn ../zirconium.service \
        "$initdir$systemdsystemunitdir/initrd-root-device.target.wants/zirconium.service"

    inst_simple /etc/hostid
    inst_simple /etc/zirconium.toml

    if ! /usr/bin/zrc; then
        derror "zirconium: zrc failed"
        return 1
    fi

    local f
    mkdir -p "$initdir/etc/systemd/system/zirconium.service.d"
    shopt -s nullglob
    for f in /etc/systemd/system/zirconium.service.d/*; do
        inst_simple "$f"
    done
    shopt -u nullglob
}
