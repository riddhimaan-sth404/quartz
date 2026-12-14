#!/usr/bin/env bash
# Package a completed Quartz installation for wsl --import.
set -euo pipefail
root=$(realpath -e "${1:?Usage: build-wsl-image.sh <assembled-lfs-root> <new-output-directory>}")
out=$(realpath -m "${2:?Missing output directory}")
[[ $EUID == 0 && "$out/" != "$root/"* ]] || exit 1
mkdir -- "$out"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
bash "$(dirname "$0")/export-rootfs.sh" "$root" |
    tar -C "$stage" --xattrs --acls --numeric-owner -xpf -
chroot "$stage" /usr/sbin/useradd --create-home --shell /bin/bash quartz
cat >"$stage/etc/wsl.conf" <<'WSL'
[boot]
systemd=true

[user]
default=quartz

[automount]
enabled=false
mountFsTab=false

[interop]
enabled=false
appendWindowsPath=false
WSL
# Direct-kernel VM images have a disk label. WSL mounts its own root.
: >"$stage/etc/fstab"
# Generate an instance ID at boot without launching systemd's interactive setup.
install -m 0444 /dev/null "$stage/etc/machine-id"
tar -C "$stage" --xattrs --acls --numeric-owner -cf - . | gzip -1 >"$out/quartz.tar.gz.partial"
mv "$out/quartz.tar.gz.partial" "$out/quartz.tar.gz"
(cd "$out" && sha256sum quartz.tar.gz > SHA256SUMS)
