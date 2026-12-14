#!/usr/bin/env bash
# Generate a QEMU direct-kernel boot disk without partitioning a host device.
set -euo pipefail
root=$(realpath -e "${1:?Usage: build-vm-image.sh <assembled-lfs-root> <new-output-dir>}")
out=$(realpath -m "${2:?Missing output directory}")
[[ $EUID == 0 && ! $root -ef / && "$out/" != "$root/"* &&
   -f $root/usr/share/quartz/platform.sha256 && -f $root/etc/lfs-release ]] || exit 1
shopt -s nullglob
kernels=("$root"/boot/vmlinuz-*)
[[ ${#kernels[@]} == 1 ]] || { echo 'Expected one installed LFS kernel.' >&2; exit 1; }
mkdir -- "$out"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
bash "$(dirname "$0")/export-rootfs.sh" "$root" |
    tar -C "$stage" --numeric-owner --xattrs --acls -xpf -
truncate -s 12G "$out/root.ext4.partial"
mke2fs -q -t ext4 -L QUARTZROOT -d "$stage" "$out/root.ext4.partial"
e2fsck -fn "$out/root.ext4.partial"
cp "${kernels[0]}" "$out/vmlinuz"
mv "$out/root.ext4.partial" "$out/root.ext4"
(cd "$out" && sha256sum vmlinuz root.ext4 > SHA256SUMS)
