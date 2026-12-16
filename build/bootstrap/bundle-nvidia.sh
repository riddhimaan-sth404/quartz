#!/usr/bin/env bash
# Build out-of-tree NVIDIA open kernel modules against 7.3.7-quartz and stage
# a trimmed desktop/Wayland/Vulkan nvidia-utils runtime into the Quartz rootfs
# while keeping the final ISO well under 2.00 GB.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
source "$repo/build/bootstrap/iso-kernel-configs.sh"

root=$(realpath -e "${1:?Usage: bundle-nvidia.sh <quartz-rootfs> [kernel-work-dir]}")
kernel_work=$(realpath -m "${2:-${QUARTZ_ISO_KERNEL_DIR:-$HOME/.cache/quartz-iso-kernel}}")
release="$iso_kernel_version-quartz"
kernel_dir="$kernel_work/$release"
ksrc="$kernel_work/linux-$iso_kernel_version"
kobj="$kernel_work/obj-$iso_kernel_version"
jobs=${QUARTZ_KERNEL_JOBS:-4}

[[ -d "$kernel_dir" && -f "$kobj/.config" ]] || {
    echo "Expected built $release kernel in $kernel_work (run build-iso-kernel.sh first)." >&2
    exit 1
}
grep -qx 'CONFIG_MODULES=y' "$kobj/.config" || {
    echo "$release must be built with CONFIG_MODULES=y before building NVIDIA modules." >&2
    exit 1
}

stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT

fetch_arch_pkg() {
    local pkg=$1
    local cached
    cached=$(find "$root/var/cache/pacman/pkg" -maxdepth 1 -name "${pkg}-[0-9]*.pkg.tar.zst" ! -name '*.sig' 2>/dev/null | sort -V | tail -n 1 || true)
    if [[ -n $cached ]]; then
        printf '%s\n' "$cached"
        return 0
    fi
    local db="$root/var/lib/pacman/sync/extra.db"
    [[ -f $db ]] || { echo "Missing Arch extra.db at $db and no cached $pkg package." >&2; exit 1; }
    local fname
    fname=$(python3 - "$db" "$pkg" <<'PY'
import sys, tarfile
db_path, pkg = sys.argv[1], sys.argv[2]
with tarfile.open(db_path, "r:*") as tf:
    for m in tf.getmembers():
        if m.name.startswith(f"{pkg}-") and m.name.endswith("/desc"):
            lines = tf.extractfile(m).read().decode().splitlines()
            if "%NAME%" in lines and lines[lines.index("%NAME%")+1] == pkg:
                print(lines[lines.index("%FILENAME%")+1])
                sys.exit(0)
sys.exit(1)
PY
)
    local url="https://archive.archlinux.org/packages/${pkg:0:1}/${pkg}/${fname}"
    local out="$root/var/cache/pacman/pkg/$fname"
    mkdir -p "$root/var/cache/pacman/pkg"
    echo "Downloading $url ..." >&2
    curl --fail --location --retry 3 "$url" -o "$out.partial"
    mv "$out.partial" "$out"
    printf '%s\n' "$out"
}

dkms_pkg=$(fetch_arch_pkg nvidia-open-dkms)
utils_pkg=$(fetch_arch_pkg nvidia-utils)

mkdir -p "$stage/dkms" "$stage/utils"
tar --zstd -xf "$dkms_pkg" -C "$stage/dkms"
tar --zstd -xf "$utils_pkg" -C "$stage/utils"

src_tree=$(find "$stage/dkms/usr/src" -maxdepth 1 -type d -name 'nvidia-*' | head -n 1)
[[ -d $src_tree ]] || { echo "Could not locate nvidia-open-dkms source tree." >&2; exit 1; }

make -C "$src_tree" \
    SYSSRC="$ksrc" \
    SYSOUT="$kobj" \
    KERNEL_UNAME="$release" \
    IGNORE_CC_MISMATCH=1 \
    -j"$jobs" modules

mod_dest="$root/usr/lib/modules/$release"
if [[ -d "$kernel_dir/modroot/lib/modules/$release" ]]; then
    rm -rf "$mod_dest"
    mkdir -p "$root/usr/lib/modules"
    cp -a "$kernel_dir/modroot/lib/modules/$release" "$mod_dest"
fi
mok_dir=${QUARTZ_MOK_DIR:-$HOME/.cache/quartz-mok}
mkdir -p "$mod_dest/extramodules"
for ko in nvidia.ko nvidia-modeset.ko nvidia-drm.ko nvidia-uvm.ko; do
    ko_path=$(find "$src_tree" -name "$ko" | head -n 1)
    [[ -n $ko_path && -f $ko_path ]] || { echo "Missing built module $ko" >&2; exit 1; }
    if [[ -f "$mok_dir/MOK.key" && -f "$mok_dir/MOK.crt" && -x "$kobj/scripts/sign-file" ]]; then
        "$kobj/scripts/sign-file" sha256 "$mok_dir/MOK.key" "$mok_dir/MOK.crt" "$ko_path"
    fi
    zstd -T0 -19 -q -f -o "$mod_dest/extramodules/${ko}.zst" "$ko_path"
done
depmod -b "$root/usr" "$release" 2>/dev/null || depmod -a -b "$root" "$release" 2>/dev/null || true

# Copy desktop/Wayland/Vulkan/GLX/NVML runtime from nvidia-utils, omitting multi-hundred-MB
# CUDA/OptiX/NGX compute blobs unless QUARTZ_NVIDIA_FULL=1 so quartz.iso stays < 2.00 GB.
excludes=(
    --exclude='./usr/lib/libnvidia-ngx*'
    --exclude='./usr/lib/libnvoptix*'
    --exclude='./usr/lib/libnvidia-rtcore*'
    --exclude='./usr/lib/libcuda*'
    --exclude='./usr/lib/libnvcuvid*'
    --exclude='./usr/lib/libnvidia-opticalflow*'
    --exclude='./usr/lib/libnvidia-ptxjitcompiler*'
    --exclude='./usr/lib/nvidia/wine*'
    --exclude='./usr/share/nvidia/nvoptix*'
)
if [[ ${QUARTZ_NVIDIA_FULL:-0} == 1 ]]; then
    excludes=()
fi
utils_dirs=()
for d in usr etc; do
    [[ -d "$stage/utils/$d" ]] && utils_dirs+=("$d")
done
tar -C "$stage/utils" "${excludes[@]}" -cf - "${utils_dirs[@]}" | tar -C "$root" --no-same-owner -xf -

echo "Bundled proprietary NVIDIA ($release) into $root"
