#!/usr/bin/env bash
# Build the ISO kernel independently from the kernel and headers in the LFS book.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
source "$repo/build/bootstrap/iso-kernel-configs.sh"
work=$(realpath -m "${1:-${QUARTZ_ISO_KERNEL_DIR:-$HOME/.cache/quartz-iso-kernel}}")
jobs=${QUARTZ_KERNEL_JOBS:-4}
[[ $(uname -sm) == 'Linux x86_64' && $jobs =~ ^[1-9][0-9]*$ ]] ||
    { echo "Use an x86-64 Linux builder and a positive build job count." >&2; exit 1; }
mkdir -p "$work"
cd "$work"
exec 9>build.lock
flock 9

archive=linux-$iso_kernel_version.tar.xz
if [[ ! -f $archive ]]; then
    curl --fail --location --retry 3 \
        "https://cdn.kernel.org/pub/linux/kernel/v${iso_kernel_version%%.*}.x/$archive" \
        -o "$archive.partial"
    printf '%s  %s\n' "$iso_kernel_sha256" "$archive.partial" | sha256sum -c >&2
    mv "$archive.partial" "$archive"
fi
printf '%s  %s\n' "$iso_kernel_sha256" "$archive" | sha256sum -c >&2
source_dir=$work/linux-$iso_kernel_version
if [[ ! -f $source_dir/Makefile ]]; then
    temporary=$(mktemp -d "$work/source.XXXXXXXX")
    trap 'rm -rf -- "$temporary"' EXIT
    tar -xf "$archive" -C "$temporary"
    mv -T "$temporary/linux-$iso_kernel_version" "$source_dir"
fi
obj=$work/obj-$iso_kernel_version
mkdir -p "$obj"
kmake=(make --no-print-directory -C "$source_dir" O="$obj")
"${kmake[@]}" x86_64_defconfig >&2
config=("$source_dir/scripts/config" --file "$obj/.config")
"${config[@]}" --set-str LOCALVERSION -quartz --disable LOCALVERSION_AUTO \
    --enable MODULES --enable MODULE_UNLOAD --disable DEBUG_INFO --enable DEBUG_INFO_NONE
for option in "${iso_kernel_configs[@]}" "${iso_guest_configs[@]}"; do
    "${config[@]}" --enable "$option"
done
"${kmake[@]}" olddefconfig >&2
for option in "${iso_kernel_configs[@]}" "${iso_guest_configs[@]}"; do
    grep -qx "CONFIG_$option=y" "$obj/.config" ||
        { echo "ISO kernel could not enable CONFIG_$option." >&2; exit 1; }
done
grep -qx 'CONFIG_MODULES=y' "$obj/.config"
"${kmake[@]}" -j"$jobs" bzImage modules modules_prepare >&2
release=$("${kmake[@]}" -s kernelrelease)
[[ $release == "$iso_kernel_version-quartz" ]] ||
    { echo "Unexpected ISO kernel release: $release" >&2; exit 1; }
result=$work/$release
mkdir -p "$result"
install -m644 "$obj/.config" "$result/config"
install -m644 "$obj/arch/x86/boot/bzImage" "$result/vmlinuz.partial"
mv "$result/vmlinuz.partial" "$result/vmlinuz"
rm -rf "$result/modroot"
"${kmake[@]}" INSTALL_MOD_PATH="$result/modroot" modules_install >&2
printf '%s\n' "$result"
