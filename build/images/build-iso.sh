#!/usr/bin/env bash
# Assemble a UEFI x86-64 installation medium from a desktop-enabled LFS root.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
root=$(realpath -e "${1:?Usage: build-iso.sh <assembled-lfs-root> <new-output-directory> <ISO-kernel-directory>}")
out=$(realpath -m "${2:?Missing output directory}")
kernel_dir=$(realpath -e "${3:?Missing ISO kernel directory}")
die() { echo "$*" >&2; exit 1; }
if [[ $EUID != 0 ]]; then
    if command -v unshare >/dev/null 2>&1 && unshare -r --mount --propagation private true 2>/dev/null; then
        exec unshare -r --mount --propagation private bash "$0" "$@"
    fi
    die "Rootless user namespaces are unavailable; enable unprivileged user namespaces or run as root."
fi
[[ $(uname -sm) == 'Linux x86_64' && ! $root -ef / &&
   ! "$root/usr" -ef /usr && "$out/" != "$root/"* && ! -e $out ]] ||
    die "Run on an x86-64 Linux builder and choose a new output directory outside the guest."
commands=(btrfs busybox blkid blockdev chroot cpio grub2-mkrescue grub2-mkstandalone gzip ldd
          lsblk mkfs.btrfs mkfs.xfs mke2fs mkfs.fat mformat mountpoint readelf sfdisk tar wipefs xorriso zstd)
for command in "${commands[@]}"; do
    command -v "$command" >/dev/null || die "Missing ISO builder tool: $command"
done
efi_modules=${QUARTZ_GRUB_EFI_DIR:-/usr/lib/grub/x86_64-efi}
[[ -f $efi_modules/modinfo.sh ]] || die "Missing the x86_64-efi GRUB modules."
unshare --mount --propagation private bash "$repo/build/images/prepare-gnome.sh" "$root" --gtk-setup
source "$repo/build/bootstrap/iso-kernel-configs.sh"
kernel="vmlinuz-$iso_kernel_version-quartz"
[[ ${kernel_dir##*/} == "$iso_kernel_version-quartz" && -s $kernel_dir/vmlinuz ]] ||
    die "Expected a compiled $iso_kernel_version-quartz ISO kernel."
[[ $(dd if="$kernel_dir/vmlinuz" bs=1 skip=514 count=4 status=none) == HdrS ]] ||
    die "The ISO kernel is missing its x86 boot protocol header."
grep -qx '# CONFIG_MODULES is not set' "$kernel_dir/config" ||
    die "The ISO kernel must use built-in drivers."
for config in "${iso_kernel_configs[@]}" "${iso_guest_configs[@]}"; do
    grep -qx "CONFIG_$config=y" "$kernel_dir/config" || die "ISO requires built-in CONFIG_$config."
done

stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
iso=$stage/iso
initrd=$stage/initrd
mkdir -p "$iso/boot/grub" "$iso/setup" "$iso/.discinfo" "$initrd"/{bin,sbin,etc,dev,proc,sys,run}
busybox=$(command -v busybox)
if readelf -l "$busybox" | grep 'Requesting program interpreter' >/dev/null; then
    die "Install a statically linked BusyBox."
fi
install -m755 "$busybox" "$initrd/bin/busybox"
for applet in awk cat chmod cp cttyhack date grep ifconfig ip ln mkdir mount poweroff readlink reboot route setsid sha256sum sh sleep swapoff sync tail udhcpc umount; do
    "$busybox" --list | grep -Fx "$applet" >/dev/null || die "Missing BusyBox applet: $applet"
    ln -s busybox "$initrd/bin/$applet"
done
cat >"$initrd/etc/udhcpc.script" <<'DHCP'
#!/bin/sh
[ -z "${1:-}" ] && exit 1
case "$1" in
    deconfig) ip addr flush dev "$interface" 2>/dev/null || : ;;
    bound|renew)
        ip addr replace "${ip}/${subnet:-24}" dev "$interface"
        if [ -n "${router:-}" ]; then ip route replace default via "$router" dev "$interface"; fi
        : > /etc/resolv.conf
        for ns in ${dns:-1.1.1.1 8.8.8.8}; do printf 'nameserver %s\n' "$ns" >> /etc/resolv.conf; done
        ;;
esac
DHCP
chmod 755 "$initrd/etc/udhcpc.script"

# Bundle only the disk and archive tools and their shared libraries.
for binary in blkid blockdev btrfs chroot findmnt lsblk mkfs.btrfs mkfs.xfs mke2fs mkfs.fat mountpoint sfdisk tar wipefs zstd; do
    path=$(command -v "$binary")
    install -m755 "$path" "$initrd/sbin/$binary"
    dependencies=$(LC_ALL=C ldd "$path")
    [[ $dependencies != *'not found'* ]] || die "Unresolved dependency for $binary."
    while IFS= read -r dependency; do
        cp -L --parents "$dependency" "$initrd"
    done < <(awk '{for (i = 1; i <= NF; i++) if ($i ~ /^\//) {print $i; break}}' <<< "$dependencies")
done
if [[ -f /etc/mke2fs.conf ]]; then cp /etc/mke2fs.conf "$initrd/etc/"; fi
install -m755 "$repo/build/installer/iso-init.sh" "$initrd/init"
source "$repo/build/installer/live-stack.sh"
populate_live_session_stack "$initrd"
install -Dm755 "$repo/build/installer/quartz-installer.py" "$initrd/usr/libexec/quartz-installer.py"
install -Dm755 "$repo/build/installer/install-backend.sh" "$initrd/usr/libexec/quartz-install-backend.sh"
install -Dm755 "$repo/build/installer/quartz-live-session.sh" "$initrd/usr/bin/quartz-live-session"
for icon in "$repo"/build/installer/icons/*.svg; do
    install -Dm644 "$icon" "$initrd/usr/share/quartz/installer/icons/${icon##*/}"
done
for wallpaper in "$repo"/build/installer/wallpapers/quartz-*.png "$repo"/build/installer/wallpapers/thumb-*.png; do
    [ -f "$wallpaper" ] || continue
    install -Dm644 "$wallpaper" "$initrd/usr/share/quartz/installer/wallpapers/${wallpaper##*/}"
done

cp "$kernel_dir/vmlinuz" "$iso/boot/vmlinuz"
cp "$kernel_dir/config" "$iso/boot/kernel-config"
printf '%s\n' "$kernel" >"$iso/boot/kernel-name"

# ISO/OS identification: lets VMware, VirtualBox and libosinfo classify the
# medium as Quartz Linux instead of generic "other Linux (64-bit)".
cat >"$iso/.discinfo" <<'DISCINFO'
Quartz 1
Quartz 1
x86_64
DISCINFO
cat >"$iso/.treeinfo" <<'TREEINFO'
[general]
arch = x86_64
family = Quartz
name = Quartz 1
platform = linux
version = 1

[images-x86_64]
kernel = boot/vmlinuz
initrd = boot/installer.gz

[stage2]
mainimage = quartz.tar.zst

[hypervisor]
vmware = supported
virtualbox = supported
kvm = supported

[media]
label = QUARTZ_ISO
install-type = graphical
unattended-capable = true
TREEINFO
install -Dm755 "$repo/build/installer/unattended-profile.json" "$iso/setup/unattended-profile.json"

payload_size=$(cd "$root" && du -sx -B1 --exclude=./sources --exclude=./quartz-build --exclude=./tools . |
    cut -f1)
printf '%s\n' "$((payload_size + 1073741824))" >"$iso/setup/minimum-disk-bytes"
# Describe the software bundled in this offline image for the installer UI.
python3 "$repo/build/installer/offline-catalog.py" "$root" "$iso/setup/offline-catalog.json"
bash "$repo/build/images/export-rootfs.sh" "$root" --omit-kernel >"$stage/payload.tar"
wc -c <"$stage/payload.tar" >"$iso/setup/payload.tar-bytes"
zstd -T0 -8 -q -o "$iso/quartz.tar.zst" "$stage/payload.tar"
rm -f "$stage/payload.tar"
(cd "$iso" && sha256sum quartz.tar.zst setup/* boot/kernel-name boot/kernel-config boot/vmlinuz >"$initrd/payload.sha256")

cat >"$iso/boot/grub/grub.cfg" <<'GRUB'
set timeout=3
menuentry 'Install Quartz' {
    linux /boot/vmlinuz quartz.install=1
    initrd /boot/installer.gz
}
menuentry 'Install Quartz (Unattended profile)' {
    linux /boot/vmlinuz quartz.install=1 quartz.auto=1
    initrd /boot/installer.gz
}
GRUB
cat >"$stage/installed-grub.cfg" <<'GRUB'
configfile "${cmdpath}/grub.cfg"
GRUB
grub2-mkstandalone -d "$efi_modules" -O x86_64-efi -o "$iso/boot/installed.efi" \
    --locales='' --fonts='' --install-modules='normal configfile part_gpt fat ext2 btrfs xfs zstd search search_fs_uuid linux' \
    --modules='part_gpt fat normal configfile' "boot/grub/grub.cfg=$stage/installed-grub.cfg"
(cd "$iso" && sha256sum boot/installed.efi) >"$stage/bootloader.sha256"
# Append the bootloader digest to the built initramfs manifest before mastering.
cat "$stage/bootloader.sha256" >>"$initrd/payload.sha256"
(cd "$initrd" && find . -print0 | cpio --quiet --null -o -H newc) |
    gzip -1 >"$iso/boot/installer.gz"
mkdir -- "$out"
# The fixed ISO volume label is used by hypervisor unattended-install detectors.
grub2-mkrescue -d "$efi_modules" -o "$out/quartz.iso.partial" -volid QUARTZ_ISO -appid QUARTZ_ISO -publisher "Quartz Project" -preparer "Quartz Build System" "$iso"
mv "$out/quartz.iso.partial" "$out/quartz.iso"
(cd "$out" && sha256sum quartz.iso > SHA256SUMS)
