#!/usr/bin/env bash
# Assemble a hybrid (UEFI + Legacy BIOS) x86-64 installation ISO with the combined GTK4 live installer.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
root=$(realpath -e "${1:?Usage: build-hybrid-iso.sh <assembled-lfs-root> <new-output-directory> <ISO-kernel-directory>}")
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
bios_modules=${QUARTZ_GRUB_BIOS_DIR:-/usr/lib/grub/i386-pc}
[[ -f $efi_modules/modinfo.sh ]] || die "Missing x86_64-efi GRUB modules ($efi_modules)."
[[ -f $bios_modules/modinfo.sh ]] || die "Missing i386-pc GRUB modules ($bios_modules)."

if [[ ${QUARTZ_SKIP_ROOTFS_BUILD:-0} != 1 ]]; then
    bash "$repo/build/images/build-rootfs.sh" "$root"
fi
unshare --mount --propagation private bash "$repo/build/images/prepare-gnome.sh" "$root"
source "$repo/build/bootstrap/iso-kernel-configs.sh"
kernel="vmlinuz-$iso_kernel_version-quartz"
[[ ${kernel_dir##*/} == "$iso_kernel_version-quartz" && -s $kernel_dir/vmlinuz ]] ||
    die "Expected a compiled $iso_kernel_version-quartz ISO kernel."
[[ $(dd if="$kernel_dir/vmlinuz" bs=1 skip=514 count=4 status=none) == HdrS ]] ||
    die "The ISO kernel is missing its x86 boot protocol header."
grep -Eq '^(CONFIG_MODULES=y|# CONFIG_MODULES is not set)$' "$kernel_dir/config" ||
    die "The ISO kernel config is missing module policy."
for config in "${iso_kernel_configs[@]}" "${iso_guest_configs[@]}"; do
    grep -qx "CONFIG_$config=y" "$kernel_dir/config" || die "ISO requires built-in CONFIG_$config."
done

stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
iso=$stage/iso
initrd=$stage/initrd
mkdir -p "$iso/boot/grub" "$iso/setup" "$initrd"/{bin,sbin,etc,dev,proc,sys,run}
busybox=$(command -v busybox)
if readelf -l "$busybox" | grep 'Requesting program interpreter' >/dev/null; then
    die "Install a statically linked BusyBox."
fi
install -m755 "$busybox" "$initrd/bin/busybox"
for applet in awk basename cat chmod chown clear cp cttyhack cut date df dirname dmesg echo env find free grep head id ifconfig install ip kill less ln ls mkdir mktemp mount mv ping poweroff ps readlink reboot rm rmdir route sed setsid sha256sum sh sleep sort stat swapoff swapon sync tail test touch tr umount uname uniq wc which udhcpc; do
    "$busybox" --list | grep -Fx "$applet" >/dev/null || die "Missing BusyBox applet: $applet"
    ln -sf busybox "$initrd/bin/$applet"
done
cat >"$initrd/etc/udhcpc.script" <<'DHCP'
#!/bin/sh
[ -z "${1:-}" ] && exit 1
case "$1" in
    deconfig)
        ip addr flush dev "$interface" 2>/dev/null || :
        ;;
    bound|renew)
        ip addr replace "${ip}/${subnet:-24}" dev "$interface"
        if [ -n "${router:-}" ]; then
            ip route replace default via "$router" dev "$interface"
        fi
        : > /etc/resolv.conf
        for ns in ${dns:-1.1.1.1 8.8.8.8}; do
            printf 'nameserver %s\n' "$ns" >> /etc/resolv.conf
        done
        ;;
esac
DHCP
chmod 755 "$initrd/etc/udhcpc.script"

copy_with_deps() {
    local src=$1 dst=$2
    install -m755 "$src" "$dst"
    local dependencies
    dependencies=$(LC_ALL=C ldd "$src")
    [[ $dependencies != *'not found'* ]] || die "Unresolved dependency for $src."
    while IFS= read -r dependency; do
        cp -L --parents "$dependency" "$initrd"
    done < <(awk '{for (i = 1; i <= NF; i++) if ($i ~ /^\//) {print $i; break}}' <<< "$dependencies")
}

for binary in blkid blockdev btrfs cfdisk chroot findmnt lsblk mkfs.btrfs mkfs.xfs mke2fs mkfs.fat mkswap mountpoint sfdisk tar wipefs zstd; do
    copy_with_deps "$(command -v "$binary")" "$initrd/sbin/$binary"
done
if command -v cryptsetup >/dev/null 2>&1; then
    copy_with_deps "$(command -v cryptsetup)" "$initrd/sbin/cryptsetup"
fi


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

shim_dir=${QUARTZ_SHIM_DIR:-$HOME/.cache/quartz-shim}
mok_dir=${QUARTZ_MOK_DIR:-$HOME/.cache/quartz-mok}
secure_boot_ready=0
if [[ -f $shim_dir/shimx64.efi && -f $shim_dir/mmx64.efi ]] && command -v sbsign >/dev/null && command -v openssl >/dev/null; then
    mkdir -p "$mok_dir"
    if [[ ! -f $mok_dir/MOK.key || ! -f $mok_dir/MOK.crt ]]; then
        openssl req -new -x509 -newkey rsa:2048 -nodes -days 3650 \
            -subj "/CN=Quartz OS Secure Boot MOK/" \
            -keyout "$mok_dir/MOK.key" -out "$mok_dir/MOK.crt" >/dev/null 2>&1
        chmod 600 "$mok_dir/MOK.key"
    fi
    if [[ ! -f $mok_dir/MOK.cer ]]; then
        openssl x509 -in "$mok_dir/MOK.crt" -outform DER -out "$mok_dir/MOK.cer"
    fi
    secure_boot_ready=1
fi

cp "$kernel_dir/vmlinuz" "$iso/boot/vmlinuz"
if [[ $secure_boot_ready == 1 ]]; then
    sbsign --key "$mok_dir/MOK.key" --cert "$mok_dir/MOK.crt" \
        --output "$iso/boot/vmlinuz.signed" "$iso/boot/vmlinuz"
    mv "$iso/boot/vmlinuz.signed" "$iso/boot/vmlinuz"
fi
cp "$kernel_dir/config" "$iso/boot/kernel-config"
printf '%s\n' "$kernel" >"$iso/boot/kernel-name"
if [[ -d "$root/usr/lib/modules/$kernel" ]]; then
    mkdir -p "$initrd/usr/lib/modules/$kernel"
    for f in "$root/usr/lib/modules/$kernel"/modules.*; do
        [[ -e $f ]] && cp -a "$f" "$initrd/usr/lib/modules/$kernel/"
    done
    if [[ -d "$root/usr/lib/modules/$kernel/extramodules" ]]; then
        cp -a "$root/usr/lib/modules/$kernel/extramodules" "$initrd/usr/lib/modules/$kernel/"
    fi
fi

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

# Bundle the desktop store by default so an installation is fully offline.
# Set QUARTZ_NETINSTALL=1 to strip it and download the desktop at install time.
netinstall=${QUARTZ_NETINSTALL:-0}
export_flags=(--omit-kernel)
du_excludes=(
    --exclude=./sources --exclude=./quartz-build --exclude=./tools
    --exclude='./var/cache/pacman/pkg/*' --exclude='./var/lib/pacman/sync/*'
    --exclude=./usr/lib/gcc --exclude=./usr/lib/guile
    --exclude='./usr/lib/libwebkit2gtk-4.1*' --exclude='./usr/lib/libjavascriptcoregtk-4.1*'
    --exclude='./usr/lib/webkit2gtk-4.1'
    --exclude='./usr/share/locale/[a-df-z]*' --exclude='./usr/share/locale/e[a-mo-z]*'
)
if [[ $netinstall == 1 ]]; then
    export_flags+=(--omit-store)
    du_excludes+=(
        --exclude=./var/lib/quartz/store/blobs
        --exclude=./var/lib/quartz/store/packages
        --exclude=./var/lib/quartz/store/profiles/desktop
        --exclude=./var/lib/quartz/store/profiles/desktop.json
        --exclude=./var/lib/quartz/store/generations
    )
    printf '1\n' >"$iso/setup/netinstall"
    # Minimal GNOME desktop plus the icon theme, cursors, fonts and the
    # everyday basics. Unknown names only produce a warning during install.
    printf '%s\n' wayland xorg-xwayland gtk4 python-gobject mutter gnome-shell gdm gnome-session gnome-terminal \
        gnome-backgrounds gnome-control-center nautilus \
        gnome-text-editor gnome-calculator gnome-disk-utility xdg-desktop-portal-gnome \
        xdg-desktop-portal-gtk networkmanager wpa_supplicant linux-firmware wireless-regdb \
        pipewire wireplumber polkit-gnome gnome-keyring firefox \
        sudo nano less file unzip zip htop git curl wget os-prober \
        adwaita-icon-theme adwaita-cursors hicolor-icon-theme librsvg glycin \
        >"$iso/setup/desktop-packages.txt"
    alpm_stage=$stage/alpm-bootstrap
    mkdir -p "$alpm_stage/usr/bin" "$alpm_stage/usr/lib" "$alpm_stage/etc/ssl/certs"
    if [[ -f /etc/ssl/certs/ca-certificates.crt ]]; then
        cp -L /etc/ssl/certs/ca-certificates.crt "$alpm_stage/etc/ssl/certs/ca-certificates.crt"
    fi
    copy_alpm_deps() {
        local bin=$1
        while IFS= read -r dep; do
            local base=${dep##*/}
            case "$base" in
                libc.so.*|libm.so.*|ld-linux*|libpthread.so.*|libdl.so.*) continue ;;
            esac
            if [[ ! -e $root/usr/lib/$base && ! -e $alpm_stage/usr/lib/$base ]]; then
                cp -L "$dep" "$alpm_stage/usr/lib/$base"
            fi
        done < <(LC_ALL=C ldd "$bin" | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^\//) {print $i; break}}')
    }
    if command -v curl >/dev/null && [[ ! -e $root/usr/bin/curl ]]; then
        cp -L "$(command -v curl)" "$alpm_stage/usr/bin/curl"
        copy_alpm_deps "$(command -v curl)"
    fi
    alpm_lib=$(ldconfig -p | awk '/libalpm\.so\.13 /{print $NF; exit}')
    if [[ -n $alpm_lib && -f $alpm_lib ]]; then
        cp -L "$alpm_lib" "$alpm_stage/usr/lib/libalpm.so.13"
        ln -sf libalpm.so.13 "$alpm_stage/usr/lib/libalpm.so"
        copy_alpm_deps "$alpm_lib"
    fi
    tar -C "$alpm_stage" -cf - . | zstd -T0 -19 -q -o "$iso/setup/alpm-bootstrap.tar.zst"
fi
payload_size=$(cd "$root" && du -sx -B1 "${du_excludes[@]}" . |
    cut -f1)
printf '%s\n' "$((payload_size + 1073741824))" >"$iso/setup/minimum-disk-bytes"
# Tell the installer what the offline image already contains so people can
# see the value before choosing Offline.
if [[ $netinstall != 1 ]]; then
    python3 "$repo/build/installer/offline-catalog.py" "$root" "$iso/setup/offline-catalog.json"
fi
bash "$repo/build/images/export-rootfs.sh" "$root" "${export_flags[@]}" >"$stage/payload.tar"
wc -c <"$stage/payload.tar" >"$iso/setup/payload.tar-bytes"
zstd -T0 -19 -q -o "$iso/quartz.tar.zst" "$stage/payload.tar"
rm -f "$stage/payload.tar"
(cd "$iso" && sha256sum quartz.tar.zst setup/* boot/kernel-name boot/kernel-config boot/vmlinuz >"$initrd/payload.sha256")

cat >"$iso/boot/grub/grub.cfg" <<'GRUB'
set timeout=3
if [ "$grub_platform" != "efi" ]; then
    insmod ls
    insmod cat
    insmod echo
    insmod reboot
    insmod halt
fi
menuentry 'Install Quartz (Open Source drivers)' {
    linux /boot/vmlinuz quartz.install=1 quartz.gpu=opensource modprobe.blacklist=nvidia,nvidia_drm,nvidia_modeset,nvidia_uvm quiet loglevel=3
    initrd /boot/installer.gz
}
menuentry 'Install Quartz (NVIDIA proprietary drivers)' {
    linux /boot/vmlinuz quartz.install=1 quartz.gpu=nvidia modprobe.blacklist=nouveau nvidia-drm.modeset=1 quiet loglevel=3
    initrd /boot/installer.gz
}
menuentry 'Install Quartz (Unattended profile)' {
    linux /boot/vmlinuz quartz.install=1 quartz.gpu=opensource quartz.auto=1 quiet loglevel=3
    initrd /boot/installer.gz
}
if [ "$grub_platform" = "efi" ]; then
    menuentry 'UEFI Firmware Settings' {
        fwsetup
    }
fi
menuentry 'Reboot' {
    reboot
}
menuentry 'Shutdown' {
    halt
}
GRUB
cat >"$stage/installed-grub.cfg" <<'GRUB'
set prefix="${cmdpath}"
configfile "${cmdpath}/grub.cfg"
GRUB
grub_mods="all_video efi_gop efi_uga efifwsetup lsefi lsefimmap lsefisystab gfxterm gfxmenu png font ls cat echo help minicmd read clear date time test true sleep reboot halt chain part_msdos part_gpt fat ext2 btrfs xfs ntfs iso9660 loopback lvm cryptodisk luks gcry_rijndael gcry_sha256 search search_fs_uuid search_label configfile normal linux initrd boot probe regexp zstd gzio xzio lzopio acpi"
avail_efi_mods=""
for m in $grub_mods; do
    if [[ -f "$efi_modules/$m.mod" ]]; then
        avail_efi_mods="$avail_efi_mods $m"
        install -Dm644 "$efi_modules/$m.mod" "$iso/boot/grub/x86_64-efi/$m.mod"
    fi
done
[[ -f "$efi_modules/moddep.lst" ]] && install -Dm644 "$efi_modules/moddep.lst" "$iso/boot/grub/x86_64-efi/moddep.lst"
for m in $grub_mods; do
    if [[ -f "$bios_modules/$m.mod" ]]; then
        install -Dm644 "$bios_modules/$m.mod" "$iso/boot/grub/i386-pc/$m.mod"
    fi
done
[[ -f "$bios_modules/moddep.lst" ]] && install -Dm644 "$bios_modules/moddep.lst" "$iso/boot/grub/i386-pc/moddep.lst"
grub2-mkstandalone -d "$efi_modules" -O x86_64-efi -o "$iso/boot/installed.efi" \
    --locales='' --fonts='' --install-modules="${avail_efi_mods# }" \
    --modules="part_gpt fat normal configfile ls cat echo reboot halt efifwsetup search search_fs_uuid linux chain btrfs ext2 xfs luks cryptodisk" "boot/grub/grub.cfg=$stage/installed-grub.cfg"
if [[ $secure_boot_ready == 1 ]]; then
    sbsign --key "$mok_dir/MOK.key" --cert "$mok_dir/MOK.crt" \
        --output "$iso/boot/installed.efi.signed" "$iso/boot/installed.efi"
    mv "$iso/boot/installed.efi.signed" "$iso/boot/installed.efi"
    mkdir -p "$iso/boot/efi"
    install -m644 "$shim_dir/shimx64.efi" "$iso/boot/efi/shimx64.efi"
    install -m644 "$shim_dir/mmx64.efi" "$iso/boot/efi/mmx64.efi"
    install -m644 "$mok_dir/MOK.cer" "$iso/boot/efi/MOK.cer"
fi
(cd "$iso" && sha256sum boot/installed.efi) >"$stage/bootloader.sha256"
cat "$stage/bootloader.sha256" >>"$initrd/payload.sha256"
(cd "$initrd" && find . -print0 | cpio --quiet --null -o -H newc) |
    zstd -T0 -15 -q >"$iso/boot/installer.gz"
mkdir -- "$out"
# The fixed ISO volume label is used by hypervisor unattended-install detectors.
grub2-mkrescue -o "$out/quartz.iso.partial" -volid QUARTZ_ISO -appid QUARTZ_ISO -publisher "Quartz Project" -preparer "Quartz Build System" "$iso"
if [[ $secure_boot_ready == 1 ]]; then
    cat >"$stage/live-grub.cfg" <<'LIVEGRUB'
# Dynamic EFI live-ISO boot: probe likely CD devices first, then disks and
# USB devices.  Device numbering differs by firmware, so no one hard-coded
# device is sufficient.  This is intentionally simple GRUB 2.12 syntax.
if [ -f (cd0)/boot/grub/grub.cfg ]; then
    set root=(cd0)
    set prefix=(cd0)/boot/grub
    configfile (cd0)/boot/grub/grub.cfg
elif [ -f (cd1)/boot/grub/grub.cfg ]; then
    set root=(cd1)
    set prefix=(cd1)/boot/grub
    configfile (cd1)/boot/grub/grub.cfg
elif [ -f (cd2)/boot/grub/grub.cfg ]; then
    set root=(cd2)
    set prefix=(cd2)/boot/grub
    configfile (cd2)/boot/grub/grub.cfg
elif [ -f (cd3)/boot/grub/grub.cfg ]; then
    set root=(cd3)
    set prefix=(cd3)/boot/grub
    configfile (cd3)/boot/grub/grub.cfg
elif [ -f (usb0)/boot/grub/grub.cfg ]; then
    set root=(usb0)
    set prefix=(usb0)/boot/grub
    configfile (usb0)/boot/grub/grub.cfg
elif [ -f (hd0)/boot/grub/grub.cfg ]; then
    set root=(hd0)
    set prefix=(hd0)/boot/grub
    configfile (hd0)/boot/grub/grub.cfg
elif [ -f (hd1)/boot/grub/grub.cfg ]; then
    set root=(hd1)
    set prefix=(hd1)/boot/grub
    configfile (hd1)/boot/grub/grub.cfg
elif [ -f (hd2)/boot/grub/grub.cfg ]; then
    set root=(hd2)
    set prefix=(hd2)/boot/grub
    configfile (hd2)/boot/grub/grub.cfg
else
    insmod search
    insmod search_fs_file
    search --no-floppy --set=quartz_root --file /boot/grub/grub.cfg
    if [ -n "$quartz_root" ]; then
        set root=($quartz_root)
        set prefix=($quartz_root)/boot/grub
        configfile ($quartz_root)/boot/grub/grub.cfg
    fi
fi
LIVEGRUB
    grub2-mkstandalone -d "$efi_modules" -O x86_64-efi -o "$stage/live-grubx64.efi" \
        --locales='' --fonts='' --install-modules="${avail_efi_mods# }" \
        --modules="iso9660 part_gpt part_msdos fat normal configfile ls cat echo reboot halt efifwsetup search search_fs_file linux all_video efi_gop efi_uga" \
        "boot/grub/grub.cfg=$stage/live-grub.cfg"
    sbsign --key "$mok_dir/MOK.key" --cert "$mok_dir/MOK.crt" \
        --output "$stage/live-grubx64.efi.signed" "$stage/live-grubx64.efi"
    mv "$stage/live-grubx64.efi.signed" "$stage/live-grubx64.efi"

    truncate -s 16M "$stage/efi.img"
    mkfs.fat -F 16 -n QUARTZEFI "$stage/efi.img" >/dev/null
    mmd -i "$stage/efi.img" ::/EFI ::/EFI/BOOT
    mcopy -i "$stage/efi.img" "$shim_dir/shimx64.efi" ::/EFI/BOOT/BOOTX64.EFI
    mcopy -i "$stage/efi.img" "$stage/live-grubx64.efi" ::/EFI/BOOT/grubx64.efi
    mcopy -i "$stage/efi.img" "$shim_dir/mmx64.efi" ::/EFI/BOOT/mmx64.efi
    mcopy -i "$stage/efi.img" "$mok_dir/MOK.cer" ::/EFI/BOOT/MOK.cer

    xorriso -indev "$out/quartz.iso.partial" -outdev "$out/quartz.iso.sb" \
        -boot_image any discard \
        -update "$stage/efi.img" /efi.img \
        -boot_image grub grub2_mbr="$bios_modules/boot_hybrid.img" \
        -boot_image grub bin_path=/boot/grub/i386-pc/eltorito.img \
        -boot_image grub grub2_boot_info=on \
        -boot_image any next \
        -boot_image any efi_path=/efi.img \
        -boot_image any platform_id=0xef \
        -boot_image any appended_part_as=gpt \
        -append_partition 2 0xef "$stage/efi.img" >/dev/null 2>&1
    mv "$out/quartz.iso.sb" "$out/quartz.iso.partial"
fi
iso_version=${QUARTZ_VERSION:-0.5.0-beta}
iso_type=${QUARTZ_RELEASE_TYPE:-beta}
iso_date=${QUARTZ_BUILD_DATE:-$(date +%Y%m%d)}
iso_arch=${QUARTZ_ARCH:-$(uname -m)}
iso_name="Quartz-${iso_version}-${iso_type}-${iso_date}-${iso_arch}.iso"

mv "$out/quartz.iso.partial" "$out/$iso_name"
(cd "$out" && sha256sum "$iso_name" > SHA256SUMS)
printf '%s\n' "$out/$iso_name"
