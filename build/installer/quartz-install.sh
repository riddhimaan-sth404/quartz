#!/usr/bin/env bash
# Quartz Target Disk Installer (§36.4, §54)
# Partitions target block device, creates btrfs subvolumes (@, @home, @quartz, @snapshots),
# installs Generation 1 rootfs, and configures rollback-capable boot entries.
set -euo pipefail

TARGET_DISK="${1:-}"
ROOTFS_SRC="${2:-/tmp/quartz-rootfs}"
MNT="/mnt/quartz-install"

if [ -z "${TARGET_DISK}" ]; then
    echo "Usage: $0 <target-block-device> [rootfs-dir]"
    echo "Example: $0 /dev/vda /tmp/quartz-rootfs"
    exit 1
fi

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

echo "=== Quartz Installer ==="
echo "Target disk: ${TARGET_DISK}"
echo "Rootfs source: ${ROOTFS_SRC}"
echo "[DRY-RUN SAFETY] Inspecting requirements before any destructive disk write..."

if [ ! -d "${ROOTFS_SRC}/usr/bin" ] || [ ! -f "${ROOTFS_SRC}/etc/os-release" ]; then
    fail "Invalid Quartz rootfs at ${ROOTFS_SRC}"
fi

echo "Verified rootfs OS identity:"
cat "${ROOTFS_SRC}/etc/os-release"
echo "Planned btrfs subvolumes: @ (gen-0001), @home, @quartz, @snapshots"

if [ "${QUARTZ_CONFIRM_FORMAT:-NO}" != "YES" ]; then
    echo "Installer preflight complete. Set QUARTZ_CONFIRM_FORMAT=YES to execute on ${TARGET_DISK}."
    exit 0
fi

# --- Execution path (QUARTZ_CONFIRM_FORMAT=YES) ---------------------------
[ "$(id -u)" -eq 0 ] || fail "Root privileges are required to partition and install to ${TARGET_DISK}."

for cmd in readlink lsblk findmnt blockdev wipefs sfdisk mkfs.fat mkfs.btrfs btrfs blkid mount umount mountpoint tar sync; do
    command -v "$cmd" >/dev/null 2>&1 || fail "Missing required tool: $cmd"
done

TARGET_DISK=$(readlink -f "${TARGET_DISK}")
[ -b "${TARGET_DISK}" ] || fail "Target ${TARGET_DISK} is not a block device."
[ "$(lsblk -dnro TYPE "${TARGET_DISK}")" = "disk" ] || fail "Expected a whole disk device, got ${TARGET_DISK}."
[ "$(lsblk -dnro RO "${TARGET_DISK}")" = "0" ] || fail "Target disk ${TARGET_DISK} is read-only."

# Refuse to touch the disk backing / or the source rootfs.
for path_check in / "${ROOTFS_SRC}"; do
    src_dev=$(findmnt -n -o SOURCE -T "$path_check" 2>/dev/null || :)
    if [ -n "$src_dev" ]; then
        src_dev_real=$(readlink -f "$src_dev" 2>/dev/null || printf '%s' "$src_dev")
        src_parent=$(lsblk -dnro PKNAME "$src_dev_real" 2>/dev/null || :)
        if [ "${TARGET_DISK}" = "$src_dev_real" ] || { [ -n "$src_parent" ] && [ "${TARGET_DISK##*/}" = "$src_parent" ]; }; then
            fail "Refusing to format ${TARGET_DISK}: it backs ${path_check}."
        fi
    fi
done

cleanup() {
    for mp in \
        "${MNT}/dev/pts" \
        "${MNT}/dev/shm" \
        "${MNT}/dev" \
        "${MNT}/proc" \
        "${MNT}/sys" \
        "${MNT}/run" \
        "${MNT}/boot/efi" \
        "${MNT}/var/lib/quartz" \
        "${MNT}/.snapshots" \
        "${MNT}/home" \
        "${MNT}"; do
        if mountpoint -q "$mp" 2>/dev/null; then
            umount "$mp" 2>/dev/null || umount -l "$mp" 2>/dev/null || :
        fi
    done
}
trap cleanup EXIT
trap 'exit 1' INT TERM

find_partition() {
    local partn=$1 attempt=0 part=""
    while [ "$attempt" -lt 20 ]; do
        part=$(lsblk -rpn -o NAME,PARTN "${TARGET_DISK}" | awk -v n="$partn" '$2 == n {print $1}')
        if [ -b "$part" ]; then
            printf '%s\n' "$part"
            return 0
        fi
        attempt=$((attempt + 1))
        sleep 1
    done
    return 1
}

echo "Partitioning ${TARGET_DISK} (GPT: 512MiB EFI + Btrfs root)..."
while IFS= read -r existing_part; do
    [ -n "$existing_part" ] || continue
    umount -R "$existing_part" 2>/dev/null || :
    swapoff "$existing_part" 2>/dev/null || :
done < <(lsblk -nrpo NAME "${TARGET_DISK}" | tail -n +2)

wipefs --all --force "${TARGET_DISK}" >/dev/null 2>&1 || :
sfdisk --lock=yes "${TARGET_DISK}" <<'PARTITIONS'
label: gpt
size=512MiB, type=uefi
type=linux
PARTITIONS
blockdev --rereadpt "${TARGET_DISK}" 2>/dev/null || :

ESP_PART=$(find_partition 1) || fail "EFI partition was not created on ${TARGET_DISK}."
ROOT_PART=$(find_partition 2) || fail "Root partition was not created on ${TARGET_DISK}."

echo "Formatting ${ESP_PART} (FAT32) and ${ROOT_PART} (Btrfs)..."
mkfs.fat -F 32 -n QUARTZEFI "${ESP_PART}" >/dev/null
mkfs.btrfs -f -L QUARTZROOT "${ROOT_PART}" >/dev/null

mkdir -p "${MNT}"
mount -t btrfs "${ROOT_PART}" "${MNT}"
for subvol in @ @home @quartz @snapshots; do
    btrfs subvolume create "${MNT}/${subvol}" >/dev/null
done
umount "${MNT}"

echo "Mounting Btrfs subvolumes..."
mount -t btrfs -o subvol=@,compress=zstd:3,noatime "${ROOT_PART}" "${MNT}"
mkdir -p "${MNT}/home" "${MNT}/var/lib/quartz" "${MNT}/.snapshots" "${MNT}/boot/efi"
mount -t btrfs -o subvol=@home,compress=zstd:3,noatime "${ROOT_PART}" "${MNT}/home"
mount -t btrfs -o subvol=@quartz,compress=zstd:3,noatime "${ROOT_PART}" "${MNT}/var/lib/quartz"
mount -t btrfs -o subvol=@snapshots,compress=zstd:3,noatime "${ROOT_PART}" "${MNT}/.snapshots"
mount -t vfat "${ESP_PART}" "${MNT}/boot/efi"

echo "Installing Generation 1 rootfs from ${ROOTFS_SRC}..."
tar -C "${ROOTFS_SRC}" \
    --exclude='./proc/*' \
    --exclude='./sys/*' \
    --exclude='./dev/*' \
    --exclude='./run/*' \
    --exclude='./tmp/*' \
    --numeric-owner --xattrs --xattrs-include='*' --acls \
    -cf - . | tar -C "${MNT}" --numeric-owner --xattrs --xattrs-include='*' --acls -xpf -

mkdir -p "${MNT}/proc" "${MNT}/sys" "${MNT}/dev" "${MNT}/run" "${MNT}/tmp"
chmod 1777 "${MNT}/tmp"

# Record initial Generation 1 metadata for rollback-capable switching.
mkdir -p "${MNT}/var/lib/quartz/generations/gen-0001"
{
    printf 'generation=gen-0001\n'
    printf 'subvolume=@\n'
    printf 'installed_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "${MNT}/var/lib/quartz/generations/gen-0001/manifest"
ln -sfn gen-0001 "${MNT}/var/lib/quartz/generations/current"

ROOT_UUID=$(blkid -c /dev/null -s UUID -o value "${ROOT_PART}")
ESP_UUID=$(blkid -c /dev/null -s UUID -o value "${ESP_PART}")
ROOT_PARTUUID=$(blkid -c /dev/null -s PARTUUID -o value "${ROOT_PART}")
[ -n "${ROOT_UUID}" ] && [ -n "${ESP_UUID}" ] && [ -n "${ROOT_PARTUUID}" ] ||
    fail "Could not read UUID/PARTUUID for the new partitions."

echo "Writing /etc/fstab..."
cat > "${MNT}/etc/fstab" <<FSTAB
UUID=${ROOT_UUID} / btrfs subvol=@,compress=zstd:3,defaults,noatime 0 0
UUID=${ROOT_UUID} /home btrfs subvol=@home,compress=zstd:3,defaults,nodev,nosuid,noatime 0 0
UUID=${ROOT_UUID} /var/lib/quartz btrfs subvol=@quartz,compress=zstd:3,defaults,noatime 0 0
UUID=${ROOT_UUID} /.snapshots btrfs subvol=@snapshots,compress=zstd:3,defaults,noatime 0 0
UUID=${ESP_UUID} /boot/efi vfat umask=0077 0 2
FSTAB

: > "${MNT}/etc/machine-id"

# Configure GRUB bootloader entries for rollback-capable boot.
KERNEL_NAME=""
for candidate in "${MNT}"/boot/vmlinuz-*; do
    if [ -f "$candidate" ]; then
        KERNEL_NAME=$(basename "$candidate")
        break
    fi
done
if [ -z "${KERNEL_NAME}" ] && [ -f "${MNT}/boot/vmlinuz" ]; then
    KERNEL_NAME="vmlinuz"
fi

GRUB_CFG=""
if [ -n "${KERNEL_NAME}" ]; then
    GRUB_CFG=$(cat <<GRUB
insmod part_gpt
insmod btrfs
search --no-floppy --fs-uuid --set=root ${ROOT_UUID}
set timeout=3
menuentry 'Quartz (gen-0001)' {
    linux /@/boot/${KERNEL_NAME} root=PARTUUID=${ROOT_PARTUUID} rootflags=subvol=@ rootwait rw
}
menuentry 'UEFI Firmware Settings' {
    fwsetup
}
GRUB
)
    mkdir -p "${MNT}/boot/efi/EFI/BOOT" "${MNT}/boot/efi/EFI/QUARTZ"
    printf '%s\n' "${GRUB_CFG}" > "${MNT}/boot/efi/EFI/BOOT/grub.cfg"
    printf '%s\n' "${GRUB_CFG}" > "${MNT}/boot/efi/EFI/QUARTZ/grub.cfg"
else
    echo "WARNING: No kernel found under ${MNT}/boot; skipping grub.cfg generation." >&2
fi

if [ -f "${ROOTFS_SRC}/boot/installed.efi" ]; then
    cp "${ROOTFS_SRC}/boot/installed.efi" "${MNT}/boot/efi/EFI/BOOT/BOOTX64.EFI"
    cp "${ROOTFS_SRC}/boot/installed.efi" "${MNT}/boot/efi/EFI/QUARTZ/grubx64.efi"
    cp "${ROOTFS_SRC}/boot/installed.efi" "${MNT}/boot/efi/EFI/BOOT/grubx64.efi"
elif command -v grub-install >/dev/null 2>&1 || command -v grub2-install >/dev/null 2>&1; then
    grub_bin=$(command -v grub-install || command -v grub2-install)
    if [ -d /sys/firmware/efi ]; then
        "$grub_bin" --target=x86_64-efi --efi-directory="${MNT}/boot/efi" --boot-directory="${MNT}/boot" --removable --no-nvram ||
            echo "WARNING: ${grub_bin} failed; verify EFI bootloader installation." >&2
    else
        "$grub_bin" --target=i386-pc --boot-directory="${MNT}/boot" --recheck "${TARGET_DISK}" ||
            echo "WARNING: ${grub_bin} failed; verify BIOS bootloader installation." >&2
    fi
else
    fail "Neither ${ROOTFS_SRC}/boot/installed.efi nor grub-install is available; bootloader binary was not installed."
fi

if [ -d /sys/firmware/efi ]; then
    test -s "${MNT}/boot/efi/EFI/BOOT/BOOTX64.EFI" || fail "EFI fallback BOOTX64.EFI missing."
    test -s "${MNT}/boot/efi/EFI/QUARTZ/grubx64.efi" || fail "EFI Quartz bootloader missing."
    if command -v efibootmgr >/dev/null 2>&1; then
        efibootmgr -c -d "${TARGET_DISK}" -p 1 -L Quartz -l '\EFI\QUARTZ\grubx64.efi' >/dev/null 2>&1 ||
            echo "WARNING: efibootmgr could not create NVRAM entry; EFI fallback remains available." >&2
        # Put the newly last-created Quartz entry first whenever possible.
        new_boot=$(efibootmgr 2>/dev/null | awk '/Quartz/{print $1}' | head -n1 | tr -cd '0-9A-Fa-f')
        if [ -n "$new_boot" ]; then
            order=$(efibootmgr 2>/dev/null | awk -F'[^0-9A-Fa-f]' '/BootOrder/{for(i=1;i<=NF;i++) if($i~/^[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]$/) printf "%s%s",sep,$i,sep=","}')
            if [ -n "$order" ]; then
                efibootmgr -o "${new_boot},${order}" >/dev/null 2>&1 || true
            fi
        fi
    fi
fi

sync
echo "Quartz Generation 1 installation complete on ${TARGET_DISK}."
