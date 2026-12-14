#!/bin/sh
# Called only from the installer initramfs.
set -eu
media=/run/media
target=/run/target
fail() { printf '%s\n' "$*" >&2; exit 1; }
cleanup() {
    for mountpoint in "$target/dev" "$target/proc" "$target/boot/efi" "$target"; do
        if /sbin/mountpoint -q "$mountpoint"; then umount "$mountpoint" || :; fi
    done
}
trap cleanup EXIT
trap 'exit 1' INT TERM
grep -qwF quartz.install=1 /proc/cmdline && [ -d /sys/firmware/efi ] &&
    /sbin/mountpoint -q "$media" && [ -b "${QUARTZ_MEDIA_DEVICE:-}" ] ||
    fail "Start the Quartz installation medium in UEFI mode."

printf '\nQuartz text installer\n\n'
lsblk -dpno NAME,TYPE,SIZE,MODEL
printf '\nEnter the path of a blank target disk, or press Enter to cancel: '
read -r disk
[ -n "$disk" ] || exit 0
disk=$(readlink -f "$disk")
check_disk() {
    [ -b "$disk" ] && [ "$(lsblk -dnro TYPE "$disk")" = disk ] &&
        [ "$(lsblk -dnro RO "$disk")" = 0 ] || fail "Expected a writable whole disk."
    boot_parent=$(lsblk -dnro PKNAME "$QUARTZ_MEDIA_DEVICE")
    [ "$disk" != "$QUARTZ_MEDIA_DEVICE" ] && [ "${disk##*/}" != "$boot_parent" ] ||
        fail "The selected disk contains the installer."
    [ "$(lsblk -nrpo NAME "$disk")" = "$disk" ] ||
        fail "The target already has partitions or active holders."
    [ -z "$(lsblk -dnro MOUNTPOINTS "$disk")" ] || fail "The target is mounted."
    signatures=$(/sbin/wipefs --noheadings --output TYPE "$disk")
    [ -z "$signatures" ] || fail "The target contains an existing partition table or filesystem."
    [ "$(/sbin/blockdev --getsize64 "$disk")" -ge 8589934592 ] || fail "Select a disk of at least 8 GiB."
}
check_disk
read_username() {
    while :; do
        printf 'New GNOME login username: '
        read -r username || return 1
        case "$username" in
            ''|[!a-z]*|*[!a-z0-9_-]*|root) ;;
            *) [ "${#username}" -gt 32 ] || return 0 ;;
        esac
        printf 'Use 1 to 32 lowercase letters, digits, underscores or hyphens, starting with a letter.\n'
    done
}
read_username
printf 'Type INSTALL %s to partition the blank target: ' "$disk"
read -r confirmation
[ "$confirmation" = "INSTALL $disk" ] || exit 0
printf 'Checking the installation payload...\n'
# The large filesystem archive is verified while it is extracted below, so
# the payload is read from the medium once instead of twice. Small files are
# checked up front, before anything touches the target disk.
payload_hash=$(awk '$2 == "quartz.tar.zst" {print $1}' /payload.sha256)
[ -n "$payload_hash" ] || fail "The installation payload manifest is incomplete."
grep -v ' quartz.tar.zst$' /payload.sha256 >/run/payload-small.sha256
(cd "$media" && sha256sum -c /run/payload-small.sha256)
check_disk
required_bytes=$(cat "$media/setup/minimum-disk-bytes")
[ "$(/sbin/blockdev --getsize64 "$disk")" -ge "$required_bytes" ] ||
    fail "This image needs a target with at least $required_bytes bytes."

/sbin/sfdisk --lock=yes "$disk" <<'PARTITIONS'
label: gpt
size=128MiB, type=uefi
type=linux
PARTITIONS

find_partition() {
    attempt=0
    while [ "$attempt" -lt 15 ]; do
        partition=$(lsblk -rpn -o NAME,PARTN "$disk" | awk -v n="$1" '$2 == n {print $1}')
        if [ -b "$partition" ]; then printf '%s\n' "$partition"; return; fi
        attempt=$((attempt + 1))
        sleep 1
    done
    return 1
}
esp=$(find_partition 1)
system=$(find_partition 2)
/sbin/mkfs.fat -F 32 "$esp"
/sbin/mke2fs -q -t ext4 -E lazy_itable_init=1,lazy_journal_init=1 "$system"
# The target is a fresh filesystem: relaxed journaling and larger read-ahead
# only affect installation speed. The final mount options come from fstab.
/sbin/blockdev --setra 4096 "$QUARTZ_MEDIA_DEVICE" 2>/dev/null || :
/sbin/blockdev --setra 4096 "$system" 2>/dev/null || :
mount -t ext4 -o noatime,nobarrier,commit=600,data=writeback "$system" "$target"

printf 'Installing the LFS filesystem...\n'
# File-backed decompression lets tar detect decompressor errors through
# --zstd. The archive checksum runs in parallel with extraction and is
# compared before the system is made bootable.
(sha256sum "$media/quartz.tar.zst" >/run/payload.actual) &
verify_pid=$!
extract_start=$(date +%s)
extract_rc=0
/sbin/tar --zstd --numeric-owner --xattrs --xattrs-include='*' --acls -xpf "$media/quartz.tar.zst" -C "$target" || extract_rc=$?
wait "$verify_pid" || :
extract_seconds=$(($(date +%s) - extract_start))
[ "$extract_rc" -eq 0 ] || fail "Extracting the filesystem failed."
[ "$(awk '{print $1}' /run/payload.actual)" = "$payload_hash" ] ||
    fail "The installation payload is corrupt. Reinstall from the medium."
printf 'Filesystem installed in %ss.\n' "$extract_seconds"
mkdir -p "$target/boot/efi" "$target/dev" "$target/proc"
mkdir -p "$target/etc/systemd/system"
ln -sfn /usr/lib/systemd/system/graphical.target "$target/etc/systemd/system/default.target"
mount -t vfat "$esp" "$target/boot/efi"
mount -t devtmpfs devtmpfs "$target/dev"
mount -t proc proc "$target/proc"

while /sbin/chroot "$target" /usr/bin/id "$username" >/dev/null 2>&1; do
    printf 'That account already exists.\n'
    read_username
done
/sbin/chroot "$target" /usr/sbin/useradd --create-home --shell /bin/bash "$username"
printf 'Set the password for %s.\n' "$username"
/sbin/chroot "$target" /usr/bin/passwd "$username"
printf 'Set the root password for system administration.\n'
/sbin/chroot "$target" /usr/bin/passwd root
root_uuid=$(/sbin/blkid -c /dev/null -s UUID -o value "$system")
esp_uuid=$(/sbin/blkid -c /dev/null -s UUID -o value "$esp")
root_partuuid=$(/sbin/blkid -c /dev/null -s PARTUUID -o value "$system")
[ -n "$root_uuid" ] && [ -n "$esp_uuid" ] && [ -n "$root_partuuid" ] ||
    fail "Could not identify the new partitions."
printf 'UUID=%s / ext4 defaults 0 1\nUUID=%s /boot/efi vfat umask=0077 0 2\n' "$root_uuid" "$esp_uuid" >"$target/etc/fstab"
: >"$target/etc/machine-id"

efi="$target/boot/efi/EFI/BOOT"
mkdir -p "$efi"
cp "$media/boot/installed.efi" "$efi/BOOTX64.EFI"
kernel=$(cat "$media/boot/kernel-name")
cp "$media/boot/vmlinuz" "$target/boot/$kernel"
cp "$media/boot/kernel-config" "$target/boot/config-${kernel#vmlinuz-}"
cat >"$efi/grub.cfg" <<GRUB
search --no-floppy --fs-uuid --set=root $root_uuid
set timeout=2
menuentry 'Quartz' {
    linux /boot/$kernel root=PARTUUID=$root_partuuid rootwait rw
}
GRUB
sync
printf '\nInstallation complete. Remove the ISO after shutdown, start the installed system, and sign in to GNOME.\n'
