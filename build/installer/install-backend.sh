#!/bin/sh
# Non-interactive installation backend for the Quartz GTK installer.
#
# Partitions and formats the target disk, copies the system payload, creates
# the user account and installs the EFI bootloader. Progress is reported on
# stdout as QUARTZ_* lines for the graphical frontend. Passwords are read from
# stdin ("user password" then "root password", one per line) so they never
# appear in the process list.
set -eu

target_disk=
media=
username=
hostname=
target_shell=/bin/bash
domain_tier=standard
root_fs=btrfs
enable_timeshift=1
timezone=UTC
locale=en_US.UTF-8
desktop_json=
pkg_list=
offline=0
root_part=
esp_part=
home_part=
format_root=1
format_esp=0
format_home=0
encrypt_disk=0
desktop_env=gnome
desktop_pkgs=

usage() {
    printf '%s\n' "Usage: $0 --disk DEV --media DIR --username NAME --hostname NAME [--fs btrfs|ext4|xfs] [--timeshift|--no-timeshift] [--timezone ZONE] [--locale LOCALE] [--shell PATH] [--tier TIER] [--desktop-json FILE] [--desktop-env ID] [--desktop-pkgs CSV] [--root-part DEV] [--esp-part DEV] [--home-part DEV] [--format-root 0|1] [--format-esp 0|1] [--format-home 0|1] [--encrypt]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --disk) target_disk=$2; shift 2 ;;
        --media) media=$2; shift 2 ;;
        --username) username=$2; shift 2 ;;
        --hostname) hostname=$2; shift 2 ;;
        --fs) root_fs=$2; shift 2 ;;
        --timeshift) enable_timeshift=1; shift ;;
        --no-timeshift) enable_timeshift=0; shift ;;
        --timezone) timezone=$2; shift 2 ;;
        --locale) locale=$2; shift 2 ;;
        --shell) target_shell=$2; shift 2 ;;
        --tier) domain_tier=$2; shift 2 ;;
        --desktop-json) desktop_json=$2; shift 2 ;;
        --desktop-env) desktop_env=$2; shift 2 ;;
        --desktop-pkgs) desktop_pkgs=$2; shift 2 ;;
        --pkg-list) pkg_list=$2; shift 2 ;;
        --offline) offline=1; shift ;;
        --root-part) root_part=$2; shift 2 ;;
        --esp-part) esp_part=$2; shift 2 ;;
        --home-part) home_part=$2; shift 2 ;;
        --format-root) format_root=$2; shift 2 ;;
        --format-esp) format_esp=$2; shift 2 ;;
        --format-home) format_home=$2; shift 2 ;;
        --encrypt) encrypt_disk=1; shift ;;
        *) usage ;;
    esac
done

stage() { printf 'QUARTZ_STAGE %s\n' "$*"; }
fail() { printf 'QUARTZ_STAGE FAILED %s\n' "$*" >&2; exit 1; }
target=/run/target

cleanup() {
    for mountpoint in "$target/dev/pts" "$target/dev/shm" "$target/dev" "$target/proc" "$target/sys" "$target/run" "$target/boot/efi" "$target/var/lib/quartz/domains" "$target/var" "$target/home" "$target/.snapshots" "$target"; do
        if /sbin/mountpoint -q "$mountpoint"; then
            umount "$mountpoint" 2>/dev/null || umount -l "$mountpoint" 2>/dev/null || :
        fi
    done
}
trap cleanup EXIT
trap 'exit 1' INT TERM

[ -b "$target_disk" ] || fail "Target disk $target_disk is not a block device."
[ -d "$media" ] && [ -f "$media/quartz.tar.zst" ] || fail "Installation payload not found under $media."
[ -n "$username" ] || fail "No user name was provided."

# --- Safety checks --------------------------------------------------------
stage "CHECKINGTARGET"
target_disk=$(readlink -f "$target_disk")
[ -b "$target_disk" ] && [ "$(lsblk -dnro TYPE "$target_disk")" = disk ] &&
    [ "$(lsblk -dnro RO "$target_disk")" = 0 ] ||
    fail "Expected a writable whole disk."
boot_device=$(findmnt -n -o SOURCE "$media" 2>/dev/null || :)
if [ -n "$boot_device" ]; then
    boot_parent=$(lsblk -dnro PKNAME "$boot_device" 2>/dev/null || :)
    [ "$target_disk" != "$(readlink -f "$boot_device")" ] &&
        [ "${target_disk##*/}" != "$boot_parent" ] ||
        fail "The selected disk contains the installer."
fi
required_bytes=$(cat "$media/setup/minimum-disk-bytes" 2>/dev/null || printf '8589934592')
[ "$(/sbin/blockdev --getsize64 "$target_disk")" -ge "$required_bytes" ] ||
    fail "This image needs a target with at least $required_bytes bytes."

# --- Credentials (stdin, never argv) --------------------------------------
IFS= read -r user_password || fail "Missing user password."
IFS= read -r root_password || fail "Missing root password."
luks_passphrase=
if [ "$encrypt_disk" -eq 1 ]; then
    command -v cryptsetup >/dev/null 2>&1 || fail "cryptsetup is required for drive encryption."
    IFS= read -r luks_passphrase || fail "Missing encryption passphrase."
    [ -n "$luks_passphrase" ] || fail "Encryption passphrase cannot be empty."
fi

# --- Partitioning ---------------------------------------------------------
stage "PREPARINGDISK"
find_partition() {
    attempt=0
    while [ "$attempt" -lt 20 ]; do
        partition=$(lsblk -rpn -o NAME,PARTN "$target_disk" | awk -v n="$1" '$2 == n {print $1}')
        if [ -b "$partition" ]; then printf '%s\n' "$partition"; return 0; fi
        attempt=$((attempt + 1))
        sleep 1
    done
    return 1
}

if [ -n "$root_part" ]; then
    [ -b "$root_part" ] || fail "Selected root partition $root_part is not a block device."
    [ "$(/sbin/blockdev --getsize64 "$root_part")" -ge "$required_bytes" ] ||
        fail "Selected root partition $root_part needs at least $required_bytes bytes."
    umount -R "$root_part" 2>/dev/null || :
    system=$root_part
    if [ -n "$esp_part" ]; then
        [ -b "$esp_part" ] || fail "Selected EFI partition $esp_part is not a block device."
        esp=$esp_part
    else
        esp=$(lsblk -nrpo NAME,PARTTYPE "$target_disk" | awk 'tolower($2) == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" {print $1; exit}')
        if [ -z "$esp" ]; then
            esp=$(find_partition 1) || fail "No EFI partition found; select or create an EFI partition."
        fi
    fi
    umount -R "$esp" 2>/dev/null || :
    if [ -n "$home_part" ]; then
        [ -b "$home_part" ] || fail "Selected home partition $home_part is not a block device."
        umount -R "$home_part" 2>/dev/null || :
    fi
else
    for partition in $(lsblk -nrpo NAME "$target_disk" | tail -n +2); do
        umount -R "$partition" 2>/dev/null || :
        swapoff "$partition" 2>/dev/null || :
    done
    /sbin/wipefs --all --force "$target_disk" >/dev/null 2>&1 || :
    /sbin/sfdisk --lock=yes "$target_disk" <<'PARTITIONS'
label: gpt
size=128MiB, type=uefi
type=linux
PARTITIONS
    /sbin/blockdev --rereadpt "$target_disk" 2>/dev/null || :
    esp=$(find_partition 1) || fail "The EFI partition was not created."
    system=$(find_partition 2) || fail "The system partition was not created."
fi

stage "FORMATTING"
luks_raw_dev=
luks_uuid=
if [ "$encrypt_disk" -eq 1 ]; then
    printf '%s' "$luks_passphrase" | cryptsetup luksFormat --type luks2 --batch-mode --key-file - "$system" ||
        fail "Failed to format $system with LUKS2."
    printf '%s' "$luks_passphrase" | cryptsetup open --key-file - "$system" cryptroot ||
        fail "Failed to open LUKS2 volume $system."
    luks_raw_dev=$system
    luks_uuid=$(/sbin/blkid -c /dev/null -s UUID -o value "$luks_raw_dev" 2>/dev/null || :)
    system=/dev/mapper/cryptroot
fi
if [ -z "$root_part" ] || [ "$format_esp" -eq 1 ] || [ "$(/sbin/blkid -c /dev/null -s TYPE -o value "$esp" 2>/dev/null || :)" != "vfat" ]; then
    /sbin/mkfs.fat -F 32 "$esp" >/dev/null
fi
if [ -n "${QUARTZ_MEDIA_DEVICE:-}" ] && [ -b "${QUARTZ_MEDIA_DEVICE:-}" ]; then
    /sbin/blockdev --setra 4096 "$QUARTZ_MEDIA_DEVICE" 2>/dev/null || :
fi
/sbin/blockdev --setra 4096 "$system" 2>/dev/null || :
# A dedicated /home is only formatted when the person asked for it, so an
# existing home directory survives a reinstall by default.
if [ -n "$home_part" ] && [ -b "$home_part" ] && [ "$format_home" -eq 1 ] && [ "$home_part" != "$system" ]; then
    case "$root_fs" in
        btrfs) /sbin/mkfs.btrfs -f -L QUARTZHOME "$home_part" >/dev/null ;;
        xfs) /sbin/mkfs.xfs -f -L QUARTZHOME "$home_part" >/dev/null ;;
        *) /sbin/mke2fs -q -t ext4 -L QUARTZHOME "$home_part" ;;
    esac
fi
mkdir -p "$target"

case "$root_fs" in
    btrfs)
        [ -x /sbin/mkfs.btrfs ] || fail "mkfs.btrfs is missing from the live environment."
        if [ -z "$root_part" ] || [ "$format_root" -eq 1 ]; then
            /sbin/mkfs.btrfs -f -L QUARTZROOT "$system" >/dev/null
        fi
        if [ "$enable_timeshift" -eq 1 ]; then
            mount -t btrfs "$system" "$target"
            if [ -e "$target/@" ] && [ "$format_root" -eq 0 ]; then
                umount "$target" 2>/dev/null || :
                fail "Selected root partition $system already contains a @ subvolume; enable Format on '/' or remove @ before reinstalling."
            fi
            for subvol in @ @var @home @snapshots @domains; do
                [ -e "$target/$subvol" ] || /sbin/btrfs subvolume create "$target/$subvol" >/dev/null
            done
            umount "$target"
            mount -t btrfs -o subvol=@,compress=zstd:3,noatime "$system" "$target"
            mkdir -p "$target/var" "$target/home" "$target/.snapshots"
            mount -t btrfs -o subvol=@var,compress=zstd:3,noatime "$system" "$target/var"
            if [ -n "$home_part" ] && [ -b "$home_part" ]; then
                mount "$home_part" "$target/home"
            else
                mount -t btrfs -o subvol=@home,compress=zstd:3,noatime "$system" "$target/home"
            fi
            mount -t btrfs -o subvol=@snapshots,compress=zstd:3,noatime "$system" "$target/.snapshots"
            mkdir -p "$target/var/lib/quartz/domains" "$target/var/lib/quartz/etc-upper" "$target/var/lib/quartz/etc-work"
            mount -t btrfs -o subvol=@domains,compress=zstd:3,noatime "$system" "$target/var/lib/quartz/domains"
        else
            mount -t btrfs -o compress=zstd:3,noatime "$system" "$target"
            if [ -n "$home_part" ] && [ -b "$home_part" ]; then
                mkdir -p "$target/home"
                mount "$home_part" "$target/home"
            fi
        fi
        ;;
    xfs)
        [ -x /sbin/mkfs.xfs ] || fail "mkfs.xfs is missing from the live environment."
        if [ -z "$root_part" ] || [ "$format_root" -eq 1 ]; then
            /sbin/mkfs.xfs -f -L QUARTZROOT "$system" >/dev/null
        fi
        mount -t xfs -o noatime "$system" "$target"
        if [ -n "$home_part" ] && [ -b "$home_part" ]; then
            mkdir -p "$target/home"
            mount "$home_part" "$target/home"
        fi
        ;;
    ext4|*)
        root_fs=ext4
        if [ -z "$root_part" ] || [ "$format_root" -eq 1 ]; then
            /sbin/mke2fs -q -t ext4 -L QUARTZROOT -E lazy_itable_init=1,lazy_journal_init=1 "$system"
        fi
        mount -t ext4 -o noatime,nobarrier,commit=600,data=writeback "$system" "$target"
        if [ -n "$home_part" ] && [ -b "$home_part" ]; then
            mkdir -p "$target/home"
            mount "$home_part" "$target/home"
        fi
        ;;
esac

# --- Payload --------------------------------------------------------------
stage "INSTALLING"
extract_total=$(cat "$media/setup/payload.tar-bytes" 2>/dev/null || :)
if [ -n "$extract_total" ]; then
    printf 'QUARTZ_EXTRACT_TOTAL %s\n' "$(( (extract_total + 10239) / 10240 ))"
fi
# Verify the archive checksum in parallel with extraction to read it once.
[ -s /payload.sha256 ] || fail "The installation payload manifest is missing."
payload_hash=$(awk '$2 == "quartz.tar.zst" {print $1}' /payload.sha256)
[ -n "$payload_hash" ] || fail "The installation payload manifest is incomplete."
grep -v ' quartz.tar.zst$' /payload.sha256 >/run/payload-small.sha256 2>/dev/null || :
if [ -s /run/payload-small.sha256 ]; then
    (cd "$media" && sha256sum -c /run/payload-small.sha256 >/dev/null) ||
        fail "One or more installation payload files failed checksum verification."
fi
if [ -n "$payload_hash" ]; then
    (sha256sum "$media/quartz.tar.zst" >/run/payload.actual) &
    verify_pid=$!
fi
extract_rc=0
/sbin/tar --zstd --numeric-owner --no-xattrs --no-acls -xpf "$media/quartz.tar.zst" \
    --checkpoint=1000 --checkpoint-action=echo='QUARTZ_EXTRACT %u' -C "$target" || extract_rc=$?
if [ -n "$payload_hash" ]; then
    wait "$verify_pid" || :
    [ "$(awk '{print $1}' /run/payload.actual)" = "$payload_hash" ] ||
        fail "The installation payload is corrupt. Reinstall from the medium."
fi
[ "$extract_rc" -eq 0 ] || fail "Extracting the filesystem failed."

# --- System configuration -------------------------------------------------
stage "CONFIGURING"
mkdir -p "$target/boot/efi" "$target/dev" "$target/proc" "$target/sys" "$target/run"
mount -t vfat "$esp" "$target/boot/efi"
mount -t devtmpfs devtmpfs "$target/dev"
mount -t proc proc "$target/proc"
mount -t sysfs sysfs "$target/sys"
if [ -d "$target/run/systemd" ]; then mount --bind /run "$target/run"; fi

chroot_bin=$(command -v chroot || printf '/sbin/chroot')
[ -x "$chroot_bin" ] || [ -x /sbin/chroot ] && chroot_bin=${chroot_bin:-/sbin/chroot}
if [ -x /sbin/chroot ]; then chroot_bin=/sbin/chroot; fi

if [ -n "$hostname" ]; then
    printf '%s\n' "$hostname" >"$target/etc/hostname"
    printf '127.0.0.1 localhost\n::1 localhost\n127.0.1.1 %s\n' "$hostname" >"$target/etc/hosts"
fi
mkdir -p "$target/etc/quartz" "$target/etc/systemd/network"
printf '%s\n' "$domain_tier" >"$target/etc/quartz/default-tier"
if [ "$offline" -eq 1 ]; then
    # Offline install: only resources that were prepared on the medium are
    # used. A pre-staged package repository is copied for later use.
    printf '1\n' >"$target/etc/quartz/offline-install"
    if [ -d "$media/setup/offline-repo" ]; then
        mkdir -p "$target/var/cache/quartz/offline-repo"
        cp -a "$media/setup/offline-repo/." "$target/var/cache/quartz/offline-repo/"
    fi
fi
printf '[Match]\nName=en* eth*\n\n[Network]\nDHCP=yes\n' >"$target/etc/systemd/network/20-wired.network"
if [ -f "$target/usr/lib/systemd/system/systemd-networkd.service" ]; then
    mkdir -p "$target/etc/systemd/system/multi-user.target.wants"
    ln -sf /usr/lib/systemd/system/systemd-networkd.service "$target/etc/systemd/system/multi-user.target.wants/systemd-networkd.service"
fi
for svc in NetworkManager.service bluetooth.service; do
    if [ -f "$target/usr/lib/systemd/system/$svc" ]; then
        mkdir -p "$target/etc/systemd/system/multi-user.target.wants"
        ln -sf "/usr/lib/systemd/system/$svc" "$target/etc/systemd/system/multi-user.target.wants/$svc"
    fi
done
if [ ! -x "$target$target_shell" ]; then
    target_shell=/bin/bash
fi
# Restore root ownership and setuid bits stripped by rootless workspace staging.
for suid_bin in /usr/bin/sudo /usr/bin/su /usr/bin/pkexec /usr/bin/passwd /usr/bin/chsh /usr/bin/chfn /usr/bin/newgrp /usr/bin/gpasswd /usr/bin/mount /usr/bin/umount /usr/lib/polkit-1/polkit-agent-helper-1; do
    if [ -e "$target$suid_bin" ]; then
        chown 0:0 "$target$suid_bin" 2>/dev/null || :
        chmod 4755 "$target$suid_bin" 2>/dev/null || :
    fi
done
chown -R 0:0 "$target/etc/sudoers" "$target/etc/sudoers.d" "$target/usr/lib/sudo" 2>/dev/null || :
"$chroot_bin" "$target" /usr/sbin/useradd --create-home --shell "$target_shell" "$username" ||
    fail "Could not create the user account."
if grep -q '^wheel:' "$target/etc/group" 2>/dev/null; then
    "$chroot_bin" "$target" /usr/sbin/usermod -aG wheel "$username" || :
fi
printf '%s:%s\n' "$username" "$user_password" | "$chroot_bin" "$target" /usr/sbin/chpasswd ||
    fail "Could not set the user password."
printf 'root:%s\n' "$root_password" | "$chroot_bin" "$target" /usr/sbin/chpasswd ||
    fail "Could not set the root password."

# Allow wheel group members to run sudo using their own user password.
if [ -f "$target/etc/sudoers" ] && grep -qE '^[@#]includedir /etc/sudoers\.d' "$target/etc/sudoers"; then
    mkdir -p "$target/etc/sudoers.d"
    printf '%%wheel ALL=(ALL:ALL) ALL\n' >"$target/etc/sudoers.d/10-quartz-wheel"
    chmod 0440 "$target/etc/sudoers.d/10-quartz-wheel"
    rm -f "$target/etc/sudoers.d/10-quartz-rootpw"
elif [ -f "$target/etc/sudoers" ]; then
    cp -p "$target/etc/sudoers" "$target/etc/sudoers.quartz-backup"
    printf '\n%%wheel ALL=(ALL:ALL) ALL\n' >>"$target/etc/sudoers"
fi
mkdir -p "$target/var/lib/AccountsService/icons" "$target/var/lib/AccountsService/users"
if [ -f "$target/usr/share/pixmaps/quartz-avatar.png" ]; then
    cp "$target/usr/share/pixmaps/quartz-avatar.png" "$target/var/lib/AccountsService/icons/$username"
    chmod 0644 "$target/var/lib/AccountsService/icons/$username"
    cp "$target/var/lib/AccountsService/icons/$username" "$target/home/$username/.face" 2>/dev/null || :
    "$chroot_bin" "$target" /bin/chown "$username:$username" "/home/$username/.face" 2>/dev/null || :
    cat >"$target/var/lib/AccountsService/users/$username" <<ACCTS
[User]
Icon=/var/lib/AccountsService/icons/$username
SystemAccount=false
ACCTS
    chmod 0644 "$target/var/lib/AccountsService/users/$username"
fi
if [ -n "$desktop_json" ] && [ -f "$desktop_json" ]; then
    cp "$desktop_json" "$target/etc/quartz/installer-choices.json"
    chmod 0644 "$target/etc/quartz/installer-choices.json"
fi
# Wallpapers are small, self-contained PNGs shipped on the medium so an
# offline install still gets the complete Quartz look.
wallpaper_src=
for candidate in \
    /usr/share/quartz/installer/wallpapers \
    /usr/share/quartz/wallpapers \
    "$(dirname "$0")/wallpapers" \
    "$(dirname "$0")/../installer/wallpapers"; do
    if [ -d "$candidate" ]; then
        wallpaper_src=$candidate
        break
    fi
done
if [ -n "$wallpaper_src" ]; then
    install -d -m 0755 "$target/usr/share/backgrounds/quartz"
    for wallpaper in "$wallpaper_src"/quartz-*.png; do
        [ -f "$wallpaper" ] || continue
        install -Dm0644 "$wallpaper" "$target/usr/share/backgrounds/quartz/${wallpaper##*/}"
    done
fi

# Enable the non-interactive first-boot application of installer choices.
if [ -e "$target/etc/systemd/system/multi-user.target.wants/quartz-firstboot.service" ] ||
    [ -e "$target/usr/lib/systemd/system/quartz-firstboot.service" ]; then
    "$chroot_bin" "$target" /usr/bin/systemctl enable quartz-firstboot.service >/dev/null 2>&1 || :
fi
root_uuid=$(/sbin/blkid -c /dev/null -s UUID -o value "$system")
esp_uuid=$(/sbin/blkid -c /dev/null -s UUID -o value "$esp")
root_partuuid=$(/sbin/blkid -c /dev/null -s PARTUUID -o value "$system")
[ -n "$root_uuid" ] && [ -n "$esp_uuid" ] && [ -n "$root_partuuid" ] ||
    fail "Could not identify the new partitions."
home_uuid=
home_fstype=
if [ -n "$home_part" ] && [ -b "$home_part" ]; then
    home_uuid=$(/sbin/blkid -c /dev/null -s UUID -o value "$home_part" 2>/dev/null || :)
    home_fstype=$(/sbin/blkid -c /dev/null -s TYPE -o value "$home_part" 2>/dev/null || :)
fi
if [ "$root_fs" = "btrfs" ] && [ "$enable_timeshift" -eq 1 ]; then
    cat >"$target/etc/fstab" <<FSTAB
UUID=$root_uuid / btrfs subvol=@,compress=zstd:3,ro,noatime 0 0
UUID=$root_uuid /var btrfs subvol=@var,compress=zstd:3,defaults,noatime 0 0
UUID=$root_uuid /.snapshots btrfs subvol=@snapshots,compress=zstd:3,defaults,noatime 0 0
UUID=$root_uuid /var/lib/quartz/domains btrfs subvol=@domains,compress=zstd:3,defaults,noatime 0 0
overlay /etc overlay lowerdir=/etc,upperdir=/var/lib/quartz/etc-upper,workdir=/var/lib/quartz/etc-work,x-systemd.requires-mounts-for=/var 0 0
UUID=$esp_uuid /boot/efi vfat umask=0077 0 2
FSTAB
    if [ -n "$home_uuid" ]; then
        printf 'UUID=%s /home %s defaults,nodev,nosuid,noatime 0 2\n' "$home_uuid" "${home_fstype:-auto}" >>"$target/etc/fstab"
    else
        printf 'UUID=%s /home btrfs subvol=@home,compress=zstd:3,defaults,nodev,nosuid,noatime 0 0\n' "$root_uuid" >>"$target/etc/fstab"
    fi
    mkdir -p "$target/etc/timeshift"
    cat >"$target/etc/timeshift/timeshift.json" <<TSCFG
{
  "backup_device_uuid" : "$root_uuid",
  "parent_device_uuid" : "",
  "do_first_run" : "false",
  "btrfs_mode" : "true",
  "include_btrfs_home_for_backup" : "true",
  "include_btrfs_home_for_restore" : "true",
  "stop_cron_emails" : "true",
  "schedule_monthly" : "false",
  "schedule_weekly" : "false",
  "schedule_daily" : "true",
  "schedule_hourly" : "false",
  "schedule_boot" : "true",
  "count_monthly" : "2",
  "count_weekly" : "3",
  "count_daily" : "5",
  "count_hourly" : "6",
  "count_boot" : "3",
  "snapshot_size" : "0",
  "snapshot_count" : "0",
  "date_format" : "%Y-%m-%d %H:%M:%S",
  "exclude" : [],
  "exclude-apps" : []
}
TSCFG
elif [ "$root_fs" = "btrfs" ]; then
    printf 'UUID=%s / btrfs compress=zstd:3,defaults,noatime 0 0\nUUID=%s /boot/efi vfat umask=0077 0 2\n' "$root_uuid" "$esp_uuid" >"$target/etc/fstab"
    if [ -n "$home_uuid" ]; then
        printf 'UUID=%s /home %s defaults,nodev,nosuid,noatime 0 2\n' "$home_uuid" "${home_fstype:-auto}" >>"$target/etc/fstab"
    fi
else
    printf 'UUID=%s / %s defaults,noatime 0 1\nUUID=%s /boot/efi vfat umask=0077 0 2\n' "$root_uuid" "$root_fs" "$esp_uuid" >"$target/etc/fstab"
    if [ -n "$home_uuid" ]; then
        printf 'UUID=%s /home %s defaults,nodev,nosuid,noatime 0 2\n' "$home_uuid" "${home_fstype:-auto}" >>"$target/etc/fstab"
    fi
fi
tr -d '-' </proc/sys/kernel/random/uuid >"$target/etc/machine-id"
chmod 0444 "$target/etc/machine-id"
printf 'LANG=%s\n' "$locale" >"$target/etc/locale.conf"
if [ -e "$target/usr/share/zoneinfo/$timezone" ]; then
    ln -sf "/usr/share/zoneinfo/$timezone" "$target/etc/localtime"
fi
mkdir -p "$target/etc/sysctl.d"
cat >"$target/etc/sysctl.d/99-quartz-hardening.conf" <<'SYSCTL'
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
kernel.yama.ptrace_scope = 2
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
SYSCTL

if [ "$offline" -eq 0 ] && { [ -f "$media/setup/netinstall" ] || { [ -n "$pkg_list" ] && [ -s "$pkg_list" ]; }; }; then
    if ! grep -q '^nameserver ' /etc/resolv.conf 2>/dev/null || grep -q '^nameserver 127\.0\.0\.53$' /etc/resolv.conf 2>/dev/null; then
        if command -v udhcpc >/dev/null 2>&1 && [ -x /etc/udhcpc.script ]; then
            ip link set lo up 2>/dev/null || :
            for iface in /sys/class/net/*; do
                name=${iface##*/}
                [ "$name" = "lo" ] && continue
                ip link set "$name" up 2>/dev/null || :
                udhcpc -t 3 -T 2 -n -q -i "$name" -s /etc/udhcpc.script 2>/dev/null && break || :
            done
        fi
    fi
    rm -f "$target/etc/resolv.conf"
    if [ -s /etc/resolv.conf ] && grep -vq '127\.0\.0\.53' /etc/resolv.conf 2>/dev/null; then
        cp -L /etc/resolv.conf "$target/etc/resolv.conf" 2>/dev/null || :
    fi
    if [ ! -s "$target/etc/resolv.conf" ]; then
        printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' >"$target/etc/resolv.conf"
    fi
fi

if [ "$offline" -eq 0 ] && { [ -f "$media/setup/netinstall" ] || [ -n "$desktop_pkgs" ] || { [ -n "$pkg_list" ] && [ -s "$pkg_list" ]; }; } && [ -f "$media/setup/alpm-bootstrap.tar.zst" ]; then
    /sbin/tar --zstd --no-xattrs --no-acls -xpf "$media/setup/alpm-bootstrap.tar.zst" -C "$target"
    [ ! -f "$target/usr/bin/curl" ] || chmod 0755 "$target/usr/bin/curl"
    "$chroot_bin" "$target" /sbin/ldconfig || :
fi

if [ "$offline" -eq 0 ] && [ "$desktop_env" = "none" ]; then
    stage "PACKAGES"
    printf 'QUARTZ_STAGE INSTALL 1/1 headless-no-desktop\n'
    ln -sfn /usr/lib/systemd/system/multi-user.target "$target/etc/systemd/system/default.target"
elif [ "$offline" -eq 0 ] && [ -n "$desktop_pkgs" ] && [ -f "$media/setup/alpm-bootstrap.tar.zst" ]; then
    stage "PACKAGES"
    printf 'QUARTZ_STAGE SYNC\n'
    QUARTZ_PROGRESS=1 "$chroot_bin" "$target" /usr/bin/axon sync ||
        printf 'QUARTZ_WARN repository sync failed\n'
    d_total=$(printf '%s' "$desktop_pkgs" | tr ',' '\n' | grep -c . || :)
    d_idx=0
    for d_pkg in $(printf '%s' "$desktop_pkgs" | tr ',' ' '); do
        [ -n "$d_pkg" ] || continue
        d_idx=$((d_idx + 1))
        printf 'QUARTZ_STAGE INSTALL %s/%s %s\n' "$d_idx" "$d_total" "$d_pkg"
        QUARTZ_PROGRESS=1 "$chroot_bin" "$target" /usr/bin/axon install "$d_pkg" --profile desktop ||
            printf 'QUARTZ_WARN desktop %s failed\n' "$d_pkg"
    done
    case "$desktop_env" in
        kde|hyprland|sway) dm_svc=sddm.service ;;
        xfce|cinnamon|i3) dm_svc=lightdm.service ;;
        *) dm_svc=gdm.service ;;
    esac
    if [ -e "$target/var/lib/quartz/store/profiles/desktop/overlay/usr/lib/systemd/system/$dm_svc" ] ||
        [ -e "$target/usr/lib/systemd/system/$dm_svc" ]; then
        ln -sfn "/usr/lib/systemd/system/$dm_svc" "$target/etc/systemd/system/display-manager.service"
    fi
    ln -sfn /usr/lib/systemd/system/graphical.target "$target/etc/systemd/system/default.target"
elif [ "$offline" -eq 0 ] && [ -f "$media/setup/netinstall" ] && [ -f "$media/setup/alpm-bootstrap.tar.zst" ]; then
    stage "PACKAGES"
    printf 'QUARTZ_STAGE SYNC\n'
    QUARTZ_PROGRESS=1 "$chroot_bin" "$target" /usr/bin/axon sync ||
        printf 'QUARTZ_WARN repository sync failed\n'
    if [ -s "$media/setup/desktop-packages.txt" ]; then
        d_total=$(grep -c . "$media/setup/desktop-packages.txt" || :)
        d_idx=0
        while IFS= read -r d_pkg; do
            [ -n "$d_pkg" ] || continue
            d_idx=$((d_idx + 1))
            printf 'QUARTZ_STAGE INSTALL %s/%s %s\n' "$d_idx" "$d_total" "$d_pkg"
            QUARTZ_PROGRESS=1 "$chroot_bin" "$target" /usr/bin/axon install "$d_pkg" --profile desktop ||
                printf 'QUARTZ_WARN desktop %s failed\n' "$d_pkg"
        done <"$media/setup/desktop-packages.txt"
        "$chroot_bin" "$target" /bin/sh -eu <<'GNOME_PREP' || printf 'QUARTZ_WARN gnome finalize warning\n'
prof=/var/lib/quartz/store/profiles/desktop/overlay
schemas=/usr/share/glib-2.0/schemas
if [ -d "$prof/usr" ]; then
    cp /usr/lib/os-release "$prof/usr/lib/os-release" 2>/dev/null || true
    mkdir -p "$prof$schemas" "$prof/etc/gdm" "$prof/usr/share/polkit-1/rules.d" /etc/systemd/system/user@.service.d
    printf "[org.gnome.login-screen]\nlogo='/usr/share/pixmaps/quartz-logo.svg'\n\n[org.gnome.mutter]\noverlay-key=''\n\n[org.gnome.desktop.interface]\nenable-hot-corners=false\ncolor-scheme='prefer-dark'\n\n[org.gnome.desktop.wm.preferences]\nbutton-layout=':minimize,maximize,close'\n\n[org.gnome.shell.keybindings]\ntoggle-overview=@as []\ntoggle-application-view=@as []\n" >"$prof$schemas/99_quartz.gschema.override"
    printf "[daemon]\nWaylandEnable=true\n" >"$prof/etc/gdm/custom.conf"
    if [ -f "$prof/usr/lib/polkit-1/polkit-agent-helper-1" ]; then
        chmod 4755 "$prof/usr/lib/polkit-1/polkit-agent-helper-1"
    fi
    cat >"$prof/usr/share/polkit-1/rules.d/49-quartz-admin.rules" <<'POLKIT'
polkit.addAdminRule(function(action, subject) {
    return ["unix-group:wheel", "unix-user:0"];
});
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.policykit.exec" && subject.local && subject.active) {
        var prog = action.lookup("program");
        if (prog == "/usr/bin/quartz" || prog == "/usr/libexec/quartz-cpu-tune.sh" || prog == "/bin/sh" || prog == "/usr/bin/sh") {
            return polkit.Result.AUTH_ADMIN_KEEP;
        }
    }
});
POLKIT
    printf "[Service]\nEnvironment=XDG_RUNTIME_DIR=/run/user/%%i\n" >/etc/systemd/system/user@.service.d/50-quartz-runtime-dir.conf
    mkdir -p "$prof/usr/lib/environment.d"
    printf 'GLYCIN_DISABLE_SANDBOX=i-know-the-risks\n' >"$prof/usr/lib/environment.d/90-glycin.conf"
    grep -q GLYCIN_DISABLE_SANDBOX /etc/environment 2>/dev/null || \
        printf 'GLYCIN_DISABLE_SANDBOX=i-know-the-risks\n' >>/etc/environment
    ln -sfn /usr/lib/systemd/system/graphical.target /etc/systemd/system/default.target
    LD_LIBRARY_PATH="$prof/usr/lib:/usr/lib" "$prof/usr/bin/glib-compile-schemas" "$prof$schemas" || \
        glib-compile-schemas "$prof$schemas" || \
        printf 'QUARTZ_WARN glib-compile-schemas failed\n'
    [ -s "$prof$schemas/gschemas.compiled" ] || printf 'QUARTZ_WARN missing gschemas.compiled\n'
    if [ -x "$prof/usr/bin/gdk-pixbuf-query-loaders" ] && [ -d "$prof/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders" ]; then
        LD_LIBRARY_PATH="$prof/usr/lib:/usr/lib" \
        GDK_PIXBUF_MODULEDIR="$prof/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders" \
        "$prof/usr/bin/gdk-pixbuf-query-loaders" >"$prof/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache" 2>/dev/null || true
    fi
    for theme in "$prof"/usr/share/icons/*; do
        if [ -f "$theme/index.theme" ]; then
            LD_LIBRARY_PATH="$prof/usr/lib:/usr/lib" \
            GDK_PIXBUF_MODULE_FILE="$prof/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache" \
            "$prof/usr/bin/gtk4-update-icon-cache" -f "$theme" 2>/dev/null || \
                gtk-update-icon-cache -f "$theme" 2>/dev/null || true
        fi
    done
    if [ -f "$prof/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache" ]; then
        sed -i "s|$prof||g" "$prof/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache" 2>/dev/null || true
    fi
fi
GNOME_PREP
    fi
fi

if [ "$offline" -eq 0 ] && [ -n "$pkg_list" ] && [ -s "$pkg_list" ]; then
    stage "PACKAGES"
    total=$(grep -c . "$pkg_list" || :)
    index=0
    printf 'QUARTZ_STAGE SYNC\n'
    QUARTZ_PROGRESS=1 "$chroot_bin" "$target" /usr/bin/axon sync ||
        printf 'QUARTZ_WARN repository sync failed\n'
    while IFS="$(printf '\t')" read -r profile package; do
        [ -n "$package" ] || continue
        index=$((index + 1))
        printf 'QUARTZ_STAGE INSTALL %s/%s %s\n' "$index" "$total" "$package"
        QUARTZ_PROGRESS=1 "$chroot_bin" "$target" /usr/bin/axon install "$package" --profile "$profile" ||
            printf 'QUARTZ_WARN %s failed\n' "$package"
    done <"$pkg_list"
fi

stage "BOOTLOADER"
[ -s "$media/boot/kernel-name" ] || fail "Boot kernel metadata is missing from the installation medium."
kernel=$(cat "$media/boot/kernel-name")
[ -n "$kernel" ] && [ -f "$media/boot/vmlinuz" ] || fail "Kernel image is missing from the installation medium."
cp "$media/boot/vmlinuz" "$target/boot/$kernel"
if [ -f "$media/boot/kernel-config" ]; then
    cp "$media/boot/kernel-config" "$target/boot/config-${kernel#vmlinuz-}"
fi

root_flags=
boot_prefix=
fs_mod=ext2
case "$root_fs" in
    btrfs)
        fs_mod=btrfs
        if [ "$enable_timeshift" -eq 1 ]; then
            root_flags="rootflags=subvol=@ "
            boot_prefix="/@"
        fi
        ;;
    xfs)
        fs_mod=xfs
        ;;
esac

gpu_mode=opensource
if [ -r /run/quartz-gpu-mode ]; then
    gpu_mode=$(cat /run/quartz-gpu-mode 2>/dev/null || printf 'opensource')
fi
has_nvidia_gpu=0
for vfile in /sys/bus/pci/devices/*/vendor; do
    [ -r "$vfile" ] || continue
    if [ "$(cat "$vfile" 2>/dev/null || :)" = "0x10de" ]; then
        has_nvidia_gpu=1
        break
    fi
done
has_nvidia_ko=0
if find "$target/usr/lib/modules" -name 'nvidia.ko*' 2>/dev/null | grep -q .; then
    has_nvidia_ko=1
fi
mkdir -p "$target/etc/modprobe.d" "$target/var/lib/quartz"
if [ "$gpu_mode" = nvidia ] && [ "$has_nvidia_gpu" = 1 ] && [ "$has_nvidia_ko" = 1 ]; then
    printf 'blacklist nouveau\noptions nvidia_drm modeset=1\n' >"$target/etc/modprobe.d/quartz-nvidia.conf"
    gpu_kargs="nvidia-drm.modeset=1 modprobe.blacklist=nouveau"
    if [ -f "$media/setup/netinstall" ] && [ -x "$target/usr/bin/pacman" ]; then
        "$chroot_bin" "$target" /usr/bin/pacman -Sy --noconfirm --needed nvidia-utils cuda >/dev/null 2>&1 ||
            printf '1\n' >"$target/var/lib/quartz/nvidia-compute-pending"
    else
        printf '1\n' >"$target/var/lib/quartz/nvidia-compute-pending"
    fi
else
    printf 'blacklist nvidia\nblacklist nvidia_drm\nblacklist nvidia_modeset\nblacklist nvidia_uvm\n' >"$target/etc/modprobe.d/quartz-nvidia.conf"
    gpu_kargs="modprobe.blacklist=nvidia,nvidia_drm,nvidia_modeset,nvidia_uvm"
    rm -f "$target/var/lib/quartz/nvidia-compute-pending"
fi

# Enable os-prober for future grub-mkconfig runs on the installed system.
if [ -f "$target/etc/default/grub" ]; then
    sed -i 's/^#\?GRUB_DISABLE_OS_PROBER=.*/GRUB_DISABLE_OS_PROBER=false/' "$target/etc/default/grub"
    grep -q '^GRUB_DISABLE_OS_PROBER=' "$target/etc/default/grub" ||
        printf 'GRUB_DISABLE_OS_PROBER=false\n' >>"$target/etc/default/grub"
fi

# Probe other installed operating systems (Windows / other Linux distros) for GRUB.
os_prober_entries=""
probed_windows=0
prober_cmd=""
if [ -x "$target/usr/bin/os-prober" ]; then
    prober_cmd="$chroot_bin $target /usr/bin/os-prober"
elif command -v os-prober >/dev/null 2>&1; then
    prober_cmd="os-prober"
fi
if [ -n "$prober_cmd" ]; then
    while IFS=: read -r os_dev os_label os_short os_type; do
        [ -n "$os_dev" ] || continue
        safe_label=$(printf '%s' "${os_label:-$os_short}" | tr -dc '[:alnum:] ._()/-')
        [ -n "$safe_label" ] || safe_label="Other OS"
        case "$os_type" in
            efi)
                os_part=${os_dev%%@*}
                os_efi=${os_dev#*@}
                os_uuid=$(/sbin/blkid -c /dev/null -s UUID -o value "$os_part" 2>/dev/null || :)
                if [ -n "$os_uuid" ] && [ -n "$os_efi" ] && [ "$os_efi" != "$os_dev" ]; then
                    os_prober_entries="${os_prober_entries}menuentry '$safe_label' {
    insmod fat
    insmod chain
    search --no-floppy --fs-uuid --set=root $os_uuid
    chainloader $os_efi
}
"
                    case "$os_efi" in
                        *[Mm]icrosoft*) probed_windows=1 ;;
                    esac
                fi
                ;;
            linux)
                [ "$os_dev" != "$system" ] || continue
                os_uuid=$(/sbin/blkid -c /dev/null -s UUID -o value "$os_dev" 2>/dev/null || :)
                if [ -n "$os_uuid" ]; then
                    if command -v linux-boot-prober >/dev/null 2>&1; then
                        lb_line=$(linux-boot-prober "$os_dev" 2>/dev/null | head -n 1 || :)
                        if [ -n "$lb_line" ]; then
                            lb_title=$(printf '%s' "$lb_line" | cut -d: -f3 | tr -dc '[:alnum:] ._()/-')
                            lb_kernel=$(printf '%s' "$lb_line" | cut -d: -f4)
                            lb_initrd=$(printf '%s' "$lb_line" | cut -d: -f5)
                            lb_params=$(printf '%s' "$lb_line" | cut -d: -f6-)
                            os_prober_entries="${os_prober_entries}menuentry '${lb_title:-$safe_label}' {
    search --no-floppy --fs-uuid --set=root $os_uuid
    linux $lb_kernel $lb_params
"
                            [ -n "$lb_initrd" ] && os_prober_entries="${os_prober_entries}    initrd $lb_initrd
"
                            os_prober_entries="${os_prober_entries}}
"
                        fi
                    fi
                fi
                ;;
        esac
    done <<EOF
$($prober_cmd 2>/dev/null || :)
EOF
fi
if [ "$probed_windows" -eq 0 ]; then
    esp_probe_dir=$(mktemp -d)
    if mount -o ro "$esp" "$esp_probe_dir" 2>/dev/null; then
        if [ -f "$esp_probe_dir/EFI/Microsoft/Boot/bootmgfw.efi" ]; then
            esp_uuid=$(/sbin/blkid -c /dev/null -s UUID -o value "$esp" 2>/dev/null || :)
            if [ -n "$esp_uuid" ]; then
                os_prober_entries="${os_prober_entries}menuentry 'Windows Boot Manager' {
    insmod fat
    insmod chain
    search --no-floppy --fs-uuid --set=root $esp_uuid
    chainloader /EFI/Microsoft/Boot/bootmgfw.efi
}
"
            fi
        fi
        umount "$esp_probe_dir" 2>/dev/null || :
    fi
    rmdir "$esp_probe_dir" 2>/dev/null || :
fi
grub_timeout=2
[ -n "$os_prober_entries" ] && grub_timeout=5

grub_initrd_line=
grub_root_arg="root=PARTUUID=$root_partuuid"
if [ "$encrypt_disk" -eq 1 ] && [ -n "$luks_uuid" ]; then
    printf 'cryptroot UUID=%s none luks,discard\n' "$luks_uuid" >"$target/etc/crypttab"
    grub_root_arg="cryptdevice=UUID=$luks_uuid:cryptroot root=/dev/mapper/cryptroot"
    if [ -x "$target/usr/bin/mkinitcpio" ] && [ -d "$target/usr/lib/modules/$kernel" ]; then
        if [ -f "$target/etc/mkinitcpio.conf" ]; then
            sed -i 's/^HOOKS=.*/HOOKS=(base udev autodetect microcode modconf kms keyboard keymap consolefont block encrypt filesystems fsck)/' "$target/etc/mkinitcpio.conf"
        fi
        "$chroot_bin" "$target" /usr/bin/mkinitcpio -k "$kernel" -g /boot/initramfs-quartz.img >/dev/null 2>&1 || :
        [ -f "$target/boot/initramfs-quartz.img" ] && grub_initrd_line="    initrd ${boot_prefix}/boot/initramfs-quartz.img"
    fi
fi

grub_cfg_body=$(cat <<GRUB
if [ "\$grub_platform" != "efi" ]; then
    insmod part_gpt
    insmod $fs_mod
    insmod ls
    insmod cat
    insmod echo
    insmod reboot
    insmod halt
fi
search --no-floppy --fs-uuid --set=root $root_uuid
set timeout=$grub_timeout
menuentry 'Quartz' {
    linux ${boot_prefix}/boot/$kernel $grub_root_arg ${root_flags}${gpu_kargs} rootwait rw
${grub_initrd_line}
}
if [ -n "$root_flags" ]; then
    menuentry 'Quartz (Rollback - Last Known Good)' {
        linux /@snapshots/last-good/boot/$kernel $grub_root_arg rootflags=subvol=@snapshots/last-good rootwait rw
${grub_initrd_line}
    }
fi
menuentry 'Quartz (Recovery - Multi-User)' {
    linux ${boot_prefix}/boot/$kernel $grub_root_arg ${root_flags}rootwait rw systemd.unit=multi-user.target
${grub_initrd_line}
}
${os_prober_entries}if [ "\$grub_platform" = "efi" ]; then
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
)

if [ -d /sys/firmware/efi ]; then
    [ -f "$media/boot/installed.efi" ] || fail "EFI bootloader image is missing from the installation medium."
    use_shim=0
    [ -f "$media/boot/efi/shimx64.efi" ] && [ -f "$media/boot/efi/mmx64.efi" ] && use_shim=1
    for rel in "EFI/QUARTZ:grubx64.efi" "EFI/BOOT:BOOTX64.EFI"; do
        dir_part=${rel%%:*}
        file_part=${rel#*:}
        efi_dir="$target/boot/efi/$dir_part"
        if [ "$dir_part" = "EFI/BOOT" ] && [ -n "$root_part" ] && [ -e "$efi_dir/$file_part" ]; then
            continue
        fi
        mkdir -p "$efi_dir"
        if [ "$use_shim" -eq 1 ]; then
            if [ "$dir_part" = "EFI/BOOT" ]; then
                cp "$media/boot/efi/shimx64.efi" "$efi_dir/$file_part"
                cp "$media/boot/installed.efi" "$efi_dir/grubx64.efi"
            else
                cp "$media/boot/efi/shimx64.efi" "$efi_dir/shimx64.efi"
                cp "$media/boot/installed.efi" "$efi_dir/$file_part"
            fi
            cp "$media/boot/efi/mmx64.efi" "$efi_dir/mmx64.efi"
            [ -f "$media/boot/efi/MOK.cer" ] && cp "$media/boot/efi/MOK.cer" "$efi_dir/MOK.cer"
        else
            cp "$media/boot/installed.efi" "$efi_dir/$file_part"
        fi
        if [ -d "$media/boot/grub/x86_64-efi" ]; then
            mkdir -p "$efi_dir/x86_64-efi"
            cp -f "$media/boot/grub/x86_64-efi/"*.mod "$efi_dir/x86_64-efi/" 2>/dev/null || :
            cp -f "$media/boot/grub/x86_64-efi/moddep.lst" "$efi_dir/x86_64-efi/" 2>/dev/null || :
        fi
        printf '%s\n' "$grub_cfg_body" >"$efi_dir/grub.cfg"
    done
    test -s "$target/boot/efi/EFI/BOOT/BOOTX64.EFI" || fail "EFI fallback BOOTX64.EFI was not installed."
    test -s "$target/boot/efi/EFI/QUARTZ/grubx64.efi" || fail "EFI Quartz grubx64.efi was not installed."
    if command -v python3 >/dev/null 2>&1 && [ -d /sys/firmware/efi/efivars ]; then
        esp_partuuid=$(/sbin/blkid -c /dev/null -s PARTUUID -o value "$esp" 2>/dev/null || :)
        if [ -n "$esp_partuuid" ]; then
            python3 - "$esp" "$esp_partuuid" <<'UEFI_BOOT' || :
import fcntl, os, pathlib, struct, sys

esp_dev, partuuid = sys.argv[1], sys.argv[2]
efivars = pathlib.Path("/sys/firmware/efi/efivars")
guid_global = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
esp_name = os.path.basename(esp_dev)
part_num = int(pathlib.Path(f"/sys/class/block/{esp_name}/partition").read_text().strip())
part_start = int(pathlib.Path(f"/sys/class/block/{esp_name}/start").read_text().strip())
part_size = int(pathlib.Path(f"/sys/class/block/{esp_name}/size").read_text().strip())
p = partuuid.split("-")
part_guid = struct.pack("<IHH", int(p[0], 16), int(p[1], 16), int(p[2], 16)) + bytes.fromhex(p[3] + p[4])
desc = "Quartz".encode("utf-16-le") + b"\x00\x00"
efi_boot_loader = "\\EFI\\QUARTZ\\shimx64.efi" if os.path.exists("$target/boot/efi/EFI/QUARTZ/shimx64.efi") else "\\EFI\\QUARTZ\\grubx64.efi"
fpath = efi_boot_loader.encode("utf-16-le") + b"\x00\x00"
dp = (
    struct.pack("<BBHIQQ", 0x04, 0x01, 42, part_num, part_start, part_size) + part_guid + b"\x02\x02"
    + struct.pack("<BBH", 0x04, 0x04, 4 + len(fpath)) + fpath
    + b"\x7f\xff\x04\x00"
)
opt = struct.pack("<IH", 1, len(dp)) + desc + dp
used, slot = set(), None
for f in efivars.iterdir():
    name = f.name
    if name.startswith("Boot") and name.endswith(f"-{guid_global}") and len(name) == 8 + 1 + len(guid_global):
        try:
            num = int(name[4:8], 16)
            used.add(num)
            data = f.read_bytes()
            if slot is None and len(data) >= 10 + len(desc) and data[10:10 + len(desc)] == desc:
                slot = num
        except Exception:
            pass
if slot is None:
    slot = next(i for i in range(0x10000) if i not in used)

def write_efivar(var_name, payload):
    path = efivars / f"{var_name}-{guid_global}"
    if path.exists():
        fd = os.open(path, os.O_RDONLY)
        try:
            flags = struct.unpack("i", fcntl.ioctl(fd, 0x80086601, b"\x00\x00\x00\x00"))[0]
            if flags & 0x10:
                fcntl.ioctl(fd, 0x40086602, struct.pack("i", flags & ~0x10))
        except Exception:
            pass
        finally:
            os.close(fd)
    path.write_bytes(b"\x07\x00\x00\x00" + payload)

write_efivar(f"Boot{slot:04X}", opt)
order_path = efivars / f"BootOrder-{guid_global}"
existing = order_path.read_bytes()[4:] if order_path.exists() else b""
entries = [struct.unpack("<H", existing[i:i+2])[0] for i in range(0, len(existing) - 1, 2)]
new_order = [slot] + [e for e in entries if e != slot]
write_efivar("BootOrder", b"".join(struct.pack("<H", e) for e in new_order))
UEFI_BOOT
        fi
        # efibootmgr is the authoritative, portable priority mechanism.
        if command -v efibootmgr >/dev/null 2>&1; then
            efibootmgr -c -d "$target_disk" -p 1 -L Quartz -l '\EFI\QUARTZ\grubx64.efi' >/dev/null 2>&1 ||
                efibootmgr -c -d "$target_disk" -p 1 -L Quartz -l '\EFI\BOOT\BOOTX64.EFI' >/dev/null 2>&1 ||
                fail "Could not create a verified Quartz EFI boot entry."
            new_boot=$(efibootmgr 2>/dev/null | awk '/Quartz/{print $1}' | head -n1 | tr -cd '0-9A-Fa-f')
            [ -n "$new_boot" ] || fail "EFI boot entry was created but could not be re-read."
            existing=$(efibootmgr 2>/dev/null | sed -n 's/^BootOrder: //p' | tr -d '[:space:]')
            efibootmgr -o "$new_boot${existing:+,$existing}" >/dev/null 2>&1 ||
                fail "Could not set Quartz as the first EFI boot priority."
        fi
    fi
else
    [ -x "$target/usr/sbin/grub-install" ] ||
        fail "Legacy BIOS boot requires grub-install in the installed system, but it is missing."
    "$chroot_bin" "$target" /usr/sbin/grub-install --target=i386-pc --recheck "$target_disk" ||
        fail "Legacy BIOS GRUB installation failed."
    mkdir -p "$target/boot/grub"
    printf '%s\n' "$grub_cfg_body" >"$target/boot/grub/grub.cfg"
fi
sync
if [ "$root_fs" = "btrfs" ] && [ "$enable_timeshift" -eq 1 ]; then
    /sbin/btrfs property set "$target" ro true 2>/dev/null || :
fi

stage "DONE"
