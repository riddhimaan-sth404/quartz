#!/bin/sh
set -eu
export PATH=/bin:/sbin
mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
mount -t proc proc /proc
mount -t sysfs sysfs /sys
if [ -d /sys/firmware/efi/efivars ]; then
    mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null || :
fi
mount -t tmpfs tmpfs /run
mkdir -p /run/media /run/target /tmp
chmod 1777 /tmp
# The compositor allocates shared memory for keyboard keymaps.
mkdir -p /dev/shm /dev/pts
mount -t tmpfs -o mode=1777 tmpfs /dev/shm 2>/dev/null || :
mount -t devpts -o gid=5,mode=620 devpts /dev/pts 2>/dev/null || :
# Tools expect a machine id even without a session bus.
[ -s /etc/machine-id ] || printf '%s\n' "$(cat /sys/class/dmi/id/product_uuid 2>/dev/null || date +%s)" >/etc/machine-id 2>/dev/null || :

# Persist the chosen GPU driver mode from the boot menu and load NVIDIA modules only when an NVIDIA GPU is present.
gpu_mode=opensource
for arg in $(cat /proc/cmdline 2>/dev/null || :); do
    case "$arg" in
        quartz.gpu=nvidia) gpu_mode=nvidia ;;
        quartz.gpu=opensource) gpu_mode=opensource ;;
    esac
done
has_nvidia_gpu=0
for vfile in /sys/bus/pci/devices/*/vendor; do
    [ -r "$vfile" ] || continue
    if [ "$(cat "$vfile" 2>/dev/null || :)" = "0x10de" ]; then
        has_nvidia_gpu=1
        break
    fi
done
if [ "$gpu_mode" = nvidia ] && [ "$has_nvidia_gpu" != 1 ]; then
    printf '1\n' >/run/quartz-nvidia-missing
    gpu_mode=opensource
fi
printf '%s\n' "$gpu_mode" >/run/quartz-gpu-mode
if [ "$gpu_mode" = nvidia ] && [ -x /sbin/modprobe ]; then
    /sbin/modprobe nvidia 2>/dev/null || :
    /sbin/modprobe nvidia_modeset 2>/dev/null || :
    /sbin/modprobe nvidia_drm modeset=1 2>/dev/null || :
    /sbin/modprobe nvidia_uvm 2>/dev/null || :
fi

# Tag input and DRM devices before the graphical session starts.
if [ -x /usr/lib/systemd/systemd-udevd ]; then
    mkdir -p /run/udev
    /usr/lib/systemd/systemd-udevd --daemon >/dev/null 2>&1 || :
    /usr/bin/udevadm trigger --action=add >/dev/null 2>&1 || :
    /usr/bin/udevadm settle --timeout=10 >/dev/null 2>&1 || :
fi

attempt=0
device=""
while [ "$attempt" -lt 20 ]; do
    cand=$(/sbin/blkid -c /dev/null -L QUARTZ_ISO 2>/dev/null || :)
    if [ -n "$cand" ] && { mount -t iso9660 -o ro "$cand" /run/media 2>/dev/null || mount -o ro "$cand" /run/media 2>/dev/null; }; then
        device=$cand
        break
    fi
    for cand in /dev/sr* /dev/sd* /dev/nvme*n*p* /dev/vd* /dev/mmcblk*p*; do
        [ -b "$cand" ] || continue
        if mount -o ro "$cand" /run/media 2>/dev/null; then
            if [ -f /run/media/quartz.tar.zst ]; then
                device=$cand
                break 2
            fi
            umount /run/media 2>/dev/null || :
        fi
    done
    attempt=$((attempt + 1))
    sleep 1
done
if [ ! -f /run/media/quartz.tar.zst ]; then
    printf 'Installation media unavailable. Power off and check the boot device.\n'
else
    export QUARTZ_MEDIA_DEVICE="$device"
    export TERM=linux
    echo 0 > /proc/sys/kernel/printk 2>/dev/null || :
    if [ -f /run/media/setup/netinstall ]; then
        ip link set lo up 2>/dev/null || :
        for iface in /sys/class/net/*; do
            name=${iface##*/}
            case "$name" in
                lo) continue ;;
                *)
                    ip link set "$name" up 2>/dev/null || :
                    udhcpc -t 3 -T 2 -n -q -i "$name" -s /etc/udhcpc.script 2>/dev/null && break || :
                    ;;
            esac
        done
    fi
    if [ -x /usr/bin/quartz-live-session ]; then
        setsid cttyhack /usr/bin/quartz-live-session ||
            printf '\nThe installer session failed. Review the console output.\n'
    else
        printf 'The live installer session is missing from this image.\n'
    fi
fi
printf '\nPress Enter to power off.\n'
read -r _ || :
poweroff -f
while :; do sleep 3600; done
