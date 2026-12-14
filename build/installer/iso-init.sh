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

# Tag input and DRM devices before the graphical session starts.
if [ -x /usr/lib/systemd/systemd-udevd ]; then
    mkdir -p /run/udev
    /usr/lib/systemd/systemd-udevd --daemon >/dev/null 2>&1 || :
    /usr/bin/udevadm trigger --action=add >/dev/null 2>&1 || :
    /usr/bin/udevadm settle --timeout=10 >/dev/null 2>&1 || :
fi

attempt=0
while [ "$attempt" -lt 20 ]; do
    device=$(/sbin/blkid -c /dev/null -L QUARTZ_ISO 2>/dev/null || :)
    if [ -n "$device" ] && mount -t iso9660 -o ro "$device" /run/media; then
        break
    fi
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
