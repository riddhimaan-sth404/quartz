#!/usr/bin/env bash
# Stream only the installed guest filesystem. The input must be trusted and offline.
set -euo pipefail
root=$(realpath -e "${1:?Missing assembled LFS root}")
[[ $EUID == 0 && ! $root -ef / && ! "$root/usr" -ef /usr &&
   -f $root/usr/share/quartz/platform.sha256 && -s $root/etc/lfs-release &&
   -x $root/usr/lib/systemd/systemd ]] || { echo "Invalid offline LFS root" >&2; exit 1; }
chroot "$root" /bin/sh -ec '
    . /etc/os-release
    test "$ID" = quartz
    cd /
    sha256sum --quiet -c /usr/share/quartz/platform.sha256
' >&2
kernel_excludes=()
store_excludes=()
for arg in "${@:2}"; do
    case "$arg" in
        --omit-kernel)
            kernel_excludes=(
                '--exclude=./boot/vmlinuz-*' '--exclude=./boot/config-*'
                '--exclude=./boot/System.map-*' '--exclude=./boot/initramfs-*.img'
                '--exclude=./usr/lib/modules/*/build' '--exclude=./usr/lib/modules/*/source'
                '--exclude=./lib/modules/*/build' '--exclude=./lib/modules/*/source'
            )
            ;;
        --omit-store)
            store_excludes=(
                '--exclude=./var/lib/quartz/store/blobs/*'
                '--exclude=./var/lib/quartz/store/packages/*'
                '--exclude=./var/lib/quartz/store/profiles/desktop/*'
                '--exclude=./var/lib/quartz/store/profiles/desktop.json'
                '--exclude=./var/lib/quartz/store/generations/*'
            )
            ;;
        *)
            echo "Unknown export-rootfs option: $arg" >&2
            exit 1
            ;;
    esac
done
owner_flags=(--numeric-owner)
if [ "$(id -u)" -ne 0 ]; then
    owner_flags=(--owner=0 --group=0)
fi
exec tar -C "$root" --one-file-system "${owner_flags[@]}" --xattrs --acls \
    "${kernel_excludes[@]}" "${store_excludes[@]}" \
    --exclude=./sources --exclude=./quartz-build --exclude=./tools --exclude='./dev/*' \
    --exclude='./proc/*' --exclude='./sys/*' --exclude='./run/*' --exclude='./tmp/*' \
    --exclude='./var/tmp/*' --exclude='./var/cache/pacman/pkg/*' \
    --exclude='./var/lib/pacman/sync/*' \
    --exclude=./usr/lib/gcc --exclude=./usr/lib/guile \
    --exclude='./usr/lib/libwebkit2gtk-4.1*' --exclude='./usr/lib/libjavascriptcoregtk-4.1*' \
    --exclude='./usr/lib/webkit2gtk-4.1' \
    --exclude='./usr/lib/libnvidia-ngx*' --exclude='./usr/lib/libnvoptix*' \
    --exclude='./usr/lib/libnvidia-rtcore*' --exclude='./usr/lib/libnvcuvid*' \
    --exclude='./usr/lib/libnvidia-opticalflow*' --exclude='./usr/lib/libnvidia-ptxjitcompiler*' \
    --exclude='./usr/share/locale/[a-df-z]*' --exclude='./usr/share/locale/e[a-mo-z]*' \
    --exclude=./etc/machine-id --exclude=./var/lib/dbus/machine-id \
    --exclude=./var/lib/systemd/random-seed -cf - .
