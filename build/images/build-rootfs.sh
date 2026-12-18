#!/usr/bin/env bash
# Install the Quartz platform into a trusted Arch-based systemd rootfs.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
root=$(realpath -e "${1:?Usage: build-rootfs.sh <quartz-arch-root>}")
[[ $(uname -sm) == 'Linux x86_64' && ! $root -ef / && ! "$root/usr" -ef /usr &&
   ( -f $root/etc/arch-release || -f $root/etc/os-release ) && -x $root/usr/lib/systemd/systemd &&
   -x $root/usr/bin/bash && -f $root/etc/passwd ]] || {
    echo "Expected an x86_64 Arch/systemd root." >&2; exit 1;
}
cd "$repo"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
target=$(realpath -m "${CARGO_TARGET_DIR:-$HOME/.cache/quartz-target}")
cargo build --target x86_64-unknown-linux-gnu --target-dir "$target" --release --locked \
    -p quartz-cli -p quartzd -p quartz-privileged-helpers -p quartz-policy
bins="$target/x86_64-unknown-linux-gnu/release"
install -Dm755 "$bins/quartz" "$stage/usr/bin/quartz"
ln -sf quartz "$stage/usr/bin/axon"
install -Dm755 "$bins/quartzd" "$stage/usr/bin/quartzd"
install -Dm755 "$bins/quartz-t2-helper" "$stage/usr/libexec/quartz-t2-helper"
install -Dm755 "$bins/quartz-t1-policy" "$stage/usr/libexec/quartz-t1-policy"
install -Dm644 system/service-units/quartzd.service "$stage/usr/lib/systemd/system/quartzd.service"
install -Dm644 system/service-units/quartz-firstboot.service "$stage/usr/lib/systemd/system/quartz-firstboot.service"
install -Dm644 system/service-units/quartz-t1-policy.service "$stage/usr/lib/systemd/system/quartz-t1-policy.service"
install -Dm644 system/service-units/quartz-t2-helper.service "$stage/usr/lib/systemd/system/quartz-t2-helper.service"
install -Dm644 system/service-units/quartz.slice "$stage/usr/lib/systemd/system/quartz.slice"
install -Dm644 system/service-units/quartz-immutable-base.service "$stage/usr/lib/systemd/system/quartz-immutable-base.service"
install -Dm644 system/service-units/quartz-desktop-profile.service "$stage/usr/lib/systemd/system/quartz-desktop-profile.service"
install -Dm644 system/service-units/quartz-desktop-launch.service "$stage/usr/lib/systemd/system/quartz-desktop-launch.service"
install -Dm644 system/service-units/quartz-boot-verify.service "$stage/usr/lib/systemd/system/quartz-boot-verify.service"
install -Dm755 build/installer/quartz-installer.py "$stage/usr/libexec/quartz-installer.py"
install -Dm755 build/installer/quartz-apply-choices.py "$stage/usr/libexec/quartz-apply-choices.py"
install -Dm644 build/installer/org.quartz.Setup.desktop "$stage/etc/xdg/autostart/org.quartz.Setup.desktop"
install -Dm755 build/installer/install-backend.sh "$stage/usr/libexec/quartz-install-backend.sh"
install -Dm755 build/installer/quartz-live-session.sh "$stage/usr/bin/quartz-live-session"
for icon in build/installer/icons/*.svg; do
    install -Dm644 "$icon" "$stage/usr/share/quartz/installer/icons/${icon##*/}"
done
for wallpaper in build/installer/wallpapers/quartz-*.png build/installer/wallpapers/thumb-*.png; do
    [ -f "$wallpaper" ] || continue
    install -Dm644 "$wallpaper" "$stage/usr/share/quartz/installer/wallpapers/${wallpaper##*/}"
    case "$wallpaper" in
        */thumb-*) ;;
        *) install -Dm644 "$wallpaper" "$stage/usr/share/backgrounds/quartz/${wallpaper##*/}" ;;
    esac
done
install -Dm755 desktop/quartz-security-center.py "$stage/usr/bin/quartz-security-center"
install -Dm644 desktop/org.quartz.SecurityCenter.desktop "$stage/usr/share/applications/org.quartz.SecurityCenter.desktop"
install -Dm755 desktop/quartz-cpu-tune.sh "$stage/usr/libexec/quartz-cpu-tune.sh"
install -Dm755 desktop/quartz-nvidia-extras.py "$stage/usr/bin/quartz-nvidia-extras"
install -Dm755 desktop/quartz-install-nvidia-extras.sh "$stage/usr/libexec/quartz-install-nvidia-extras.sh"
install -Dm644 desktop/org.quartz.NvidiaExtras.desktop "$stage/etc/xdg/autostart/org.quartz.NvidiaExtras.desktop"
install -Dm644 desktop/quartz-logo.svg "$stage/usr/share/pixmaps/quartz-logo.svg"
install -Dm644 desktop/quartz-avatar.png "$stage/usr/share/pixmaps/quartz-avatar.png"
install -Dm644 /dev/stdin "$stage/usr/share/glib-2.0/schemas/99_quartz.gschema.override" <<'SCHEMA'
[org.gnome.login-screen]
logo='/usr/share/pixmaps/quartz-logo.svg'
SCHEMA
for ext_file in desktop/gnome-extension/quartz-controls@quartz.os/*; do
    [ -f "$ext_file" ] || continue
    install -Dm644 "$ext_file" "$stage/usr/share/gnome-shell/extensions/quartz-controls@quartz.os/${ext_file##*/}"
done
install -Dm644 build/bootstrap/quartz-base-manifest.json "$stage/usr/share/quartz/build-profile.json"
# Glycin sandboxes image decoding with bubblewrap. Where bwrap cannot create
# its namespaces every SVG icon fails. The documented opt-out is this exact
# value; a bare "1" is ignored by glycin.
install -Dm644 /dev/stdin "$stage/usr/lib/environment.d/90-glycin.conf" <<'ENV'
GLYCIN_DISABLE_SANDBOX=i-know-the-risks
ENV
if [[ -f $stage/etc/environment ]]; then
    grep -q GLYCIN_DISABLE_SANDBOX "$stage/etc/environment" ||
        printf 'GLYCIN_DISABLE_SANDBOX=i-know-the-risks\n' >>"$stage/etc/environment"
else
    printf 'GLYCIN_DISABLE_SANDBOX=i-know-the-risks\n' >"$stage/etc/environment"
fi
mkdir -p "$stage/etc/systemd/system/multi-user.target.wants"
mkdir -p "$stage/etc/systemd/system/sysinit.target.wants"
mkdir -p "$stage/etc/systemd/system/graphical.target.wants"
ln -s /usr/lib/systemd/system/graphical.target "$stage/etc/systemd/system/default.target"
ln -s /usr/lib/systemd/system/quartz-desktop-launch.service "$stage/etc/systemd/system/graphical.target.wants/"
ln -s /usr/lib/systemd/system/quartzd.service "$stage/etc/systemd/system/multi-user.target.wants/"
ln -s /usr/lib/systemd/system/quartz-firstboot.service "$stage/etc/systemd/system/multi-user.target.wants/"
ln -s /usr/lib/systemd/system/quartz-t1-policy.service "$stage/etc/systemd/system/multi-user.target.wants/"
ln -s /usr/lib/systemd/system/quartz-t2-helper.service "$stage/etc/systemd/system/multi-user.target.wants/"
ln -s /usr/lib/systemd/system/quartz.slice "$stage/etc/systemd/system/multi-user.target.wants/"
ln -s /usr/lib/systemd/system/quartz-immutable-base.service "$stage/etc/systemd/system/multi-user.target.wants/"
ln -s /usr/lib/systemd/system/quartz-desktop-profile.service "$stage/etc/systemd/system/sysinit.target.wants/"
(
    cd "$stage"
    find usr -type f ! -name platform.sha256 -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > usr/share/quartz/platform.sha256
)
# Resolve target symlinks inside the guest while preserving target account databases.
priv=()
if (( EUID )); then priv=(sudo); fi
"${priv[@]}" chown root:root "$root"
guest=("${priv[@]}" chroot "$root")
tar -C "$stage" -cf - usr etc | "${guest[@]}" /usr/bin/tar --no-overwrite-dir --no-same-owner -xf - -C /
"${guest[@]}" /bin/bash -eu <<'GUEST'
cd /
rm -f /etc/systemd/system/multi-user.target.wants/quartz-desktop-profile.service /etc/systemd/system/multi-user.target.wants/quartz-phase2.service /usr/lib/systemd/system/quartz-phase2.service /usr/libexec/quartz-phase2
sha256sum --quiet -c /usr/share/quartz/platform.sha256
/usr/bin/quartz status --json
/usr/bin/quartzd --check
/usr/libexec/quartz-t2-helper --check
id quartz-t1 >/dev/null 2>&1 || /usr/sbin/useradd --system --no-create-home --shell /usr/sbin/nologin quartz-t1
install -d -m 0755 /var/lib/quartz
cat >/usr/lib/os-release <<'IDENTITY'
NAME="Quartz"
ID=quartz
ID_LIKE=arch
VERSION_ID="0.1.0-alpha.0"
PRETTY_NAME="Quartz (Arch immutable build)"
IDENTITY
ln -sfn ../usr/lib/os-release /etc/os-release
GUEST

# Compile the desktop caches inside every profile overlay so the installed
# system has working MIME detection and icons. update-mime-database is run
# without -n: with it, the database is skipped whenever the packaged version
# file is newer, leaving the system without any MIME database.
for overlay in "$root"/var/lib/quartz/store/profiles/*/overlay; do
    [[ -d $overlay/usr ]] || continue
    if [[ -d $overlay/usr/share/mime/packages ]]; then
        command -v update-mime-database >/dev/null || {
            echo "update-mime-database is required to finalize the desktop image." >&2; exit 1;
        }
        "${priv[@]}" update-mime-database "$overlay/usr/share/mime"
        [[ -s $overlay/usr/share/mime/mime.cache ]] || {
            echo "MIME database was not generated for $overlay" >&2; exit 1;
        }
    fi
    if [[ -d $overlay/usr/share/applications ]] && command -v update-desktop-database >/dev/null; then
        "${priv[@]}" update-desktop-database "$overlay/usr/share/applications" || true
    fi
    for theme in "$overlay"/usr/share/icons/*; do
        [[ -f $theme/index.theme ]] || continue
        if command -v gtk-update-icon-cache >/dev/null; then
            "${priv[@]}" gtk-update-icon-cache -f "$theme" >/dev/null 2>&1 || true
        fi
    done
    loaders=$overlay/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders
    if [[ -d $loaders ]] && command -v gdk-pixbuf-query-loaders >/dev/null; then
        GDK_PIXBUF_MODULEDIR=$loaders "${priv[@]}" gdk-pixbuf-query-loaders \
            >"$overlay/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache" || true
    fi
done
