#!/usr/bin/env bash
# Run in a private mount namespace so the exporter sees the original layers.
set -euo pipefail
root=$(realpath -e "${1:?Missing offline image root}")
[[ $EUID == 0 && ! $root -ef / && ! "$root/usr" -ef /usr && -s $root/etc/lfs-release ]]
profile=/var/lib/quartz/store/profiles/desktop/overlay
schemas=/usr/share/glib-2.0/schemas
destination=$schemas
prefix=
if [[ -d $root$profile/usr ]]; then
    # Preserve the base image identity when the package profile supplies /usr.
    install -m644 "$root/usr/lib/os-release" "$root$profile/usr/lib/os-release"
    # The early LFS udev daemon has no downstream tpm2_id builtin. Keep its
    # compatible rule ahead of the desktop profile rule after mounting /usr.
    tpm_rule=/usr/lib/udev/rules.d/60-tpm2-id.rules
    if [[ -f $root$tpm_rule && -f $root$profile$tpm_rule ]]; then
        install -Dm644 "$root$tpm_rule" "$root/etc/udev/rules.d/60-tpm2-id.rules"
    fi
    # Install D-Bus activation aliases without adding services to boot targets.
    units=/usr/lib/systemd/system
    install -d "$root/etc/systemd/system"
    for binding in \
        dbus-org.freedesktop.Avahi.service:avahi-daemon.service \
        dbus-org.freedesktop.home1.service:systemd-homed.service; do
        alias=${binding%%:*}
        service=${binding#*:}
        destination_unit="$root/etc/systemd/system/$alias"
        if [[ -f $root$profile$units/$service && ! -e $destination_unit && ! -L $destination_unit ]]; then
            ln -s "$units/$service" "$destination_unit"
        fi
    done
    cat >"$root$profile$schemas/99_quartz.gschema.override" <<'GSCHEMA'
[org.gnome.login-screen]
logo=''

[org.gnome.mutter]
overlay-key=''

[org.gnome.desktop.interface]
enable-hot-corners=false
color-scheme='prefer-dark'

[org.gnome.desktop.wm.preferences]
button-layout=':minimize,maximize,close'

[org.gnome.shell.keybindings]
toggle-overview=@as []
toggle-application-view=@as []
GSCHEMA
    if [[ -d $root$profile/etc/gdm ]]; then
        cat >"$root$profile/etc/gdm/custom.conf" <<'GDMCONF'
# GDM configuration storage

[daemon]
WaylandEnable=true

[security]

[debug]
GDMCONF
    fi
    if [[ -f $root$profile/usr/lib/polkit-1/polkit-agent-helper-1 ]]; then
        chmod 4755 "$root$profile/usr/lib/polkit-1/polkit-agent-helper-1"
    fi
    install -d "$root$profile/usr/share/polkit-1/rules.d"
    cat >"$root$profile/usr/share/polkit-1/rules.d/49-quartz-admin.rules" <<'POLKIT'
polkit.addAdminRule(function(action, subject) {
    return ["unix-group:wheel", "unix-user:0"];
});

polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.policykit.exec" && subject.local && subject.active) {
        var prog = action.lookup("program");
        if (prog == "/usr/bin/quartz" || prog == "/bin/sh" || prog == "/usr/bin/sh") {
            return polkit.Result.AUTH_ADMIN_KEEP;
        }
    }
});
POLKIT
    # Glycin decodes images in a bubblewrap sandbox. Where bwrap cannot create
    # its namespaces every SVG icon fails to load. The documented opt-out is
    # this exact value; a bare "1" is ignored by glycin.
    install -d "$root$profile/usr/lib/environment.d"
    printf 'GLYCIN_DISABLE_SANDBOX=i-know-the-risks\n' >"$root$profile/usr/lib/environment.d/90-glycin.conf"
    if [[ -f $root/etc/environment ]]; then
        grep -q GLYCIN_DISABLE_SANDBOX "$root/etc/environment" ||
            printf 'GLYCIN_DISABLE_SANDBOX=i-know-the-risks\n' >>"$root/etc/environment"
    else
        printf 'GLYCIN_DISABLE_SANDBOX=i-know-the-risks\n' >"$root/etc/environment"
    fi
    ln -sfn /usr/lib/systemd/system/graphical.target "$root/etc/systemd/system/default.target"
    mount -t overlay overlay -o "lowerdir=$root$profile/usr:$root/usr" "$root/usr"
    destination=$profile$schemas
    prefix=$profile
    # The LFS service manager starts before the desktop PAM modules are mounted.
    # user-runtime-dir@ creates and owns the directory before user@ starts.
    install -d "$root/etc/systemd/system/user@.service.d"
    printf '[Service]\nEnvironment=XDG_RUNTIME_DIR=/run/user/%%i\n' > \
        "$root/etc/systemd/system/user@.service.d/50-quartz-runtime-dir.conf"
fi
if [[ ${2:-} == --gtk-setup ]]; then
    chroot "$root" /usr/bin/python3 -c 'import gi; gi.require_version("Gtk", "4.0"); from gi.repository import Gtk'
fi
if [[ -z $prefix ]]; then
    chroot "$root" /usr/bin/test -f /etc/systemd/system/display-manager.service
else
    chroot "$root" /usr/bin/test -f /usr/lib/systemd/system/gdm.service
fi
chroot "$root" /bin/sh -eu -c '
    prefix=$1
    # Always rebuild: with -n the database is skipped whenever the packaged
    # version file is newer, which silently leaves the system without one.
    XDG_DATA_DIRS="$prefix/usr/share:/usr/share" update-mime-database "$prefix/usr/share/mime"
    test -s "$prefix/usr/share/mime/mime.cache" || {
        echo "MIME database was not generated under $prefix/usr/share/mime" >&2
        exit 1
    }
    update-desktop-database "$prefix/usr/share/applications"
    for theme in "$prefix"/usr/share/icons/*; do
        if test -f "$theme/index.theme"; then gtk-update-icon-cache -f "$theme" || true; fi
    done
    # Inside this chroot /usr is the merged system, so the loader tools may
    # come from the base root rather than the profile. The generated cache is
    # written into the profile so it shadows the base copy at runtime.
    if [ -x /usr/bin/gdk-pixbuf-query-loaders ] && [ -d /usr/lib/gdk-pixbuf-2.0/2.10.0/loaders ]; then
        mkdir -p "$prefix/usr/lib/gdk-pixbuf-2.0/2.10.0"
        GDK_PIXBUF_MODULEDIR=/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders \
        /usr/bin/gdk-pixbuf-query-loaders >"$prefix/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache" 2>/dev/null || true
    else
        echo "WARNING: gdk-pixbuf loaders not found; icons may not render." >&2
    fi
    if test -d "$prefix/usr/lib/gio/modules"; then gio-querymodules "$prefix/usr/lib/gio/modules"; fi
' sh "$prefix"
chroot "$root" /usr/bin/glib-compile-schemas --strict --targetdir="$destination" "$schemas"
chroot "$root" /bin/sh -eu -c '
    test -x /usr/bin/gnome-shell
    test -s "$1/gschemas.compiled"
    schemas=$(GSETTINGS_SCHEMA_DIR="$1" gsettings list-schemas)
    for id in org.gnome.desktop.interface org.gnome.shell org.gnome.login-screen; do
        printf "%s\n" "$schemas" | grep -Fx "$id" >/dev/null
    done
' sh "$destination"
