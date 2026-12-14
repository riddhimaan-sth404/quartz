#!/bin/sh
# Start the Quartz live installer session.
#
# The live environment is a kiosk: a minimal Wayland compositor runs only the
# GTK installer, with no desktop shell. Shift+F10 inside the installer opens a
# terminal for debugging or manual intervention.
set -eu

runtime=/run/quartz-live
mkdir -p "$runtime"
chmod 700 "$runtime"

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export XDG_RUNTIME_DIR="$runtime"
export XDG_DATA_DIRS="${XDG_DATA_DIRS:-/usr/local/share:/usr/share}"
export XDG_CURRENT_DESKTOP=Quartz
export XDG_SESSION_TYPE=wayland
export GDK_BACKEND=wayland
export GDK_SCALE="${GDK_SCALE:-1}"
export GDK_DPI_SCALE="${GDK_DPI_SCALE:-1}"
# Single source of truth for both the compositor's hardware cursor plane and GTK4.
export XCURSOR_THEME="${XCURSOR_THEME:-QuartzCursor}"
export XCURSOR_SIZE="${XCURSOR_SIZE:-22}"
# Keep hardware cursor acceleration on bare metal; only bypass the VirtualBox
# vmsvga hardware cursor plane, which rescales the guest's 16px cursor on the host.
if [ -z "${WLR_NO_HARDWARE_CURSORS+x}" ]; then
    dmi_vendor=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null || :)
    dmi_product=$(cat /sys/class/dmi/id/product_name 2>/dev/null || :)
    case "$dmi_vendor $dmi_product" in
        *VirtualBox*|*innotek*|*Oracle*)
            export WLR_NO_HARDWARE_CURSORS=1
            ;;
    esac
fi
# No logind runs in the live initramfs. Start a private seatd instance because
# some distro-built libseat packages do not ship the builtin backend.
export LIBSEAT_BACKEND="${LIBSEAT_BACKEND:-seatd}"
# Allow Mesa's software renderer; machines with a working GPU still use it.
export WLR_RENDERER_ALLOW_SOFTWARE="${WLR_RENDERER_ALLOW_SOFTWARE:-1}"
export LANG="${LANG:-C.UTF-8}"
export LC_ALL="${LC_ALL:-C.UTF-8}"
export HOME="${HOME:-/root}"
export QUARTZ_MEDIA="${QUARTZ_MEDIA:-/run/media}"
# Fontconfig needs somewhere to write its cache in the read-only-ish initramfs.
mkdir -p "$HOME" /var/cache/fontconfig

installer=/usr/libexec/quartz-installer.py
if [ ! -f "$installer" ]; then
    installer=$(dirname "$0")/quartz-installer.py
fi
if [ ! -f "$installer" ]; then
    installer=$(dirname "$0")/../libexec/quartz-installer.py
fi
[ -f "$installer" ] || { printf 'The GTK installer was not found.\n' >&2; exit 1; }

terminal=
for candidate in foot kgx gnome-terminal xterm; do
    if command -v "$candidate" >/dev/null 2>&1; then
        terminal=$candidate
        break
    fi
done
if [ -n "$terminal" ]; then
    export QUARTZ_TERMINAL="$terminal"
else
    printf 'No terminal emulator found; the debug terminal will be unavailable.\n' >&2
fi

egl_available() {
    # Probes the same EGL/GBM path wlroots uses; machines without 3D (some
    # VMs) fail here and must use the CPU renderer instead.
    /usr/bin/python3 - <<'PY'
import ctypes
import glob
import os
import sys

try:
    gbm = ctypes.CDLL("libgbm.so.1", use_errno=True)
    egl = ctypes.CDLL("libEGL.so.1", use_errno=True)
except OSError:
    sys.exit(1)
gbm.gbm_create_device.restype = ctypes.c_void_p
gbm.gbm_create_device.argtypes = [ctypes.c_int]
egl.eglGetDisplay.restype = ctypes.c_void_p
egl.eglGetDisplay.argtypes = [ctypes.c_void_p]
egl.eglInitialize.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)]
nodes = sorted(glob.glob("/dev/dri/renderD*")) or sorted(glob.glob("/dev/dri/card*"))
if not nodes:
    sys.exit(1)
fd = os.open(nodes[0], os.O_RDWR)
device = gbm.gbm_create_device(fd)
if not device:
    sys.exit(1)
display = egl.eglGetDisplay(device)
major, minor = ctypes.c_int(), ctypes.c_int()
if not display or not egl.eglInitialize(display, ctypes.byref(major), ctypes.byref(minor)):
    sys.exit(1)
PY
}

if command -v cage >/dev/null 2>&1; then
    if ! egl_available; then
        printf 'No usable EGL device, using the software renderer.\n'
        export WLR_RENDERER=pixman
    fi
    if command -v seatd-launch >/dev/null 2>&1; then
        exec seatd-launch -- cage -- /usr/bin/python3 "$installer"
    fi
    exec cage -- /usr/bin/python3 "$installer"
fi

if command -v sway >/dev/null 2>&1; then
    # Shift+F10 is bound by the window manager in this fallback path.
    config=$runtime/sway.conf
    {
        printf 'output * bg #0B0F19 solid_color\n'
        printf 'seat * xcursor_theme %s %s\n' "$XCURSOR_THEME" "$XCURSOR_SIZE"
        printf 'default_border none\n'
        printf 'hide_edge_borders both\n'
        [ -n "$terminal" ] && printf 'bindsym Shift+F10 exec %s\n' "$terminal"
        printf 'exec /usr/bin/python3 %s\n' "$installer"
    } >"$config"
    exec sway --unsupported-gpu -c "$config"
fi

printf 'No kiosk compositor (cage) was found in the live environment.\n' >&2
exit 1
