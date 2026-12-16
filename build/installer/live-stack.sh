# Shared helper for the Quartz ISO build scripts.
#
# populate_live_session_stack assembles the minimal graphical stack for the
# live installer (kiosk compositor, terminal, GTK4/PyGObject, fonts, icons)
# into the installer initramfs. Like busybox, tar and zstd, the stack is taken
# from the build host, which must provide cage, foot, python3-gi and GTK 4.
#
# The caller must have sourced this file from bash and created $initrd.

live_die() {
    printf 'Live installer stack: %s\n' "$*" >&2
    exit 1
}

declare -A live_seen=()
live_queue=()
live_initrd=

live_enqueue_binary() { # absolute host path
    local path=$1
    [[ -x $path ]] || live_die "missing $path on the build host."
    install -Dm755 "$(readlink -f "$path")" "$live_initrd$path"
    live_queue+=("$path")
}

live_enqueue_tree_libs() { # directory inside the initramfs
    local dir=$1 file
    while IFS= read -r file; do
        live_queue+=("${file#"$live_initrd"}")
    done < <(find "$live_initrd$dir" -type f -name '*.so*' 2>/dev/null)
}

live_drain_dependencies() {
    local index=0 elf dep base
    while ((index < ${#live_queue[@]})); do
        elf=${live_queue[$index]}
        index=$((index + 1))
        while IFS= read -r dep; do
            case "$dep" in
                */ld-linux*|*/ld64.so*) continue ;;
            esac
            base=${dep##*/}
            [[ -n ${live_seen[$base]:-} ]] && continue
            live_seen[$base]=1
            install -Dm755 "$(readlink -f "$dep")" "$live_initrd$dep"
            live_queue+=("$dep")
        done < <(LC_ALL=C ldd "$elf" 2>/dev/null |
            awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^\//) { print $i; break } }')
    done
}

live_tree() { # source directory, destination directory inside the initramfs
    local src=$1 dst=$2
    [[ -d $src ]] || live_die "missing $src on the build host."
    mkdir -p "$live_initrd$dst"
    cp -r --preserve=mode,timestamps,links "$src/." "$live_initrd$dst/"
}

live_glob_copy() { # directory, glob, destination directory inside the initramfs
    local dir=$1 pattern=$2 dst=$3 file base
    while IFS= read -r file; do
        base=${file##*/}
        [[ -n ${live_seen[$base]:-} ]] && continue
        live_seen[$base]=1
        install -Dm755 "$file" "$live_initrd$dst/$base"
    done < <(compgen -G "$dir/$pattern" || true)
}

populate_live_session_stack() {
    local initrd=$1
    live_initrd=$(realpath -m "$initrd")
    live_seen=()
    live_queue=()

    mkdir -p "$live_initrd/usr/lib" "$live_initrd/usr/share"

    local binary
    for binary in /usr/bin/python3 /usr/bin/cage /usr/bin/foot /usr/bin/seatd /usr/bin/seatd-launch; do
        live_enqueue_binary "$binary"
    done
    live_drain_dependencies

    local interpreter loader
    interpreter=$(readelf -l "$live_initrd/usr/bin/python3" |
        awk '/interpreter/ { print $NF }' | tr -d '[]')
    [[ -n $interpreter ]] || live_die "cannot determine the ELF interpreter."
    loader=$(readlink -f "$interpreter")
    [[ -f $loader ]] || live_die "missing $interpreter on the build host."
    install -Dm755 "$loader" "$live_initrd$interpreter"

    # Python runtime and PyGObject across Debian and Fedora library layouts.
    local python_version site
    python_version=$(/usr/bin/python3 -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')
    live_tree "/usr/lib/python$python_version" "/usr/lib/python$python_version"
    if [[ -d /usr/lib64/python$python_version ]]; then
        live_tree "/usr/lib64/python$python_version" "/usr/lib64/python$python_version"
    fi
    for site in /usr/lib/python3/dist-packages \
        "/usr/local/lib/python$python_version/dist-packages" \
        "/usr/lib/python$python_version/site-packages" \
        "/usr/lib64/python$python_version/site-packages" \
        "/usr/local/lib64/python$python_version/site-packages"; do
        if [[ -d $site/gi ]]; then
            live_tree "$site/gi" "$site/gi"
        fi
    done
    live_tree /usr/share/glib-2.0 /usr/share/glib-2.0
    local typelibs
    for typelibs in /usr/lib64/girepository-1.0 /usr/lib/girepository-1.0 /usr/lib/x86_64-linux-gnu/girepository-1.0; do
        if [[ -d $typelibs ]]; then
            live_tree "$typelibs" "$typelibs"
        fi
    done

    # udev tags input devices so libinput can find the keyboard and mouse.
    live_enqueue_binary /usr/lib/systemd/systemd-udevd
    live_enqueue_binary /usr/bin/udevadm
    for net_tool in /usr/bin/wpa_supplicant /usr/sbin/wpa_supplicant /usr/bin/iw /usr/sbin/iw; do
        if [[ -x $net_tool ]]; then
            live_enqueue_binary "$net_tool"
        fi
    done
    if [[ -d /usr/lib/udev ]]; then
        live_tree /usr/lib/udev /usr/lib/udev
    fi
    if [[ -f /etc/udev/udev.conf ]]; then
        install -Dm644 /etc/udev/udev.conf "$live_initrd/etc/udev/udev.conf"
    fi
    if [[ -d /usr/share/libinput ]]; then
        live_tree /usr/share/libinput /usr/share/libinput
    fi

    # GIO needs the MIME database; without it gdk-pixbuf cannot recognize
    # any image format and every icon fails to load.
    if [[ -d /usr/share/mime ]]; then
        live_tree /usr/share/mime /usr/share/mime
    fi

    # Fonts, icons, locales, terminfo and keyboard data.
    live_tree /etc/fonts /etc/fonts
    live_tree /usr/share/fonts /usr/share/fonts
    live_tree /usr/share/icons/Adwaita /usr/share/icons/Adwaita
    # Build a dedicated single-size (16px) cursor theme for the live installer
    # so hardware cursor planes (cage/wlroots) and GTK4 share the exact same
    # bitmap size and never jump on window map. Leave the installed OS untouched.
    rm -rf "$live_initrd/usr/share/icons/Adwaita/cursors"
    /usr/bin/python3 - /usr/share/icons/Adwaita/cursors "$live_initrd/usr/share/icons/QuartzCursor" 22 <<'PYCURSOR'
import os, pathlib, struct, sys

src_dir = pathlib.Path(sys.argv[1])
theme_dir = pathlib.Path(sys.argv[2])
dst_dir = theme_dir / "cursors"
target = int(sys.argv[3])
dst_dir.mkdir(parents=True, exist_ok=True)
(theme_dir / "index.theme").write_text(
    "[Icon Theme]\nName=QuartzCursor\nComment=Single-size 16px live installer cursor theme\n",
    encoding="utf-8",
)

def downsample_argb(src: bytes, sw: int, sh: int, dw: int, dh: int) -> bytes:
    out = bytearray(dw * dh * 4)
    for dy in range(dh):
        sy0 = dy * sh / dh
        sy1 = (dy + 1) * sh / dh
        iy0 = int(sy0)
        iy1 = min(sh, int(sy1) + (1 if sy1 > int(sy1) else 0))
        for dx in range(dw):
            sx0 = dx * sw / dw
            sx1 = (dx + 1) * sw / dw
            ix0 = int(sx0)
            ix1 = min(sw, int(sx1) + (1 if sx1 > int(sx1) else 0))
            sb = sg = sr = sa = wsum = 0.0
            for sy in range(iy0, max(iy0 + 1, iy1)):
                wy = min(sy + 1.0, sy1) - max(float(sy), sy0)
                if wy <= 0:
                    continue
                for sx in range(ix0, max(ix0 + 1, ix1)):
                    wx = min(sx + 1.0, sx1) - max(float(sx), sx0)
                    w = wx * wy
                    if w <= 0:
                        continue
                    off = (sy * sw + sx) * 4
                    b, g, r, a = src[off], src[off + 1], src[off + 2], src[off + 3]
                    sb += b * w
                    sg += g * w
                    sr += r * w
                    sa += a * w
                    wsum += w
            if wsum > 0:
                di = (dy * dw + dx) * 4
                out[di] = min(255, int(round(sb / wsum)))
                out[di + 1] = min(255, int(round(sg / wsum)))
                out[di + 2] = min(255, int(round(sr / wsum)))
                out[di + 3] = min(255, int(round(sa / wsum)))
    return bytes(out)

for entry in sorted(src_dir.iterdir()):
    out_path = dst_dir / entry.name
    if entry.is_symlink():
        if out_path.exists() or out_path.is_symlink():
            out_path.unlink()
        os.symlink(os.readlink(entry), out_path)
        continue
    if not entry.is_file():
        continue
    data = entry.read_bytes()
    if len(data) < 16 or data[:4] != b"Xcur":
        continue
    _magic, header, version, ntoc = struct.unpack_from("<4sIII", data, 0)
    entries = []
    for i in range(ntoc):
        ctype, subtype, pos = struct.unpack_from("<III", data, header + i * 12)
        if ctype == 0xfffd0002:
            entries.append((subtype, pos))
    if not entries:
        continue
    smallest = min(s for s, _ in entries)
    images = []
    for _subtype, pos in ((s, p) for s, p in entries if s == smallest):
        _hdr, _t, _st, _ver, w, h, xhot, yhot, delay = struct.unpack_from("<IIIIIIIII", data, pos)
        pix_off = pos + 36
        pix = data[pix_off : pix_off + w * h * 4]
        if len(pix) != w * h * 4:
            continue
        scale = target / float(smallest)
        dw = max(1, int(round(w * scale)))
        dh = max(1, int(round(h * scale)))
        dxh = max(0, min(dw - 1, int(round(xhot * scale))))
        dyh = max(0, min(dh - 1, int(round(yhot * scale))))
        images.append((dw, dh, dxh, dyh, delay, downsample_argb(pix, w, h, dw, dh)))
    if not images:
        continue
    out = bytearray(struct.pack("<4sIII", b"Xcur", 16, version, len(images)))
    data_offset = 16 + len(images) * 12
    body = bytearray()
    for dw, dh, dxh, dyh, delay, scaled in images:
        out.extend(struct.pack("<III", 0xfffd0002, target, data_offset + len(body)))
        body.extend(struct.pack("<IIIIIIIII", 36, 0xfffd0002, target, 1, dw, dh, dxh, dyh, delay))
        body.extend(scaled)
    out.extend(body)
    out_path.write_bytes(bytes(out))
PYCURSOR
    mkdir -p "$live_initrd/usr/share/icons/default"
    printf '[Icon Theme]\nInherits=QuartzCursor\n' >"$live_initrd/usr/share/icons/default/index.theme"
    live_tree /usr/share/X11/xkb /usr/share/X11/xkb
    if [[ -d /usr/lib/locale/C.utf8 ]]; then
        live_tree /usr/lib/locale/C.utf8 /usr/lib/locale/C.utf8
    fi
    if [[ -d /usr/share/terminfo/f ]]; then
        mkdir -p "$live_initrd/usr/share/terminfo/f" "$live_initrd/usr/share/terminfo/x"
        cp -a /usr/share/terminfo/f/foot* "$live_initrd/usr/share/terminfo/f/" 2>/dev/null || true
        cp -a /usr/share/terminfo/x/xterm* "$live_initrd/usr/share/terminfo/x/" 2>/dev/null || true
    fi
    mkdir -p "$live_initrd/etc/xdg/foot"
    cat >"$live_initrd/etc/xdg/foot/foot.ini" <<'FOOTINI'
[main]
font=DejaVu Sans Mono:size=10

[tweak]
font-monospace-warn=no
FOOTINI
    local pixbuf
    for pixbuf in /usr/lib64/gdk-pixbuf-2.0 /usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0 /usr/lib/gdk-pixbuf-2.0; do
        if [[ -d $pixbuf ]]; then
            live_tree "$pixbuf" "$pixbuf"
        fi
    done

    # Mesa and its drivers are loaded at runtime, so ldd cannot see them.
    # The GLVND loader needs Mesa's vendor library and its JSON description.
    local libdir
    for libdir in /usr/lib64 /usr/lib/x86_64-linux-gnu /usr/lib; do
        [[ -d $libdir ]] || continue
        live_glob_copy "$libdir" 'libEGL.so*' "$libdir"
        live_glob_copy "$libdir" 'libEGL_mesa.so*' "$libdir"
        live_glob_copy "$libdir" 'libGLX_mesa.so*' "$libdir"
        live_glob_copy "$libdir" 'libGLESv2.so*' "$libdir"
        live_glob_copy "$libdir" 'libgbm.so*' "$libdir"
        live_glob_copy "$libdir" 'libgallium*' "$libdir"
        live_glob_copy "$libdir" 'libglapi.so*' "$libdir"
        if [[ -d $libdir/dri ]]; then
            live_tree "$libdir/dri" "$libdir/dri"
        fi
    done
    if [[ -d /usr/share/glvnd ]]; then
        live_tree /usr/share/glvnd /usr/share/glvnd
    fi

    # Typelibs name their libraries only as strings, so those libraries are
    # never linked by anything we copied. Resolve them explicitly.
    local typelib shlib libdir
    while IFS= read -r typelib; do
        while IFS= read -r shlib; do
            for libdir in /usr/lib64 /usr/lib/x86_64-linux-gnu /usr/lib /lib64 /lib/x86_64-linux-gnu; do
                [[ -e $libdir/$shlib ]] || continue
                [[ -n ${live_seen[$shlib]:-} ]] && break
                live_seen[$shlib]=1
                install -Dm755 "$(readlink -f "$libdir/$shlib")" "$live_initrd$libdir/$shlib"
                live_queue+=("$libdir/$shlib")
                break
            done
        done < <(strings "$typelib" | grep -E '^lib[^/]+\.so(\.[0-9]+)*$' | sort -u)
    done < <(find "$live_initrd/usr/lib" "$live_initrd/usr/lib64" -name '*.typelib' 2>/dev/null)

    # Resolve dependencies of extension modules, loaders, udev helpers and
    # Mesa as well.
    live_enqueue_tree_libs /usr/lib
    live_enqueue_tree_libs /usr/lib64
    local helper
    while IFS= read -r helper; do
        live_queue+=("${helper#"$live_initrd"}")
    done < <(find "$live_initrd/usr/lib/udev" -maxdepth 1 -type f -perm -u+x 2>/dev/null)
    live_drain_dependencies

    # Drop Python bytecode caches inside the live initramfs to save space.
    find "$live_initrd" -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || :
    find "$live_initrd" -type f \( -name '*.pyc' -o -name '*.pyo' \) -delete 2>/dev/null || :
}
