#!/usr/bin/env bash
# Distro-aware installer for quartzd, quartz CLI, and Quartz privileged helpers.
# Designed for GitHub Pages hosting:
#   curl -fsSL https://riddhimaan-sth404.github.io/quartz/install.sh | bash
set -euo pipefail

REPO_SLUG="${QUARTZ_REPO:-riddhimaan-sth404/quartz}"
REPO_URL="https://github.com/${REPO_SLUG}.git"
RAW_BASE="${QUARTZ_RAW_BASE:-https://raw.githubusercontent.com/${REPO_SLUG}/master}"
PREFIX="${QUARTZ_PREFIX:-/usr}"
VERSION="${QUARTZ_VERSION:-latest}"
FROM_SOURCE=0
NO_SYSTEMD=0
UNINSTALL=0

usage() {
    cat <<'EOF'
Quartz Daemon (quartzd) Distro-Aware Installer

Usage:
  install.sh [OPTIONS]

Options:
  --from-source       Skip prebuilt release lookup and compile from source
  --version <tag>     Install a specific release tag/branch (default: latest / master)
  --prefix <dir>      Install prefix for bin/libexec (default: /usr)
  --no-systemd        Install binaries without enabling systemd units
  --uninstall         Stop services and remove Quartz binaries & unit files
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --from-source) FROM_SOURCE=1; shift ;;
        --version) VERSION="${2:?Missing value for --version}"; shift 2 ;;
        --prefix) PREFIX="${2:?Missing value for --prefix}"; shift 2 ;;
        --no-systemd) NO_SYSTEMD=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

log()  { printf '\033[1;34m[quartz]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

SUDO=()
if [[ ${EUID} -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then
        SUDO=(sudo)
    elif command -v doas >/dev/null 2>&1; then
        SUDO=(doas)
    else
        die "Root privileges are required (install sudo/doas or run as root)."
    fi
fi

as_root() {
    "${SUDO[@]}" "$@"
}

[[ "$(uname -s)" == "Linux" ]] || die "quartzd requires Linux."
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) RUST_ARCH="x86_64" ;;
    aarch64|arm64) RUST_ARCH="aarch64" ;;
    *) die "Unsupported CPU architecture: $ARCH" ;;
esac

detect_distro() {
    DISTRO_ID="unknown"
    DISTRO_LIKE=""
    if [[ -r /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        DISTRO_ID="${ID,,}"
        DISTRO_LIKE="${ID_LIKE,,}"
    fi
    case " $DISTRO_ID $DISTRO_LIKE " in
        *" arch "*|*" manjaro "*|*" endeavouros "*|*" cachyos "*|*" garuda "*|*" artix "*)
            DISTRO_FAMILY="arch" ;;
        *" ubuntu "*|*" debian "*|*" linuxmint "*|*" pop "*|*" kali "*|*" zorin "*|*" elementary "*)
            DISTRO_FAMILY="debian" ;;
        *" fedora "*|*" nobara "*|*" bazzite "*|*" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*|*" ol "*)
            DISTRO_FAMILY="redhat" ;;
        *" opensuse"*|*" suse "*|*" sles "*|*" tumbleweed "*|*" leap "*)
            DISTRO_FAMILY="suse" ;;
        *" alpine "*)
            DISTRO_FAMILY="alpine" ;;
        *" void "*)
            DISTRO_FAMILY="void" ;;
        *)
            if command -v apt-get >/dev/null 2>&1; then DISTRO_FAMILY="debian"
            elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then DISTRO_FAMILY="redhat"
            elif command -v pacman >/dev/null 2>&1; then DISTRO_FAMILY="arch"
            elif command -v zypper >/dev/null 2>&1; then DISTRO_FAMILY="suse"
            elif command -v apk >/dev/null 2>&1; then DISTRO_FAMILY="alpine"
            elif command -v xbps-install >/dev/null 2>&1; then DISTRO_FAMILY="void"
            else DISTRO_FAMILY="unknown"
            fi ;;
    esac
}

detect_domains_fs() {
    local target="/var/lib/quartz"
    [[ -e "$target" ]] || target="/var/lib"
    [[ -e "$target" ]] || target="/"
    if command -v findmnt >/dev/null 2>&1; then
        DOMAINS_FS="$(findmnt -n -o FSTYPE -T "$target" 2>/dev/null || true)"
    fi
    if [[ -z "${DOMAINS_FS:-}" ]]; then
        DOMAINS_FS="$(stat -f -c %T "$target" 2>/dev/null || echo unknown)"
    fi
}

do_uninstall() {
    log "Uninstalling quartzd and Quartz platform components..."
    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        as_root systemctl disable --now quartzd.service quartz-t2-helper.service quartz-t1-policy.service 2>/dev/null || true
        as_root systemctl stop quartz.slice 2>/dev/null || true
        as_root rm -f /etc/systemd/system/quartzd.service \
            /etc/systemd/system/quartz-t2-helper.service \
            /etc/systemd/system/quartz-t1-policy.service \
            /etc/systemd/system/quartz.slice
        as_root systemctl daemon-reload 2>/dev/null || true
    fi
    as_root rm -f \
        "${PREFIX}/bin/quartzd" \
        "${PREFIX}/bin/quartz" \
        "${PREFIX}/libexec/quartz-t2-helper" \
        "${PREFIX}/libexec/quartz-t1-policy" \
        /etc/apparmor.d/quartz
    log "Uninstall complete."
}

if [[ "$UNINSTALL" -eq 1 ]]; then
    do_uninstall
    exit 0
fi

detect_distro
detect_domains_fs
log "Detected distro: ${DISTRO_ID} (family: ${DISTRO_FAMILY}, arch: ${RUST_ARCH}, storage fs: ${DOMAINS_FS})"
if [[ "$DOMAINS_FS" != "btrfs" ]]; then
    log "Filesystem is '${DOMAINS_FS}' (not btrfs); skipping btrfs-progs (OverlayFS/reflink backend will be used)."
fi

install_distro_deps() {
    local need_build="$1"
    local pkgs=()
    local need_btrfs=0
    if [[ "$DOMAINS_FS" == "btrfs" ]] && ! command -v btrfs >/dev/null 2>&1; then
        need_btrfs=1
    fi

    case "$DISTRO_FAMILY" in
        debian)
            command -v curl >/dev/null 2>&1 || pkgs+=(curl ca-certificates)
            command -v newuidmap >/dev/null 2>&1 || pkgs+=(uidmap)
            command -v ip >/dev/null 2>&1 || pkgs+=(iproute2)
            [[ "$need_btrfs" -eq 1 ]] && pkgs+=(btrfs-progs)
            if [[ "$need_build" -eq 1 ]]; then
                command -v git >/dev/null 2>&1 || pkgs+=(git)
                command -v cc >/dev/null 2>&1 || pkgs+=(build-essential)
                command -v pkg-config >/dev/null 2>&1 || pkgs+=(pkg-config)
                pkg-config --exists sqlite3 2>/dev/null || pkgs+=(libsqlite3-dev)
            fi
            [[ ${#pkgs[@]} -eq 0 ]] && return 0
            log "Installing missing packages via apt-get: ${pkgs[*]}"
            as_root apt-get update -qq
            as_root DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}"
            ;;
        redhat)
            local pm="dnf"
            command -v dnf >/dev/null 2>&1 || pm="yum"
            command -v curl >/dev/null 2>&1 || pkgs+=(curl ca-certificates)
            command -v newuidmap >/dev/null 2>&1 || pkgs+=(shadow-utils)
            command -v ip >/dev/null 2>&1 || pkgs+=(iproute)
            [[ "$need_btrfs" -eq 1 ]] && pkgs+=(btrfs-progs)
            if [[ "$need_build" -eq 1 ]]; then
                command -v git >/dev/null 2>&1 || pkgs+=(git)
                command -v cc >/dev/null 2>&1 || pkgs+=(gcc)
                command -v pkg-config >/dev/null 2>&1 || pkgs+=(pkgconf-pkg-config)
                pkg-config --exists sqlite3 2>/dev/null || pkgs+=(sqlite-devel)
            fi
            [[ ${#pkgs[@]} -eq 0 ]] && return 0
            log "Installing missing packages via ${pm}: ${pkgs[*]}"
            as_root "$pm" install -y "${pkgs[@]}"
            ;;
        arch)
            command -v curl >/dev/null 2>&1 || pkgs+=(curl ca-certificates)
            command -v newuidmap >/dev/null 2>&1 || pkgs+=(shadow)
            command -v ip >/dev/null 2>&1 || pkgs+=(iproute2)
            [[ "$need_btrfs" -eq 1 ]] && pkgs+=(btrfs-progs)
            if [[ "$need_build" -eq 1 ]]; then
                command -v git >/dev/null 2>&1 || pkgs+=(git)
                command -v cc >/dev/null 2>&1 || pkgs+=(base-devel)
                command -v pkg-config >/dev/null 2>&1 || pkgs+=(pkgconf)
                pkg-config --exists sqlite3 2>/dev/null || pkgs+=(sqlite)
            fi
            [[ ${#pkgs[@]} -eq 0 ]] && return 0
            log "Installing missing packages via pacman: ${pkgs[*]}"
            as_root pacman -Sy --needed --noconfirm "${pkgs[@]}"
            ;;
        suse)
            command -v curl >/dev/null 2>&1 || pkgs+=(curl ca-certificates)
            command -v newuidmap >/dev/null 2>&1 || pkgs+=(shadow)
            command -v ip >/dev/null 2>&1 || pkgs+=(iproute2)
            [[ "$need_btrfs" -eq 1 ]] && pkgs+=(btrfsprogs)
            if [[ "$need_build" -eq 1 ]]; then
                command -v git >/dev/null 2>&1 || pkgs+=(git)
                command -v cc >/dev/null 2>&1 || pkgs+=(gcc)
                command -v pkg-config >/dev/null 2>&1 || pkgs+=(pkg-config)
                pkg-config --exists sqlite3 2>/dev/null || pkgs+=(sqlite3-devel)
            fi
            [[ ${#pkgs[@]} -eq 0 ]] && return 0
            log "Installing missing packages via zypper: ${pkgs[*]}"
            as_root zypper --non-interactive install "${pkgs[@]}"
            ;;
        alpine)
            command -v curl >/dev/null 2>&1 || pkgs+=(curl ca-certificates)
            command -v newuidmap >/dev/null 2>&1 || pkgs+=(shadow)
            command -v ip >/dev/null 2>&1 || pkgs+=(iproute2)
            [[ "$need_btrfs" -eq 1 ]] && pkgs+=(btrfs-progs)
            if [[ "$need_build" -eq 1 ]]; then
                command -v git >/dev/null 2>&1 || pkgs+=(git)
                command -v cc >/dev/null 2>&1 || pkgs+=(build-base)
                command -v pkg-config >/dev/null 2>&1 || pkgs+=(pkgconf)
                pkg-config --exists sqlite3 2>/dev/null || pkgs+=(sqlite-dev)
            fi
            [[ ${#pkgs[@]} -eq 0 ]] && return 0
            log "Installing missing packages via apk: ${pkgs[*]}"
            as_root apk add --no-cache "${pkgs[@]}"
            ;;
        void)
            command -v curl >/dev/null 2>&1 || pkgs+=(curl ca-certificates)
            command -v newuidmap >/dev/null 2>&1 || pkgs+=(shadow)
            command -v ip >/dev/null 2>&1 || pkgs+=(iproute2)
            [[ "$need_btrfs" -eq 1 ]] && pkgs+=(btrfs-progs)
            if [[ "$need_build" -eq 1 ]]; then
                command -v git >/dev/null 2>&1 || pkgs+=(git)
                command -v cc >/dev/null 2>&1 || pkgs+=(base-devel)
                command -v pkg-config >/dev/null 2>&1 || pkgs+=(pkg-config)
                pkg-config --exists sqlite3 2>/dev/null || pkgs+=(sqlite-devel)
            fi
            [[ ${#pkgs[@]} -eq 0 ]] && return 0
            log "Installing missing packages via xbps-install: ${pkgs[*]}"
            as_root xbps-install -Sy "${pkgs[@]}"
            ;;
        *)
            warn "Unrecognized distro '${DISTRO_ID}'. Ensuring curl/git/build tools are available manually."
            ;;
    esac
}

ensure_rust_toolchain() {
    export PATH="${HOME}/.cargo/bin:${PATH}"
    if command -v cargo >/dev/null 2>&1; then
        return 0
    fi
    log "Rust toolchain not found; installing minimal rustup..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    export PATH="${HOME}/.cargo/bin:${PATH}"
    command -v cargo >/dev/null 2>&1 || die "Failed to install cargo."
}

WORK_DIR="$(mktemp -d)"
trap 'rm -rf -- "$WORK_DIR"' EXIT

try_prebuilt_tarball() {
    local url
    if [[ "$VERSION" == "latest" ]]; then
        url="https://github.com/${REPO_SLUG}/releases/latest/download/quartz-linux-${RUST_ARCH}.tar.gz"
    else
        url="https://github.com/${REPO_SLUG}/releases/download/${VERSION}/quartz-linux-${RUST_ARCH}.tar.gz"
    fi
    log "Checking for prebuilt release bundle at ${url}..."
    if curl -fsSL "$url" -o "${WORK_DIR}/quartz.tar.gz"; then
        # Verify the published checksum before anything from the bundle is
        # installed as root. A mismatch is fatal; a missing checksum is warned.
        if curl -fsSL "${url}.sha256" -o "${WORK_DIR}/quartz.tar.gz.sha256" 2>/dev/null; then
            local expected actual
            expected=$(awk '{print $1}' "${WORK_DIR}/quartz.tar.gz.sha256")
            actual=$(sha256sum "${WORK_DIR}/quartz.tar.gz" | awk '{print $1}')
            if [[ -z "$expected" || "$expected" != "$actual" ]]; then
                die "Release bundle checksum mismatch (expected '${expected}', got '${actual}'). Refusing to install."
            fi
            log "Release bundle checksum verified."
        else
            warn "No .sha256 published for the release bundle; installing it without an integrity check."
        fi
        mkdir -p "${WORK_DIR}/pkg"
        tar -xzf "${WORK_DIR}/quartz.tar.gz" -C "${WORK_DIR}/pkg"
        return 0
    fi
    return 1
}

install_binaries_from_dir() {
    local bin_dir="$1"
    as_root install -d -m 0755 "${PREFIX}/bin" "${PREFIX}/libexec" /etc/quartz /var/lib/quartz-platform
    as_root install -Dm755 "${bin_dir}/quartzd" "${PREFIX}/bin/quartzd"
    if [[ -f "${bin_dir}/quartz" ]]; then
        as_root install -Dm755 "${bin_dir}/quartz" "${PREFIX}/bin/quartz"
    fi
    if [[ -f "${bin_dir}/quartz-t2-helper" ]]; then
        as_root install -Dm755 "${bin_dir}/quartz-t2-helper" "${PREFIX}/libexec/quartz-t2-helper"
    fi
    if [[ -f "${bin_dir}/quartz-t1-policy" ]]; then
        as_root install -Dm755 "${bin_dir}/quartz-t1-policy" "${PREFIX}/libexec/quartz-t1-policy"
    fi
}

INSTALLED_FROM_TARBALL=0
if [[ "$FROM_SOURCE" -eq 0 ]] && command -v curl >/dev/null 2>&1; then
    if try_prebuilt_tarball; then
        install_distro_deps 0
        install_binaries_from_dir "${WORK_DIR}/pkg"
        INSTALLED_FROM_TARBALL=1
        log "Installed prebuilt Quartz binaries."
    else
        warn "No prebuilt release tarball found for ${RUST_ARCH}; falling back to source build."
    fi
fi

if [[ "$INSTALLED_FROM_TARBALL" -eq 0 ]]; then
    install_distro_deps 1
    ensure_rust_toolchain
    log "Cloning ${REPO_URL}..."
    if [[ "$VERSION" == "latest" ]]; then
        git clone --depth 1 "$REPO_URL" "${WORK_DIR}/src"
    else
        git clone --depth 1 --branch "$VERSION" "$REPO_URL" "${WORK_DIR}/src"
    fi
    log "Building quartzd, quartz, and privileged helpers in release mode..."
    (
        cd "${WORK_DIR}/src"
        cargo build --release --locked -p quartz-cli -p quartzd -p quartz-privileged-helpers
    )
    install_binaries_from_dir "${WORK_DIR}/src/target/release"
fi

configure_apparmor() {
    if [[ -f /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]] && command -v apparmor_parser >/dev/null 2>&1; then
        log "Installing AppArmor userns profile for Ubuntu/Debian..."
        as_root install -d -m 0755 /etc/apparmor.d
        as_root tee /etc/apparmor.d/quartz >/dev/null <<EOF
abi <abi/4.0>,
include <tunables/global>

profile quartz ${PREFIX}/bin/{quartz,quartzd} flags=(unconfined) {
  userns,
  include if exists <local/quartz>
}
EOF
        as_root apparmor_parser -r /etc/apparmor.d/quartz || warn "Failed to reload AppArmor profile."
    fi
}

configure_selinux() {
    if command -v restorecon >/dev/null 2>&1; then
        as_root restorecon -RF "${PREFIX}/bin/quartzd" "${PREFIX}/bin/quartz" "${PREFIX}/libexec/quartz-"* 2>/dev/null || true
    fi
}

install_systemd_units() {
    if [[ "$NO_SYSTEMD" -eq 1 ]] || ! command -v systemctl >/dev/null 2>&1 || [[ ! -d /run/systemd/system ]]; then
        warn "Skipping systemd unit installation (--no-systemd or systemd not active)."
        return 0
    fi

    log "Installing systemd units (quartz.slice, quartz-t1-policy, quartz-t2-helper, quartzd)..."
    as_root install -d -m 0755 /etc/systemd/system

    if [[ -d "${WORK_DIR}/src/system/service-units" ]]; then
        local udir="${WORK_DIR}/src/system/service-units"
        as_root install -Dm644 "${udir}/quartz.slice" /etc/systemd/system/quartz.slice
        as_root install -Dm644 "${udir}/quartz-t1-policy.service" /etc/systemd/system/quartz-t1-policy.service
        as_root install -Dm644 "${udir}/quartz-t2-helper.service" /etc/systemd/system/quartz-t2-helper.service
        as_root install -Dm644 "${udir}/quartzd.service" /etc/systemd/system/quartzd.service
    else
        for unit in quartz.slice quartz-t1-policy.service quartz-t2-helper.service quartzd.service; do
            curl -fsSL "${RAW_BASE}/system/service-units/${unit}" -o "${WORK_DIR}/${unit}"
            as_root install -Dm644 "${WORK_DIR}/${unit}" "/etc/systemd/system/${unit}"
        done
    fi

    # Rewrite /usr paths if a custom --prefix was requested.
    if [[ "$PREFIX" != "/usr" ]]; then
        as_root sed -i "s|/usr/bin/|${PREFIX}/bin/|g; s|/usr/libexec/|${PREFIX}/libexec/|g" \
            /etc/systemd/system/quartzd.service \
            /etc/systemd/system/quartz-t2-helper.service \
            /etc/systemd/system/quartz-t1-policy.service
    fi

    if command -v restorecon >/dev/null 2>&1; then
        as_root restorecon -RF /etc/systemd/system/quartz* 2>/dev/null || true
    fi

    as_root systemctl daemon-reload
    as_root systemctl enable --now quartz.slice quartz-t1-policy.service quartz-t2-helper.service quartzd.service
}

configure_apparmor
configure_selinux
install_systemd_units

log "Verifying installation..."
"${PREFIX}/bin/quartzd" --check
if [[ ! -f /sys/fs/cgroup/cgroup.controllers ]]; then
    warn "cgroup v2 controllers not detected at /sys/fs/cgroup/cgroup.controllers; resource isolation requires cgroup v2."
fi
log "Done! Run 'quartz status --json' or 'systemctl status quartzd' to inspect your node."
