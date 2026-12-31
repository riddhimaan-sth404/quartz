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
DRY_RUN=0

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
  --dry-run           Print planned actions without changing the system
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
        --dry-run) DRY_RUN=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ "$PREFIX" == /* ]] || { echo "Error: --prefix must be an absolute path (got '$PREFIX')" >&2; exit 2; }
PREFIX="${PREFIX%/}"
[[ -n "$PREFIX" ]] || PREFIX="/"
if [[ "$VERSION" != "latest" && -z "${QUARTZ_RAW_BASE:-}" ]]; then
    RAW_BASE="https://raw.githubusercontent.com/${REPO_SLUG}/${VERSION}"
fi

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
    if [[ -f /etc/apparmor.d/quartz ]] && command -v apparmor_parser >/dev/null 2>&1; then
        as_root apparmor_parser -R /etc/apparmor.d/quartz 2>/dev/null || true
    fi
    as_root rm -f \
        "${PREFIX}/bin/quartzd" \
        "${PREFIX}/bin/quartz" \
        "${PREFIX}/libexec/quartz-t2-helper" \
        "${PREFIX}/libexec/quartz-t1-policy" \
        /etc/apparmor.d/quartz
    log "Uninstall complete."
    log "Kept state/config directories: /etc/quartz, /var/lib/quartz-platform, /var/lib/quartz-t1 (remove manually if desired)."
}

if [[ "$UNINSTALL" -eq 1 ]]; then
    do_uninstall
    exit 0
fi

detect_distro
detect_domains_fs
log "Detected distro: ${DISTRO_ID} (family: ${DISTRO_FAMILY}, arch: ${RUST_ARCH}, storage fs: ${DOMAINS_FS})"
if [[ "$DRY_RUN" -eq 1 ]]; then
    log "Dry run mode — no changes made."
    log "  repo:     ${REPO_SLUG} (version: ${VERSION})"
    log "  prefix:   ${PREFIX}"
    log "  mode:     $([[ "$FROM_SOURCE" -eq 1 ]] && echo source || echo prebuilt-with-source-fallback)"
    log "  systemd:  $([[ "$NO_SYSTEMD" -eq 1 ]] && echo skip || echo enable)"
    log "  binaries: ${PREFIX}/bin/{quartzd,quartz}, ${PREFIX}/libexec/{quartz-t1-policy,quartz-t2-helper}"
    exit 0
fi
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

    local p_uidmap p_ip p_btrfs p_build p_pkgcfg p_sqlite
    case "$DISTRO_FAMILY" in
        debian) p_uidmap=uidmap; p_ip=iproute2; p_btrfs=btrfs-progs; p_build=build-essential; p_pkgcfg=pkg-config; p_sqlite=libsqlite3-dev ;;
        redhat) p_uidmap=shadow-utils; p_ip=iproute; p_btrfs=btrfs-progs; p_build=gcc; p_pkgcfg=pkgconf-pkg-config; p_sqlite=sqlite-devel ;;
        arch)   p_uidmap=shadow; p_ip=iproute2; p_btrfs=btrfs-progs; p_build=base-devel; p_pkgcfg=pkgconf; p_sqlite=sqlite ;;
        suse)   p_uidmap=shadow; p_ip=iproute2; p_btrfs=btrfsprogs; p_build=gcc; p_pkgcfg=pkg-config; p_sqlite=sqlite3-devel ;;
        alpine) p_uidmap=shadow; p_ip=iproute2; p_btrfs=btrfs-progs; p_build=build-base; p_pkgcfg=pkgconf; p_sqlite=sqlite-dev ;;
        void)   p_uidmap=shadow; p_ip=iproute2; p_btrfs=btrfs-progs; p_build=base-devel; p_pkgcfg=pkg-config; p_sqlite=sqlite-devel ;;
        *)
            warn "Unrecognized distro '${DISTRO_ID}'. Ensure curl, uidmap, iproute2, nftables, and build tools are installed."
            return 0
            ;;
    esac

    command -v curl >/dev/null 2>&1 || pkgs+=(curl ca-certificates)
    command -v newuidmap >/dev/null 2>&1 || pkgs+=("$p_uidmap")
    command -v ip >/dev/null 2>&1 || pkgs+=("$p_ip")
    command -v nft >/dev/null 2>&1 || pkgs+=(nftables)
    [[ "$need_btrfs" -eq 1 ]] && pkgs+=("$p_btrfs")
    if [[ "$need_build" -eq 1 ]]; then
        command -v git >/dev/null 2>&1 || pkgs+=(git)
        command -v cc >/dev/null 2>&1 || pkgs+=("$p_build")
        command -v pkg-config >/dev/null 2>&1 || pkgs+=("$p_pkgcfg")
        pkg-config --exists sqlite3 2>/dev/null || pkgs+=("$p_sqlite")
    fi
    [[ ${#pkgs[@]} -eq 0 ]] && return 0

    case "$DISTRO_FAMILY" in
        debian)
            log "Installing missing packages via apt-get: ${pkgs[*]}"
            as_root apt-get update -qq
            as_root DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}"
            ;;
        redhat)
            local pm="dnf"
            command -v dnf >/dev/null 2>&1 || pm="yum"
            log "Installing missing packages via ${pm}: ${pkgs[*]}"
            as_root "$pm" install -y "${pkgs[@]}"
            ;;
        arch)
            log "Installing missing packages via pacman: ${pkgs[*]}"
            as_root pacman -S --needed --noconfirm "${pkgs[@]}" || die "Package install failed. Run 'sudo pacman -Syu' and retry."
            ;;
        suse)
            log "Installing missing packages via zypper: ${pkgs[*]}"
            as_root zypper --non-interactive install "${pkgs[@]}"
            ;;
        alpine)
            log "Installing missing packages via apk: ${pkgs[*]}"
            as_root apk add --no-cache "${pkgs[@]}"
            ;;
        void)
            log "Installing missing packages via xbps-install: ${pkgs[*]}"
            as_root xbps-install -Sy "${pkgs[@]}"
            ;;
    esac
}

ensure_rust_toolchain() {
    export PATH="${HOME}/.cargo/bin:${PATH}"
    local required="1.98"
    if command -v rustc >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1; then
        local current
        current="$(rustc --version | awk '{print $2}' | cut -d. -f1,2)"
        if [[ "$(printf '%s\n%s\n' "$required" "$current" | sort -V | head -n1)" == "$required" ]]; then
            return 0
        fi
        warn "Found Rust ${current}, need >= ${required}."
        if command -v rustup >/dev/null 2>&1; then
            log "Installing Rust 1.98.1 via rustup..."
            rustup toolchain install 1.98.1 --profile minimal
            return 0
        fi
        die "Upgrade Rust to >= ${required} (or install rustup) and retry."
    fi
    log "Rust toolchain not found; installing minimal rustup (1.98.1)..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.98.1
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
        # installed as root. Fail closed if missing or mismatched.
        if curl -fsSL "${url}.sha256" -o "${WORK_DIR}/quartz.tar.gz.sha256" 2>/dev/null; then
            local expected actual
            expected=$(awk '{print $1}' "${WORK_DIR}/quartz.tar.gz.sha256")
            actual=$(sha256sum "${WORK_DIR}/quartz.tar.gz" | awk '{print $1}')
            if [[ -z "$expected" || "$expected" != "$actual" ]]; then
                die "Release bundle checksum mismatch (expected '${expected}', got '${actual}'). Refusing to install."
            fi
            log "Release bundle checksum verified."
        else
            die "No .sha256 checksum published for ${url}. Refusing to install unverified binaries as root (retry with --from-source)."
        fi
        mkdir -p "${WORK_DIR}/pkg"
        tar -xzf "${WORK_DIR}/quartz.tar.gz" -C "${WORK_DIR}/pkg"
        return 0
    fi
    return 1
}

install_binaries_from_dir() {
    local bin_dir="$1"
    for req in quartzd quartz quartz-t2-helper quartz-t1-policy; do
        [[ -f "${bin_dir}/${req}" ]] || die "Missing expected binary '${req}' in ${bin_dir}."
    done
    as_root install -d -m 0755 "${PREFIX}/bin" "${PREFIX}/libexec" /etc/quartz /var/lib/quartz-platform
    as_root install -Dm755 "${bin_dir}/quartzd" "${PREFIX}/bin/quartzd"
    as_root install -Dm755 "${bin_dir}/quartz" "${PREFIX}/bin/quartz"
    as_root install -Dm755 "${bin_dir}/quartz-t2-helper" "${PREFIX}/libexec/quartz-t2-helper"
    as_root install -Dm755 "${bin_dir}/quartz-t1-policy" "${PREFIX}/libexec/quartz-t1-policy"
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
        cargo build --release --locked -p quartz-cli -p quartzd -p quartz-privileged-helpers -p quartz-policy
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
    elif [[ -d "${WORK_DIR}/pkg/service-units" ]]; then
        local udir="${WORK_DIR}/pkg/service-units"
        as_root install -Dm644 "${udir}/quartz.slice" /etc/systemd/system/quartz.slice
        as_root install -Dm644 "${udir}/quartz-t1-policy.service" /etc/systemd/system/quartz-t1-policy.service
        as_root install -Dm644 "${udir}/quartz-t2-helper.service" /etc/systemd/system/quartz-t2-helper.service
        as_root install -Dm644 "${udir}/quartzd.service" /etc/systemd/system/quartzd.service
    else
        warn "Verified bundle did not include service-units/; fetching unit files from ${RAW_BASE}."
        for unit in quartz.slice quartz-t1-policy.service quartz-t2-helper.service quartzd.service; do
            curl -fsSL "${RAW_BASE}/system/service-units/${unit}" -o "${WORK_DIR}/${unit}"
            as_root install -Dm644 "${WORK_DIR}/${unit}" "/etc/systemd/system/${unit}"
        done
    fi

    # Rewrite /usr paths if a custom --prefix was requested.
    if [[ "$PREFIX" != "/usr" ]]; then
        local escaped_prefix
        escaped_prefix="$(printf '%s' "$PREFIX" | sed 's/[\\|&]/\\&/g')"
        as_root sed -i "s|/usr/bin/|${escaped_prefix}/bin/|g; s|/usr/libexec/|${escaped_prefix}/libexec/|g" \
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
"${PREFIX}/bin/quartz" doctor
if [[ ! -f /sys/fs/cgroup/cgroup.controllers ]]; then
    warn "cgroup v2 controllers not detected at /sys/fs/cgroup/cgroup.controllers; resource isolation requires cgroup v2."
fi
log "Done! Run 'quartz doctor' or 'systemctl status quartzd' to inspect your node."
