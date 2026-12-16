#!/usr/bin/env bash
# Build a reproducible Quartz base from a date-pinned Arch Linux repository.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
root=${1:-/mnt/quartz-lfs}
manifest="$repo/build/bootstrap/quartz-base-manifest.json"
mirror=${QUARTZ_ARCH_MIRROR:-https://archive.archlinux.org}
snapshot=${QUARTZ_ARCH_SNAPSHOT:-2026-12-13}
work=${QUARTZ_ARCH_WORK:-$HOME/quartz-arch-build}

die() { echo "Quartz Arch bootstrap: $*" >&2; exit 1; }
[[ $(uname -sm) == 'Linux x86_64' && $EUID != 0 ]] || die "Run as an unprivileged builder with sudo/pkexec."
for cmd in pacstrap pacman curl sha256sum python3; do command -v "$cmd" >/dev/null || die "Missing host prerequisite: $cmd"; done

sudo mkdir -p -- "$root" "$work"
if [[ -n $(find "$root" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
    die "Guest root must be empty for a clean base."
fi

cat >/tmp/quartz-pacman.conf <<EOF
[options]
Architecture = x86_64
CheckSpace
ParallelDownloads = 8
SigLevel = Required DatabaseOptional

[core]
Server = $mirror/repos/$snapshot/core/os/x86_64

[extra]
Server = $mirror/repos/$snapshot/extra/os/x86_64

[multilib]
Server = $mirror/repos/$snapshot/multilib/os/x86_64
EOF

printf 'Quartz Arch bootstrap: snapshot %s\n' "$snapshot"
printf 'Using mirror: %s\n' "$mirror"

sudo pacstrap -C /tmp/quartz-pacman.conf -G -M "$root" \
    base base-devel systemd linux linux-firmware btrfs-progs e2fsprogs \
    xfsprogs dosfstools networkmanager gnome gnome-control-center gdm \
    gtk4 python-gobject grub efibootmgr os-prober sudo

sudo tee "$root/etc/os-release" >/dev/null <<'EOF'
NAME="Quartz"
PRETTY_NAME="Quartz 0.1.0-alpha.0"
ID=quartz
ID_LIKE=arch
BUILD_ID=arch-snapshot
ANSI_COLOR="38;2;128;128;255"
HOME_URL="https://github.com/riddhimaan-sth404/quartz"
EOF
sudo tee "$root/etc/lfs-release" >/dev/null <<'EOF'
Quartz development base (Arch snapshot)
EOF

printf 'Quartz Arch base ready: %s\n' "$root"
