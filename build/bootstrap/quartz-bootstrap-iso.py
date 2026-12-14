#!/usr/bin/env python3
"""Cross-platform bootstrap for building the Quartz installation ISO.

Supported entry paths:
  - Native x86-64 Linux: install host prerequisites, build a pinned Arch root,
    compile the ISO kernel, and produce the ISO.
  - macOS/Windows: use an existing Linux SSH builder or Windows WSL.

The script deliberately does not format disks. The ISO builder must only write
outside the source root and does not touch VM or host disks.
"""
from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def run(command: list[str], *, input_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(command, input=input_text, text=True, check=check)


def run_capture(command: list[str]) -> str:
    result = subprocess.run(command, capture_output=True, text=True, check=True)
    return result.stdout.strip()


def die(message: str) -> "None":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def which(name: str) -> str | None:
    return shutil.which(name)


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def sudo_command(command: list[str]) -> list[str]:
    if is_root():
        return command
    pkexec = which("pkexec")
    if pkexec:
        return [pkexec, *command]
    sudo = which("sudo")
    if sudo:
        return [sudo, *command]
    die("GUI or terminal privilege elevation is required")


def detect_linux_package_manager() -> tuple[str, list[str]]:
    if which("apt-get"):
        return "apt", ["apt-get", "update"]
    if which("dnf"):
        return "dnf", ["dnf", "makecache"]
    if which("pacman"):
        return "pacman", ["pacman", "-Sy"]
    if which("zypper"):
        return "zypper", ["zypper", "refresh"]
    die("unsupported Linux distribution: install packages manually or use a Debian/Ubuntu/Fedora Linux builder")


def install_linux_prerequisites() -> None:
    manager, refresh = detect_linux_package_manager()

    required = {
        "bash", "python3", "git", "curl", "wget", "make", "gcc", "g++",
        "bison", "flex", "gawk", "xsltproc", "xmllint", "cpio", "tar",
        "zstd", "busybox", "btrfs", "blkid", "findmnt", "lsblk", "sfdisk",
        "mkfs.btrfs", "mkfs.xfs", "mkfs.fat", "mkfs.ext4", "mkswap",
        "mcopy", "xorriso", "grub-mkrescue", "grub-mkstandalone", "rustc",
    }

    missing = {name for name in required if not which(name)}
    grub_rescue = which("grub-mkrescue") or which("grub2-mkrescue")
    grub_standalone = which("grub-mkstandalone") or which("grub2-mkstandalone")
    if grub_rescue:
        missing.discard("grub-mkrescue")
    if grub_standalone:
        missing.discard("grub-mkstandalone")
    if not missing:
        print("Host prerequisites already installed.")
        return

    print("Missing host prerequisites: " + ", ".join(sorted(missing)))
    answer = input("Install missing prerequisites automatically? [y/N] ").strip().lower()
    if answer != "y":
        die("host prerequisite installation declined")

    if manager == "apt":
        packages = [
            "bash", "python3", "git", "curl", "wget", "make", "build-essential",
            "bison", "flex", "gawk", "xsltproc", "libxml2-utils", "cpio", "tar",
            "zstd", "busybox-static", "btrfs-progs", "xfsprogs", "e2fsprogs",
            "dosfstools", "mtools", "util-linux", "xorriso", "grub-common",
            "grub-efi-amd64-bin", "grub-pc-bin", "binutils", "libnewt-dev",
            "pkg-config", "cmake", "ninja-build", "rustc", "cargo",
        ]
        run(sudo_command(refresh))
        run(sudo_command(["apt-get", "install", "-y", *packages]))
    elif manager == "dnf":
        packages = [
            "bash", "python3", "git", "curl", "wget", "make", "gcc", "gcc-c++",
            "bison", "flex", "gawk", "libxslt", "libxml2", "cpio", "tar",
            "zstd", "busybox", "btrfs-progs", "xfsprogs", "e2fsprogs",
            "dosfstools", "mtools", "util-linux", "xorriso", "grub2-tools",
            "grub2-efi-x64-modules", "grub2-pc-modules", "binutils",
            "pkgconf-pkg-config", "cmake", "ninja-build", "rust", "cargo",
        ]
        run(sudo_command(refresh))
        run(sudo_command(["dnf", "install", "-y", *packages]))
    elif manager == "pacman":
        packages = [
            "base-devel", "python", "git", "curl", "wget", "bison", "flex",
            "gawk", "libxslt", "libxml2", "cpio", "tar", "zstd", "busybox",
            "btrfs-progs", "xfsprogs", "e2fsprogs", "dosfstools", "mtools",
            "util-linux", "libisoburn", "grub", "binutils", "cmake", "ninja", "rust",
        ]
        run(sudo_command(["pacman", "-Sy", "--needed", "--noconfirm", *packages]))
    else:
        packages = [
            "patterns-devel-base-devel_basis", "python3", "git", "curl", "wget",
            "bison", "flex", "gawk", "libxslt-tools", "libxml2-tools", "cpio",
            "tar", "zstd", "busybox", "btrfsprogs", "xfsprogs", "e2fsprogs",
            "dosfstools", "mtools", "util-linux", "xorriso", "grub2", "binutils",
            "cmake", "ninja", "rust", "cargo",
        ]
        run(sudo_command(["zypper", "install", "-y", *packages]))


def normalize_linux_grub_commands() -> None:
    """Create user-local command aliases if Fedora uses grub2-* names."""
    for source_name, target_name in (
        ("grub2-mkrescue", "grub-mkrescue"),
        ("grub2-mkstandalone", "grub-mkstandalone"),
    ):
        source = which(source_name)
        target = which(target_name)
        if source and not target:
            local_bin = Path.home() / ".local" / "bin"
            local_bin.mkdir(parents=True, exist_ok=True)
            alias = local_bin / target_name
            alias.write_text(f"#!/bin/sh\nexec {source} \"$@\"\n", encoding="utf-8")
            alias.chmod(0o755)


def validate_linux_builder(root: Path, output: Path) -> None:
    machine = platform.machine().lower()
    if "x86_64" not in machine and "amd64" not in machine:
        die("the ISO builder must run on x86-64 Linux")
    if root.resolve() == Path("/"):
        die("the guest root cannot be /")
    if output.exists():
        die("choose a new output directory that does not exist yet")


def generate_desktop_provisioner(path: Path) -> None:
    """Create a conservative GNOME provisioner template for LFS/BLFS users."""
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("""#!/bin/bash
set -euo pipefail
root=${1:?missing guest root}
# This is a trusted provisioner placeholder. It must install the Quartz desktop
# stack into $root and enable GDM, GTK 4, PyGObject and GNOME components.
# The date-pinned Arch package root and GNOME provisioning are supplied by Quartz tooling.
echo "Provision GNOME in $root, then rerun Quartz bootstrap." >&2
exit 2
""", encoding="utf-8")
    path.chmod(0o755)


def build_on_linux(args: argparse.Namespace) -> int:
    root = Path(args.root).expanduser()
    output = Path(args.output).expanduser()
    validate_linux_builder(root, output)

    install_linux_prerequisites()
    normalize_linux_grub_commands()

    provisioner = Path(args.desktop_provisioner).expanduser() if args.desktop_provisioner else None
    if not args.package_only:
        if provisioner is None:
            provisioner = REPO / "build" / "bootstrap" / "provision-quartz-gnome.sh"
            if not provisioner.exists():
                generate_desktop_provisioner(provisioner)
                print(f"Created provisioner template: {provisioner}")
        if not provisioner.is_file():
            die(f"desktop provisioner not found: {provisioner}")

    command = ["bash", str(REPO / "build" / "bootstrap" / "iso-pipeline.sh"), str(root), str(output)]
    if not args.package_only:
        command.append(str(provisioner))

    print("Starting Quartz ISO bootstrap...")
    return subprocess.call(command)


def build_via_wsl(args: argparse.Namespace) -> int:
    if sys.platform != "win32":
        die("--wsl is only available from Windows")
    wsl = which("wsl.exe")
    if not wsl:
        die("wsl.exe is not available")
    wsl_checkout = run_capture([wsl, "-d", args.wsl, "--exec", "wslpath", "-a", "-u", str(REPO)])
    remote = [wsl, "-d", args.wsl, "--exec", "bash", f"{wsl_checkout}/build/bootstrap/iso-pipeline.sh", args.root, args.output]
    if not args.package_only:
        remote.append(args.desktop_provisioner or "")
    print("Starting Quartz ISO bootstrap through WSL...")
    return subprocess.call(remote)


def build_via_ssh(args: argparse.Namespace) -> int:
    ssh = which("ssh")
    if not ssh:
        die("ssh is not installed")
    if not args.repo:
        die("--repo is required with --ssh")
    command = ["bash", f"{args.repo}/build/bootstrap/iso-pipeline.sh", args.root, args.output]
    if not args.package_only:
        if not args.desktop_provisioner:
            die("--desktop-provisioner is required for remote bootstrap")
        command.append(args.desktop_provisioner)
    remote = [ssh, "-t", "--", args.ssh, "bash", "-lc", " ".join(command)]
    print("Starting Quartz ISO bootstrap through SSH...")
    return subprocess.call(remote)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--wsl", metavar="DISTRO", help="use a Windows WSL distribution")
    modes.add_argument("--ssh", metavar="HOST", help="use an SSH Linux builder")
    parser.add_argument("--repo", help="absolute Quartz checkout path on SSH builder")
    parser.add_argument("--root", default="/mnt/quartz-lfs", help="Linux guest root path")
    parser.add_argument("--output", required=True, help="new Linux output directory")
    parser.add_argument("--desktop-provisioner", help="trusted script that installs GNOME in the guest")
    parser.add_argument("--package-only", action="store_true", help="package an existing desktop-enabled root")
    parser.add_argument("--dry-run", action="store_true", help="print planned commands without changing the host")
    args = parser.parse_args()
    if args.package_only and args.desktop_provisioner:
        parser.error("--package-only and --desktop-provisioner are mutually exclusive")
    if not args.package_only and not args.desktop_provisioner and not args.wsl and not args.ssh:
        args.desktop_provisioner = str(REPO / "build" / "bootstrap" / "provision-quartz-gnome.sh")
    if args.wsl and not args.desktop_provisioner:
        parser.error("--wsl bootstrap requires --desktop-provisioner")
    if args.ssh and not args.package_only and not args.desktop_provisioner:
        parser.error("--ssh bootstrap requires --desktop-provisioner")
    return args


def main() -> int:
    args = parse_args()
    if args.dry_run:
        print("Quartz ISO bootstrap plan:")
        print(f"  Host: {platform.system()} {platform.machine()}")
        print(f"  Guest root: {args.root}")
        print(f"  ISO output: {args.output}")
        print(f"  Mode: {'package existing root' if args.package_only else 'bootstrap LFS and desktop'}")
        print("  Privilege mode: GUI Polkit/pkexec where available")
        print("  Planned: host prerequisites -> kernel -> initramfs -> hybrid ISO")
        return 0
    if args.wsl:
        return build_via_wsl(args)
    if args.ssh:
        return build_via_ssh(args)

    if sys.platform == "win32":
        die("Windows must use --wsl or --ssh")
    if sys.platform == "darwin":
        die("macOS must use --ssh or --wsl after starting a Linux VM")
    if not sys.platform.startswith("linux"):
        die(f"unsupported host platform: {sys.platform}")
    return build_on_linux(args)


if __name__ == "__main__":
    raise SystemExit(main())
