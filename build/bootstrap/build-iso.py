#!/usr/bin/env python3
"""Run the Quartz installer build on a dedicated x86-64 Linux builder."""
import argparse
from pathlib import Path
import shlex
import subprocess
import sys


def run(command):
    return subprocess.run(command, check=True, text=True, capture_output=True).stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    builder = parser.add_mutually_exclusive_group()
    builder.add_argument("--wsl", help="Windows WSL builder distribution")
    builder.add_argument("--ssh", help="SSH destination for an existing Linux builder")
    parser.add_argument("--repo", help="absolute repository path on the SSH builder")
    parser.add_argument("--root", required=True, help="absolute guest root path on Linux")
    parser.add_argument("--output", required=True, help="new output directory on Linux")
    parser.add_argument("--desktop-provisioner", help="trusted Linux script that installs and enables GNOME in the target")
    parser.add_argument("--package-only", action="store_true", help="reuse a completed desktop-enabled LFS root")
    args = parser.parse_args()
    checkout = str(Path(__file__).resolve().parents[2])
    if args.ssh:
        if not args.repo:
            parser.error("--ssh requires --repo")
        checkout = args.repo
        prefix = ["ssh", "-t", "--", args.ssh]
    elif sys.platform == "win32":
        if not args.wsl:
            parser.error("Windows requires --wsl for a dedicated Linux builder")
        prefix = ["wsl.exe", "-d", args.wsl, "--exec"]
        checkout = run(prefix + ["wslpath", "-a", "-u", checkout])
    elif sys.platform == "linux" and not args.wsl:
        prefix = []
    else:
        parser.error("Use --ssh for an x86-64 Linux VM or remote builder")
    for path in (checkout, args.root, args.output, args.desktop_provisioner):
        if path is not None and not path.startswith("/"):
            parser.error("builder paths must be absolute Linux paths")
    if not args.package_only and not args.desktop_provisioner:
        parser.error("bootstrapping requires --desktop-provisioner for the BLFS desktop")
    command = ["bash", f"{checkout}/build/bootstrap/iso-pipeline.sh", args.root, args.output]
    if not args.package_only:
        command.append(args.desktop_provisioner)
    if args.ssh:
        command = [shlex.join(command)]
    return subprocess.call(prefix + command)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, subprocess.CalledProcessError) as error:
        print(getattr(error, "stderr", None) or str(error), file=sys.stderr)
        raise SystemExit(1)
