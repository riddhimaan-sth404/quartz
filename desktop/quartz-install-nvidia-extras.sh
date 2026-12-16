#!/usr/bin/env bash
# Install full NVIDIA compute/NGX/OptiX/CUDA extras when the system is online.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root via pkexec or sudo." >&2; exit 1; }
pacman -Sy --noconfirm --needed nvidia-utils cuda
rm -f /var/lib/quartz/nvidia-compute-pending
