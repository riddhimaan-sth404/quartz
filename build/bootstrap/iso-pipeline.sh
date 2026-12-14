#!/usr/bin/env bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
root=${1:?Missing guest root}
out=${2:?Missing output directory}
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo "Use an x86-64 Linux builder." >&2; exit 1; }
[[ ! -e $out ]] || { echo "Choose a new output directory." >&2; exit 1; }
if [[ $# == 3 ]]; then
    [[ $EUID != 0 && -f $3 ]] || { echo "Run as a builder user and supply a desktop provisioner." >&2; exit 1; }
    sudo mkdir -p -- "$root"
    LFS="$root" bash "$repo/build/bootstrap/build-lfs-base.sh"
    # The provisioner receives an offline LFS root and manages any mounts it needs.
    sudo bash "$3" "$(realpath -e "$root")"
fi
priv=()
if (( EUID )); then priv=(sudo); fi
kernel=$(bash "$repo/build/bootstrap/build-iso-kernel.sh")
if [[ -f "$repo/build/images/build-hybrid-iso.sh" ]]; then
    exec "${priv[@]}" bash "$repo/build/images/build-hybrid-iso.sh" "$root" "$out" "$kernel"
fi
exec "${priv[@]}" bash "$repo/build/images/build-iso.sh" "$root" "$out" "$kernel"
