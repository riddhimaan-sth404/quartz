#!/usr/bin/env bash
# Compatibility entrypoint. Quartz now bootstraps a date-pinned Arch Linux root.
exec bash "$(cd "$(dirname "$0")" && pwd)/build-quartz-arch-root.sh" "$@"
