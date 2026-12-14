#!/bin/sh
# Execute one build command through a GUI Polkit authorization prompt.
# The prompt is shown for every invocation; credentials are never stored by
# the Quartz build scripts.
set -eu

if [ "$(id -u)" -eq 0 ]; then
    exec "$@"
fi

if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
    if command -v pkexec >/dev/null 2>&1; then
        exec pkexec "$@"
    fi
fi

printf 'GUI authentication unavailable (no display and no pkexec).\n' >&2
exit 126
