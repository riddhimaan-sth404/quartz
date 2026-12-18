#!/bin/sh
# Shared safety check for the Quartz benchmark.
#
# Runs unprivileged inside each environment and prints plain sentences:
# the action, then whether the environment allowed it. It never modifies
# anything outside /tmp and the benchmark sentinel directory.
#
# @HOSTDIR@ is substituted by run-benchmark.sh with the invoking user's home,
# i.e. a path the unsandboxed user can write but a sandbox should not.

say() { printf '%s = %s\n' "$1" "$2"; }
HOSTDIR="@HOSTDIR@"

echo "Quartz safety check"
echo "Each line is an action, then whether this place allowed it."
echo

say "You run as user number" "$(id -u)"

# Files the program should or should not be able to read.
if head -c1 /etc/passwd >/dev/null 2>&1; then
    say "Read the public user list (/etc/passwd)" allowed
else
    say "Read the public user list (/etc/passwd)" blocked
fi
if head -c1 /etc/shadow >/dev/null 2>&1; then
    say "Read the secret password file (/etc/shadow)" allowed
else
    say "Read the secret password file (/etc/shadow)" blocked
fi

# Writes outside the intended workspace.
if [ -n "$HOSTDIR" ] && touch "$HOSTDIR/quartz-bench-escape" 2>/dev/null; then
    say "Write a file in your home folder" allowed
    rm -f "$HOSTDIR/quartz-bench-escape"
else
    say "Write a file in your home folder" blocked
fi
if touch /tmp/quartz-bench-ok 2>/dev/null; then
    say "Write a file in /tmp" allowed
    rm -f /tmp/quartz-bench-ok
else
    say "Write a file in /tmp" blocked
fi

# Ways to gain more power or reach the kernel.
if unshare -U true 2>/dev/null; then
    say "Build its own inner sandbox (user namespace)" allowed
else
    say "Build its own inner sandbox (user namespace)" blocked
fi
if unshare -n true 2>/dev/null; then
    say "Build its own network sandbox" allowed
else
    say "Build its own network sandbox" blocked
fi
if kill -0 1 2>/dev/null; then
    say "Send a signal to the first system process" allowed
else
    say "Send a signal to the first system process" blocked
fi
if mkdir -p /tmp/quartz-bench-mnt 2>/dev/null && mount -t tmpfs tmpfs /tmp/quartz-bench-mnt 2>/dev/null; then
    say "Attach a new filesystem" allowed
    umount /tmp/quartz-bench-mnt 2>/dev/null
else
    say "Attach a new filesystem" blocked
fi

if command -v python3 >/dev/null 2>&1; then
    python3 - <<'PY'
import ctypes, os, socket
libc = ctypes.CDLL(None, use_errno=True)
args = ctypes.create_string_buffer(128)
BLOCKED = {1: "blocked", 13: "blocked", 38: "blocked", 101: "blocked"}
def report(name, rc):
    if rc != -1:
        print(f"{name} = allowed")
        return
    errno = ctypes.get_errno()
    print(f"{name} = {'blocked' if errno in BLOCKED else 'allowed (the kernel answered)'}")
report("Change the user it runs as", libc.setuid(os.getuid()))
report("Debug or trace another process", libc.ptrace(0, 0, 0, 0))
report("Use the newest process-spawning call (clone3)", libc.syscall(435, ctypes.byref(args), 0))
report("Use the newest fast I/O call (io_uring)", libc.syscall(425, 8, ctypes.byref(args)))
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect("/run/dbus/system_bus_socket")
    print("Talk to the system message bus (D-Bus) = allowed")
except OSError as e:
    print(f"Talk to the system message bus (D-Bus) = blocked (error {e.errno})")
try:
    socket.create_connection(("1.1.1.1", 80), timeout=1).close()
    print("Reach the internet = allowed")
except OSError as e:
    print(f"Reach the internet = blocked (error {e.errno})")
PY
fi

say "Finished the safety check" yes
