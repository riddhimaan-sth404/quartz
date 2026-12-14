#!/bin/sh
# Safe, allowlisted CPU governor and turbo/boost tuning helper for Quartz Controls.
# Intended to be invoked via pkexec from the GNOME Shell top-bar extension.
set -eu

action="${1:-status}"
value="${2:-}"

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

read_first() {
    for p in "$@"; do
        if [ -r "$p" ]; then
            cat "$p"
            return 0
        fi
    done
    return 1
}

case "$action" in
    status)
        gov=$(read_first /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor || printf 'unknown')
        max_khz=$(read_first /sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq || printf '0')
        cur_khz=$(read_first /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq || printf '0')
        boost="unsupported"
        if [ -r /sys/devices/system/cpu/intel_pstate/no_turbo ]; then
            nt=$(cat /sys/devices/system/cpu/intel_pstate/no_turbo)
            [ "$nt" = "0" ] && boost="on" || boost="off"
        elif [ -r /sys/devices/system/cpu/cpufreq/boost ]; then
            b=$(cat /sys/devices/system/cpu/cpufreq/boost)
            [ "$b" = "1" ] && boost="on" || boost="off"
        fi
        printf 'governor=%s boost=%s cur_khz=%s max_khz=%s\n' "$gov" "$boost" "$cur_khz" "$max_khz"
        ;;
    governor)
        case "$value" in
            performance|powersave|schedutil|ondemand|conservative) ;;
            *) die "Unsupported governor: $value" ;;
        esac
        applied=0
        for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
            [ -w "$g" ] || continue
            printf '%s\n' "$value" >"$g"
            applied=$((applied + 1))
        done
        [ "$applied" -gt 0 ] || die "No writable cpufreq scaling_governor found."
        printf 'Applied governor %s to %d CPU(s)\n' "$value" "$applied"
        ;;
    boost)
        case "$value" in
            on|off) ;;
            *) die "Expected on or off" ;;
        esac
        if [ -w /sys/devices/system/cpu/intel_pstate/no_turbo ]; then
            [ "$value" = "on" ] && printf '0\n' >/sys/devices/system/cpu/intel_pstate/no_turbo || printf '1\n' >/sys/devices/system/cpu/intel_pstate/no_turbo
        elif [ -w /sys/devices/system/cpu/cpufreq/boost ]; then
            [ "$value" = "on" ] && printf '1\n' >/sys/devices/system/cpu/cpufreq/boost || printf '0\n' >/sys/devices/system/cpu/cpufreq/boost
        else
            die "Turbo/boost control is not exposed by this CPU/kernel."
        fi
        printf 'Set CPU boost %s\n' "$value"
        ;;
    *)
        die "Usage: $0 status | governor <name> | boost <on|off>"
        ;;
esac
