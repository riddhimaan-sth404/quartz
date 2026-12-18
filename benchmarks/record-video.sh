#!/usr/bin/env bash
# Record benchmark runs and render each session to an MP4.
#
# Uses script(1) to capture the actual terminal session (no display required),
# then renders the transcript to video with ffmpeg.
#
# Environment:
#   QUARTZ_BENCH_REPEATS    number of runs (default 1)
#   QUARTZ_BENCH_NO_QUARTZ  1 to skip the Quartz sandbox leg (default 0)
#   QUARTZ_BENCH_KEEP_ALL   1 to keep and render every run separately (default 0:
#                          keep only the last run)
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
stamp=$(date +%Y%m%d-%H%M%S)
base=${1:-$repo/benchmarks/results/$stamp}
repeats=${QUARTZ_BENCH_REPEATS:-1}
no_quartz=${QUARTZ_BENCH_NO_QUARTZ:-0}
keep_all=${QUARTZ_BENCH_KEEP_ALL:-0}
mkdir -p "$base"

# Recordings live in a private scratch directory, never in a hardcoded path.
workdir=$(mktemp -d "${QUARTZ_BENCH_TMPDIR:-${TMPDIR:-/tmp}}/quartz-bench-session.XXXXXX")
if [ "${QUARTZ_BENCH_KEEP_WORK:-0}" != "1" ]; then
    trap 'rm -rf -- "$workdir"' EXIT
fi

if [ "$keep_all" = "1" ]; then
    for i in $(seq 1 "$repeats"); do
        typescript=$workdir/session-$i.typescript
        echo "== recording run $i of $repeats =="
        inner="QUARTZ_BENCH_NO_QUARTZ=$no_quartz \"$repo/benchmarks/run-benchmark.sh\" \"$base/run-$i\""
        script -q -e -c "$inner" "$typescript" >/dev/null ||
            echo "warning: run $i exited non-zero" >&2
        python3 "$repo/benchmarks/render-video.py" \
            "$typescript" "$base/run-$i/quartz-safety-check.mp4" "${2:-}"
    done
    echo "kept: $repeats separate runs in $base"
else
    typescript=$workdir/session.typescript
    inner="for i in \$(seq 1 $repeats); do echo; echo \"########## run \$i of $repeats ##########\"; QUARTZ_BENCH_NO_QUARTZ=$no_quartz \"$repo/benchmarks/run-benchmark.sh\" \"$base/run-\$i\"; done"
    script -q -e -c "$inner" "$typescript" >/dev/null ||
        echo "warning: recorded session exited non-zero" >&2

    last=$base/run-$repeats
    python3 "$repo/benchmarks/render-video.py" \
        "$typescript" "$last/quartz-safety-check.mp4" "${2:-}"

    # Keep only this run.
    for dir in "$base"/run-*; do
        [ "$dir" = "$last" ] || rm -rf "$dir"
    done
    echo "kept: $last"
fi
