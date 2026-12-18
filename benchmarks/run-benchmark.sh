#!/usr/bin/env bash
# Quartz isolation benchmark: host vs OCI container vs Kubernetes pod
# manifest vs a real Quartz Domain.
#
# Every leg runs the same unprivileged probe (benchmarks/probe.sh) and records
# what the environment actually allows. Results land in benchmarks/results/.
set -uo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
stamp=$(date +%Y%m%d-%H%M%S)
outdir=${1:-$repo/benchmarks/results/$stamp}
mkdir -p "$outdir"

probe=/tmp/quartz-bench-probe.sh
sed "s|@HOSTDIR@|$HOME|g" "$repo/benchmarks/probe.sh" >"$probe"
chmod 0755 "$probe"

run_leg() {
    local name=$1
    shift
    local start end
    start=$(date +%s%N)
    if "$@" >"$outdir/$name.txt" 2>&1; then
        echo "Check completed = yes" >>"$outdir/$name.txt"
    else
        echo "Check completed = no (the check itself failed)" >>"$outdir/$name.txt"
    fi
    end=$(date +%s%N)
    echo "Total time for this check = $(((end - start) / 1000000)) ms" >>"$outdir/$name.txt"
}

echo "== Quartz safety check: $outdir =="
echo
echo "== Where: your normal desktop (no sandbox) =="
run_leg host sh "$probe"

if command -v podman >/dev/null 2>&1; then
    echo "== Where: a normal app container (Podman) =="
    podman build --network host -q -t quartz-bench -f "$repo/benchmarks/container/Containerfile" \
        "$repo/benchmarks/container" >/dev/null 2>&1 ||
        podman build --network host -t quartz-bench -f "$repo/benchmarks/container/Containerfile" "$repo/benchmarks/container"
    run_leg podman podman run --rm --security-opt label=disable \
        -v "$probe:/probe.sh:ro" quartz-bench sh /probe.sh

    echo "== Where: a locked-down Kubernetes pod =="
    # Deliver the probe as a Kubernetes ConfigMap, exactly as a real cluster
    # would, instead of relying on SELinux-relabelled hostPath mounts.
    {
        echo "apiVersion: v1"
        echo "kind: ConfigMap"
        echo "metadata:"
        echo "  name: bench-probe"
        echo "data:"
        echo "  probe.sh: |"
        sed 's/^/    /' "$probe"
    } >/tmp/quartz-bench-configmap.yaml
    podman pod rm -f quartz-bench >/dev/null 2>&1
    start=$(date +%s%N)
    if podman play kube --configmap /tmp/quartz-bench-configmap.yaml \
        "$repo/benchmarks/k8s/bench-pod.yaml" >/dev/null 2>&1; then
        for _ in $(seq 1 90); do
            status=$(podman inspect -f '{{.State.Status}}' quartz-bench-probe 2>/dev/null || true)
            [ "$status" = "exited" ] && break
            sleep 1
        done
        podman logs quartz-bench-probe >"$outdir/kubernetes.txt" 2>&1
        echo "Check completed = yes" >>"$outdir/kubernetes.txt"
        podman pod rm -f quartz-bench >/dev/null 2>&1
    else
        echo "Check completed = no (Kubernetes player unavailable)" >"$outdir/kubernetes.txt"
    fi
    end=$(date +%s%N)
    echo "Total time for this check = $(((end - start) / 1000000)) ms" >>"$outdir/kubernetes.txt"
else
    echo "Check completed = no (Podman not installed)" >"$outdir/podman.txt"
    echo "Check completed = no (Podman not installed)" >"$outdir/kubernetes.txt"
fi

echo "== Where: the Quartz sandbox =="
if [ "${QUARTZ_BENCH_NO_QUARTZ:-0}" = "1" ]; then
    echo "The Quartz sandbox check is skipped in this run."
else
    rm -f /tmp/quartz-bench-quartz.out
    QUARTZ_BENCH_PROBE="$probe" QUARTZ_BENCH_OUT=/tmp/quartz-bench-quartz.out \
        cargo test -q -p quartz-invariant-tests --test benchmark_isolation -- --nocapture \
        >"$outdir/quartz.log" 2>&1
    if [ -f /tmp/quartz-bench-quartz.out ]; then
        cp /tmp/quartz-bench-quartz.out "$outdir/quartz.txt"
        echo "Check completed = yes" >>"$outdir/quartz.txt"
    else
        echo "Check completed = no (see quartz.log)" >"$outdir/quartz.txt"
    fi
fi

echo
python3 "$repo/benchmarks/render-report.py" "$outdir" | tee "$outdir/REPORT.md"
echo
echo "Raw results: $outdir"
