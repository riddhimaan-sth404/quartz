#!/usr/bin/env python3
"""Build the summary figure for the benchmark runs.

Reads benchmarks/results/ and writes benchmarks/summary-graph.png:
- top: stacked bars of actions blocked vs allowed per environment
  (Quartz comparison run when available, otherwise the kept runs)
- bottom: grouped timing bars for the five kept runs.

Everything is a bar graph; no heatmaps.
"""
from __future__ import annotations

import pathlib
import re

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = pathlib.Path(__file__).resolve().parent
FINAL = ROOT / "results" / "final"
COMPARISON = ROOT / "results" / "quartz-comparison" / "run-1"
OUT = ROOT / "summary-graph.png"
LEGS = [
    ("host", "Normal desktop"),
    ("podman", "App container"),
    ("kubernetes", "Hardened K8s pod"),
    ("quartz", "Quartz sandbox"),
]
LINE = re.compile(r"^(.*?)\s+=\s+(.*)$")
META = {
    "Check completed",
    "Total time for this check",
    "Finished the safety check",
    "Sandbox startup time",
    "Resource limits active",
    "You run as user number",
}
BLOCKED_C = "#2ec27e"
ALLOWED_C = "#e5a50a"


def parse(path: pathlib.Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.exists():
        return data
    for line in path.read_text(errors="replace").splitlines():
        match = LINE.match(line.strip())
        if match and match.group(1):
            data[match.group(1)] = match.group(2)
    return data


def counts(data: dict[str, str]) -> tuple[int, int]:
    blocked = sum(1 for v in data.values() if v.startswith("blocked"))
    allowed = sum(1 for v in data.values() if v.startswith("allowed"))
    return blocked, allowed


def main() -> int:
    runs = sorted(p for p in FINAL.glob("run-*") if p.is_dir())
    if not runs:
        raise SystemExit(f"no runs in {FINAL}")
    source = COMPARISON if COMPARISON.exists() else runs[-1]
    environments = [(leg, title, parse(source / f"{leg}.txt")) for leg, title in LEGS]
    environments = [e for e in environments if e[2]]

    fig = plt.figure(figsize=(14, 9), facecolor="#0b0f14")
    grid = fig.add_gridspec(2, 1, height_ratios=[1, 1], hspace=0.42)
    fig.suptitle(
        "Quartz safety check - what got blocked, and how long it took",
        color="#f4f4f5",
        fontsize=17,
        fontweight="bold",
        y=0.97,
    )

    ax = fig.add_subplot(grid[0])
    titles = [title for _, title, _ in environments]
    blocked = [counts(data)[0] for _, _, data in environments]
    allowed = [counts(data)[1] for _, _, data in environments]
    y = np.arange(len(environments))
    ax.barh(y, blocked, color=BLOCKED_C, label="blocked")
    ax.barh(y, allowed, left=blocked, color=ALLOWED_C, label="allowed")
    for i, (b, a) in enumerate(zip(blocked, allowed)):
        ax.text(b + a + 0.2, i, f"{b} blocked / {a} allowed", va="center",
                color="#d4d4d8", fontsize=10)
    ax.set_yticks(y, titles, color="#d4d4d8")
    ax.invert_yaxis()
    ax.set_xlim(0, max(b + a for b, a in zip(blocked, allowed)) + 5)
    ax.set_xlabel("number of actions", color="#a1a1aa")
    ax.set_title("What each place let the test program do", color="#f4f4f5", fontsize=13, pad=10)
    ax.set_facecolor("#0b0f14")
    ax.tick_params(colors="#71717a")
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("left", "bottom"):
        ax.spines[spine].set_color("#27272a")
    ax.legend(facecolor="#18181b", edgecolor="#27272a", labelcolor="#d4d4d8", loc="lower right")

    ax_time = fig.add_subplot(grid[1])
    width = 0.26
    xs = np.arange(len(runs))
    colors = ["#71717a", "#60a5fa", "#f472b6"]
    for offset, ((leg, title), color) in enumerate(zip(LEGS[:3], colors)):
        values = []
        for run in runs:
            raw = parse(run / f"{leg}.txt").get("Total time for this check", "0 ms").split()[0]
            try:
                values.append(float(raw))
            except ValueError:
                values.append(0.0)
        bars = ax_time.bar(xs + (offset - 1) * width, values, width, label=title, color=color)
        for bar, value in zip(bars, values):
            ax_time.text(bar.get_x() + bar.get_width() / 2, value + 20, f"{value:.0f}",
                         ha="center", va="bottom", color="#d4d4d8", fontsize=8)
    ax_time.set_xticks(xs, [p.name for p in runs], color="#a1a1aa")
    ax_time.set_ylabel("time (ms)", color="#a1a1aa")
    ax_time.set_title("How long one check took, five runs", color="#f4f4f5", fontsize=13, pad=10)
    ax_time.set_facecolor("#0b0f14")
    ax_time.tick_params(colors="#71717a")
    for spine in ("top", "right"):
        ax_time.spines[spine].set_visible(False)
    for spine in ("left", "bottom"):
        ax_time.spines[spine].set_color("#27272a")
    ax_time.legend(facecolor="#18181b", edgecolor="#27272a", labelcolor="#d4d4d8", loc="upper left")

    fig.savefig(OUT, dpi=150, facecolor=fig.get_facecolor(), bbox_inches="tight")
    print(f"graph: {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
