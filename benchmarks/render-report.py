#!/usr/bin/env python3
"""Turn a benchmark result folder into a plain-language Markdown report.

Usage: render-report.py <results-dir>
"""
from __future__ import annotations

import pathlib
import re
import sys

LEG_TITLES = [
    ("host", "Your normal desktop"),
    ("podman", "A normal app container"),
    ("kubernetes", "A locked-down Kubernetes pod"),
    ("quartz", "The Quartz sandbox"),
]
META = {"Check completed", "Total time for this check", "Finished the safety check"}
LINE = re.compile(r"^(.*?)\s+=\s+(.*)$")


def parse(path: pathlib.Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.exists():
        return data
    for line in path.read_text(errors="replace").splitlines():
        match = LINE.match(line.strip())
        if match and match.group(1):
            data[match.group(1)] = match.group(2)
    return data


def main() -> int:
    outdir = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    legs_meta = [
        (name, title) for name, title in LEG_TITLES if (outdir / f"{name}.txt").exists()
    ]
    if not legs_meta:
        print(f"No benchmark results found in {outdir}")
        return 1
    legs = {name: parse(outdir / f"{name}.txt") for name, _ in legs_meta}

    keys: list[str] = []
    for name, _ in legs_meta:
        for key in legs[name]:
            if key not in META and key not in keys:
                keys.append(key)

    print("# Quartz safety check\n")
    print(f"Results: `{outdir}`\n")
    print("The same small test program ran in each place. `allowed` means the")
    print("program could do the action; `blocked` means the system stopped it.\n")
    print("| What the program tried | " + " | ".join(title for _, title in legs_meta) + " |")
    print("|---|" + "---|" * len(legs_meta))
    for key in keys:
        row = [legs[name].get(key, "-") for name, _ in legs_meta]
        print(f"| {key} | " + " | ".join(row) + " |")

    print("\n## How long it took\n")
    print("| Place | Time |")
    print("|---|---|")
    for name, title in legs_meta:
        print(f"| {title} | {legs[name].get('Total time for this check', '-')} |")

    if "quartz" in legs:
        risky = [
            key
            for key in keys
            if legs["quartz"].get(key, "").startswith("allowed")
            and key != "Write a file in /tmp"
        ]
        print("\n## Quartz verdict\n")
        if "Finished the safety check" not in legs["quartz"]:
            print("The Quartz run did not finish; see `quartz.log` in this folder.")
        elif risky:
            print("Quartz still allowed: " + ", ".join(risky))
        else:
            print("Quartz blocked everything the normal desktop allowed, except writing in `/tmp`.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
