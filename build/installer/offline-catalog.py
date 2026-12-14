#!/usr/bin/env python3
"""Summarize the software bundled on an offline installation medium.

The full desktop store ships inside the installation payload. Reading its
profile manifests at ISO build time lets the installer show people exactly
what they get before they erase a disk - without unpacking the payload.

Usage: offline-catalog.py <assembled-root> <output-json>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    root = Path(argv[1])
    output = Path(argv[2])
    profiles_dir = root / "var/lib/quartz/store/profiles"
    profiles = []
    package_count = 0
    for path in sorted(profiles_dir.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        packages = data.get("packages")
        if not isinstance(packages, dict) or not packages:
            continue
        names = sorted(packages)
        profiles.append(
            {
                "name": str(data.get("name") or path.stem),
                "layer": data.get("layer", "UserApp"),
                "packages": names,
            }
        )
        package_count += len(names)
    catalog = {
        "version": 1,
        "package_count": package_count,
        "profiles": profiles,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
    print(f"offline catalog: {len(profiles)} profile(s), {package_count} package(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
