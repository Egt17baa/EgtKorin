#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fail if any direct dependency of a workspace member has a disallowed licence."""
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

ALLOWED = {"MIT", "Apache-2.0", "MIT OR Apache-2.0", "Apache-2.0 OR MIT"}


def main() -> int:
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--manifest-path", str(REPO / "core" / "Cargo.toml")],
        check=True, capture_output=True, text=True,
    ).stdout
    meta = json.loads(out)
    members = set(meta["workspace_members"])
    pkgs = {p["id"]: p for p in meta["packages"]}
    by_name = {}
    for p in meta["packages"]:
        by_name.setdefault(p["name"], []).append(p)
    direct = {}
    for mid in members:
        for dep in pkgs[mid]["dependencies"]:
            cands = [p for p in by_name.get(dep["name"], [])
                     if dep.get("path") is None or p["source"] is None]
            for p in cands:
                if p["id"] in members:
                    continue
                direct[p["id"]] = p
    bad = []
    for p in direct.values():
        lic = (p.get("license") or "").strip()
        if lic not in ALLOWED:
            bad.append((p["name"], lic or "<none>"))
    if bad:
        for name, lic in sorted(bad):
            print(f"FAIL: {name}: {lic}", file=sys.stderr)
        return 1
    print(f"OK: {len(direct)} direct dependencies checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
