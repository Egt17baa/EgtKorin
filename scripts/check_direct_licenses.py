#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Fail if any direct dependency of a workspace member has a disallowed licence."""
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# Licences a direct dependency may be used under.
USABLE = {"MIT", "Apache-2.0"}


def allowed(lic: str) -> bool:
    """True for an SPDX expression that is MIT, Apache-2.0, or a pure disjunction (`A OR B ...`)
    offering one of them, so the dependency can be used under MIT or Apache-2.0 alone (e.g.
    rustix: `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`). Conjunctions and
    parentheses are rejected."""
    if "(" in lic or ")" in lic or " AND " in f" {lic} ":
        return False
    options = [o.strip() for o in lic.split(" OR ")]
    return all(options) and any(o in USABLE for o in options)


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
        if not allowed(lic):
            bad.append((p["name"], lic or "<none>"))
    if bad:
        for name, lic in sorted(bad):
            print(f"FAIL: {name}: {lic}", file=sys.stderr)
        return 1
    print(f"OK: {len(direct)} direct dependencies checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
