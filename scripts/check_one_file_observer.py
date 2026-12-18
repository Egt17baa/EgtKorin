#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Fails unless every FileObserver of the app's process feeds the watch's one event counter (decisions-7 §30.4).

The burst rule's reading (c) (decisions-7 §29, §33.1.2) holds only if the counter sees every event the process's one
inotify descriptor delivers. So, in product code (android/app/src, every source set except test*/androidTest*;
comments and string contents ignored):
- `FileObserver(` (a construction, or a class extending it) appears exactly once, in files/FileWatcher.kt;
- no alias of FileObserver (`import ... as`, a type alias, a `::FileObserver` reference);
- `BurstCounter(` is constructed only in files/BurstCounter.kt (its one `process` counter);
- FileWatcher's `burst` parameter defaults to `BurstCounter.process`, and no product code passes `burst =`;
- the observer's mask (the `val mask =` just before the construction) includes `FileObserver.MODIFY` (§33.1).
Exit 0 if all hold, 1 otherwise (findings on stderr). Standard library only.
"""
import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_no_listeners import strip_comments  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WATCHER = "android/app/src/main/kotlin/io/github/egt17baa/egtkorin/files/FileWatcher.kt"
COUNTER = "android/app/src/main/kotlin/io/github/egt17baa/egtkorin/files/BurstCounter.kt"
OBSERVER = re.compile(r"\bFileObserver\s*\(")
ALIAS = re.compile(r"\bFileObserver\s+as\b|\btypealias\s+\w+\s*=\s*[\w.]*\bFileObserver\b|::\s*FileObserver\b")
NEW_COUNTER = re.compile(r"\bBurstCounter\s*\(")
DEFAULT = re.compile(r"\bburst\s*:\s*BurstCounter\s*=\s*BurstCounter\.process\b")
CALL = re.compile(r"\bFileWatcher\s*\(")
PASSED = re.compile(r"\bburst\s*=")
MASK = re.compile(r"\bval\s+mask\s*=(.*?)\n\s*val\s", re.S)


def calls(code):
    """The argument text of each `FileWatcher(` call in [code] (to its matching parenthesis)."""
    for m in CALL.finditer(code):
        depth, i = 1, m.end()
        while i < len(code) and depth:
            depth += {"(": 1, ")": -1}.get(code[i], 0)
            i += 1
        yield code[m.end():i]


def check(files):
    """[files]: (relative path, text) of product sources. Returns the findings."""
    found, observers = [], []
    for name, text in files:
        code = strip_comments(text)
        for m in OBSERVER.finditer(code):
            observers.append((name, code, m.start()))
        if ALIAS.search(code):
            found.append("%s: an alias of FileObserver (use the real name)" % name)
        if name != COUNTER and NEW_COUNTER.search(code):
            found.append("%s: a BurstCounter other than BurstCounter.process" % name)
        if name != WATCHER and any(PASSED.search(args) for args in calls(code)):
            found.append("%s: passes FileWatcher its own burst counter" % name)
    if len(observers) != 1 or observers[0][0] != WATCHER:
        where = ", ".join(n for n, _, _ in observers) or "none"
        found.append("FileObserver must be constructed once, in %s (found: %s)" % (WATCHER, where))
    else:
        _, code, at = observers[0]
        masks = list(MASK.finditer(code[:at]))
        if not masks or "FileObserver.MODIFY" not in masks[-1].group(1):
            found.append("%s: the observer's mask lacks FileObserver.MODIFY" % WATCHER)
        if not DEFAULT.search(code):
            found.append("%s: burst must default to BurstCounter.process" % WATCHER)
    return found


def product_files(root):
    base = root / "android/app/src"
    for p in sorted(base.rglob("*")):
        sets = p.relative_to(base).parts[:1]
        if p.suffix in (".kt", ".java") and p.is_file() and sets and not sets[0].lower().startswith(("test", "androidtest")):
            yield str(p.relative_to(root)), p.read_text(encoding="utf-8", errors="replace")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=str(ROOT), help="repository root (default: this checkout)")
    args = ap.parse_args(argv)
    files = list(product_files(Path(args.root)))
    if not files:
        print("error: no source files found under %s" % args.root, file=sys.stderr)
        return 1
    found = check(files)
    for f in found:
        print("error: %s" % f, file=sys.stderr)
    if found:
        return 1
    print("ok: %d source files, one FileObserver, one counter" % len(files))
    return 0


if __name__ == "__main__":
    sys.exit(main())
