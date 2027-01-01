#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The small signed lists folder of the emulator tests (Plan 5c Task 24).

CI makes it in the same run that uses it, signs it with a throwaway key and dates it now, so the tests never depend on
a publication or on how many days passed; it is never committed. The debug APK of the emulator job is built from it
through `-PlistsSnapshotDir` (the ordinary verification, against that key), and never any APK that leaves the job.

Lists: `ads` and `trackers` are the project's own (`data/lists`, whose names the filter tests ask for); `phishing` holds
the made-up `phishing-ejemplo.test`, `shorteners` the made-up `corto.test`, `hosting` and `hashes` made-up entries, and
`stalkerware` made-up files and the pairs of MADE_UP_PAIRS (package_certificate.py). No
`malware`, as in the published release (the manifest does not name it). `psl` is left out: Public Suffix List data is
always copyleft, and these lists come with no source to attach, so the test adds its own made-up one on the device
(E2eCheckLists.kt).

Usage: make_test_lists.py --korin <cli> --secret <key> --out <dir>. Prints kinds, counts and sizes, never a domain.
Standard library only.
"""
import argparse
import datetime
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_certificate  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OWN_LISTS = ROOT / "data" / "lists"
OWN_SOURCE = {"name": "EgtKorin test list (made up)", "url": "https://github.com/Egt17baa/EgtKorin",
              "license": "Apache-2.0"}
# The kinds of a file compiled from domains; `hashes` and `stalkerware` are KHS1 and `psl` KPS1 (docs/formats.md).
EXTENSIONS = {"hashes": "khs", "stalkerware": "khs", "psl": "kps"}
MADE_UP = {
    "phishing": ["phishing-ejemplo.test", "phishing-otro-ejemplo.test"],
    "shorteners": ["corto.test"],
    "hosting": ["alojamiento-ejemplo.test"],
}
MADE_UP_HASHES = 16
MADE_UP_SPY_FILES = 4
# (package, SHA-1 of the certificate): the vectors of docs/formats.md.
MADE_UP_PAIRS = (("com.example.vector", "9ba9a0d0cbbc7be91ad484176ed38f58d8a339e0"),
                 ("com.example.vector", "90097a76c62a20394a45646b996233d16e79e295"))


class ListsError(Exception):
    """The folder could not be made."""


def run_korin(korin, *args):
    done = subprocess.run([str(korin), *map(str, args)], capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise ListsError("korin %s %s: %s" % (args[0], args[1], done.stderr.strip()[:300]))
    return done.stdout


def compile_domains(korin, domains, out):
    """Compiles [domains] (an iterable of names) into the KFL2 file [out] with `korin lists compile`."""
    with tempfile.TemporaryDirectory(prefix="test-lists-") as tmp:
        text = Path(tmp) / "domains.txt"
        with open(text, "w", encoding="ascii") as f:
            f.writelines(name + "\n" for name in domains)
        run_korin(korin, "lists", "compile", "--format", "domains", "--out", out, text)


def made_up_hashes(what, count):
    return [hashlib.sha256(b"egtkorin test %s %d" % (what, i)).hexdigest() for i in range(count)]


def compile_hashes(korin, values, out):
    with tempfile.TemporaryDirectory(prefix="test-lists-") as tmp:
        text = Path(tmp) / "hashes.txt"
        text.write_text("".join(v + "\n" for v in values), encoding="ascii")
        run_korin(korin, "hashes", "compile", "--out", out, text)


def write_psl(rules, out):
    """The KPS1 file of [rules]: the header, then the rules sorted by bytes and unique."""
    lines = sorted({r.encode("ascii") for r in rules})
    Path(out).write_bytes(b"KPS1\n" + b"".join(line + b"\n" for line in lines))


def write_signed(korin, secret, files, out, now=None):
    """Writes into the new folder [out] each list of [files] (kind -> compiled file) under its published name, and
    their manifest dated [now] (default: this moment) and signed with [secret]. Returns {kind: size}."""
    out = Path(out)
    if out.exists() and any(out.iterdir()):
        raise ListsError("%s is not empty" % out)
    out.mkdir(parents=True, exist_ok=True)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    lists, sizes = [], {}
    for kind, path in files.items():
        data = Path(path).read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        name = "%s-%s.%s" % (kind, sha[:16], EXTENSIONS.get(kind, "kfl"))
        shutil.copyfile(path, out / name)
        lists.append({"id": kind, "kind": kind, "file": name, "sha256": sha, "size": len(data),
                      "sources": [dict(OWN_SOURCE)]})
        sizes[kind] = len(data)
    manifest = out / "manifest.json"
    manifest.write_text(json.dumps({"format": 1, "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "lists": lists},
                                   indent=2) + "\n", encoding="ascii")
    run_korin(korin, "manifest", "check", manifest, "--max-future-hours", "1")
    run_korin(korin, "manifest", "sign", "--secret", secret, "--out", out / "manifest.sig", manifest)
    return sizes


def own_names(path):
    """The names of one of the project's own lists (`#` starts a comment)."""
    names = (line.split("#", 1)[0].strip() for line in Path(path).read_text(encoding="ascii").splitlines())
    return [n for n in names if n]


def make(korin, secret, out, now=None):
    """The small folder; returns {kind: size}."""
    with tempfile.TemporaryDirectory(prefix="test-lists-") as tmp:
        tmp = Path(tmp)
        domains = {"ads": own_names(OWN_LISTS / "ads.txt"), "trackers": own_names(OWN_LISTS / "trackers.txt"), **MADE_UP}
        files = {}
        for kind, names in domains.items():
            files[kind] = tmp / kind
            compile_domains(korin, names, files[kind])
        files["hashes"] = tmp / "hashes"
        compile_hashes(korin, made_up_hashes(b"hash", MADE_UP_HASHES), files["hashes"])
        files["stalkerware"] = tmp / "stalkerware"
        compile_hashes(korin, made_up_hashes(b"file", MADE_UP_SPY_FILES)
                       + [package_certificate.value(*pair) for pair in MADE_UP_PAIRS], files["stalkerware"])
        return write_signed(korin, secret, files, out, now)


def report(sizes, out=print):
    for kind, size in sizes.items():
        out("list %s: %d bytes" % (kind, size))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--korin", required=True, help="the korin CLI")
    ap.add_argument("--secret", required=True, help="the throwaway secret key (`korin keygen`)")
    ap.add_argument("--out", required=True, help="the folder to make (new or empty)")
    args = ap.parse_args(argv)
    try:
        report(make(args.korin, args.secret, args.out))
    except (ListsError, OSError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
