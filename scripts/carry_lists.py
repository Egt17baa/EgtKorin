#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""A list whose source is down keeps the file already published, with its own date, and the others go out (lists.yml).

By kind, never by source: with a source that was in the last publication and cannot be downloaded today, its kind is not
built again without it. The file of the last publication is published again as it is, and the manifest says in `carried`
the date of the manifest that first had it (docs/formats.md). Never an old download built as if it were of today.
At most MAX_AGE; over it the source is treated as any other held one.

It is not kept, and the kind is withheld, when something may have to leave the list since then: any change in the
project's own data (withdrawals, never-block, exceptions, sources, licences, keys: inputs_digest), a source of the list
that is held for anything else, a name that a danger list may no longer have, or anything that cannot be read.
The public suffixes, the popularity list, what others subtract and the kinds that stand apart are never kept.

WRITE_CARRIED is off: until the app that reads `carried` is published nothing here writes it, and publish_lists.py
refuses a manifest that has it.

`names`: the files of the release that `apply` will need, one per line. `apply`: after `korin lists build`, over its
output and its report. `whole`: whether the publication of today leaves nothing for the second run of the day. They print kinds and dates only. Standard library only.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_publish  # noqa: E402
import strict_json  # noqa: E402

WRITE_CARRIED = False
MAX_AGE = datetime.timedelta(days=7)  # MAX_CARRIED_SECONDS of the engine (manifest.rs)
# In the order of the manifest (build.rs KINDS).
KINDS = ("ads", "trackers", "phishing", "malware", "hashes", "stalkerware", "shorteners", "hosting", "psl")
# `psl` checks all the others. The names that `stalkerware` leaves out come from its own source: with it down nobody
# knows whether they changed.
KEPT_KINDS = ("ads", "trackers", "phishing", "malware", "hashes", "shorteners", "hosting")
DANGER_KINDS = ("phishing", "malware")
UNREACHABLE = "unreachable"
INPUTS_LINE = re.compile(r"inputs sha256=([0-9a-f]{64})")
KEPT_LINE = re.compile(r"kept ([a-z]{1,16}) generated_at=([0-9TZ:-]{20})")
LICENCE_PRINTS = "docs/legal/huellas-de-licencias.json"


class CarryError(Exception):
    """Nothing can be built on this: the run stops."""


def parse_time(text):
    """A `generated_at` of a manifest, or ValueError."""
    if not isinstance(text, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", text):
        raise ValueError("not a date of a manifest")
    return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)


def carried_dates(manifest):
    """{kind: generated_at} of the `carried` of a parsed manifest. ValueError if it is not as docs/formats.md says; its
    dates are compared with the manifest's in problems()."""
    items = manifest.get("carried", [])
    if not isinstance(items, list):
        raise ValueError("carried")
    out = {}
    for item in items:
        if not isinstance(item, dict) or set(item) != {"kind", "generated_at"} or item["kind"] not in KINDS \
                or item["kind"] in out:
            raise ValueError("carried")
        parse_time(item["generated_at"])
        out[item["kind"]] = item["generated_at"]
    return out


def date_of(manifest, kind):
    """The date of the data of a list of a parsed manifest: that of its `carried`, or the manifest's."""
    return carried_dates(manifest).get(kind, manifest["generated_at"])


def entry_of(manifest, kind):
    """The list entry of a kind, or None."""
    return next((l for l in manifest["lists"] if l["kind"] == kind), None)


def problems(manifest, previous, build_out):
    """Why the `carried` of a parsed manifest cannot be published, [] if it can: each is in the previous manifest with
    the same file, its date is the one that list had there and no other, it is at most MAX_AGE old, and the report of
    the build says the same lists. `previous`: the parsed manifest verified in this run, or None."""
    try:
        carried = carried_dates(manifest)
        said = dict(m.groups() for m in map(KEPT_LINE.fullmatch, (build_out or "").split("\n")) if m)
        if said != carried:
            return ["carried: the report of the build says other lists"]
        if not carried:
            return []
        if not WRITE_CARRIED:
            return ["carried: it is not written yet"]
        if previous is None:
            return ["carried: without a verified previous manifest no list can be kept"]
        now = parse_time(manifest["generated_at"])
        out = []
        for kind, at in carried.items():
            old, new = entry_of(previous, kind), entry_of(manifest, kind)
            if kind not in KEPT_KINDS or new is None or new != old:
                out.append("carried %s: it is not the list of the previous publication" % kind)
            elif kind in previous.get("incomplete", []) and kind not in manifest.get("incomplete", []):
                out.append("carried %s: it was published incomplete, and that is not said" % kind)
            elif at != date_of(previous, kind):
                out.append("carried %s: its date is not the one it was published with" % kind)
            elif not datetime.timedelta(0) < now - parse_time(at) <= MAX_AGE:
                out.append("carried %s: too old, or not older than the manifest" % kind)
        return out
    except (ValueError, KeyError, TypeError):
        return ["carried: unreadable"]


def inputs_digest(root):
    """SHA-256 over every file of data/ (own lists, sources with their licences, public keys) and the reviewed prints
    of the licences: whatever is taken out of a list, or stops one, is written there."""
    root, h = Path(root), hashlib.sha256()
    files = sorted(p.relative_to(root).as_posix() for p in (root / "data").rglob("*") if p.is_file())
    for name in files + [LICENCE_PRINTS]:
        h.update(("%s %s\n" % (name, hashlib.sha256((root / name).read_bytes()).hexdigest())).encode())
    return h.hexdigest()


class Before:
    """The last publication, verified by korin in this run: its manifest and the build.out bound to it."""

    def __init__(self, directory):
        d = Path(directory)
        raw, text = (d / "manifest.json").read_bytes(), (d / "build.out").read_text(encoding="utf-8")
        if plan_publish.check_sources(text, raw)[0] is None:
            raise ValueError("build.out")
        self.manifest = strict_json.load_manifest(raw)
        self.lines = text.split("\n")
        self.carried = carried_dates(self.manifest)
        self.digests = [m.group(1) for m in map(INPUTS_LINE.fullmatch, self.lines) if m]
        self.held = {l.split(" ")[1] for l in self.lines if l.startswith("held ")}
        self.known = {l.split(" ")[1] for l in self.lines if l.startswith("source ")}


def read_holds(text):
    return dict(l.split(":", 1) for l in text.splitlines() if l)


def down_kinds(sources, holds, before):
    """The kinds with a source that gave data to the last publication and cannot be downloaded today."""
    return [k for k in KEPT_KINDS if entry_of(before.manifest, k) is not None and any(
        s["kind"] == k and holds.get(s["id"]) == UNREACHABLE and s["id"] in before.known - before.held for s in sources)]


def in_time(before, kind, now):
    return now - parse_time(date_of(before.manifest, kind)) <= MAX_AGE


def can_be_kept(kind, sources, holds, before, digest, held_today, dated):
    """Whether nothing that is known had to leave the list since it was published. `dated`: the danger sources whose
    upstream date is known, which publish_lists.py asks of every one in the manifest."""
    if before.digests != [digest]:
        return False
    named = {(s["name"], s["url"]) for s in entry_of(before.manifest, kind)["sources"]}
    gave = {s["id"] for s in sources if s["kind"] == kind and (s["name"], s["url"]) in named}
    return (all(holds.get(i) == UNREACHABLE for i in gave & (set(holds) | held_today))
            and (kind not in DANGER_KINDS or gave <= dated))


def own_lines(lines, kind, ids):
    """The lines of a report that say what the list of `kind` was made of."""
    starts = tuple("%s %s" % (w, i) for w in ("source", "held", "held-baseline") for i in ids)
    return [l for l in lines if " ".join(l.split(" ")[:2]) in starts + ("whole " + kind, "kind_withheld " + kind)
            or l.startswith(kind + " entries=")]


def apply(out, report, before, sources, holds, digest, dated, file_of, is_clean, dump=None):
    """`out`: the directory `korin lists build` wrote, `dump`: that of its dumps; `report`: its output. Returns the report of what is published.
    `file_of(name)`: the bytes of a file of the last publication, or None; `is_clean(kind, bytes)`: whether a danger
    list has none of today's reference names. `before`: None with no publication to compare with."""
    out = Path(out)
    lines = report.rstrip("\n").split("\n") + ["inputs sha256=%s" % digest]
    if not WRITE_CARRIED or before is None:
        return "\n".join(lines) + "\n"
    manifest = strict_json.load_manifest((out / "manifest.json").read_bytes())
    now = parse_time(manifest["generated_at"])
    held_today = {l.split(" ")[1] for l in lines if l.startswith("held ")}
    kinds = [k for k in down_kinds(sources, holds, before) if in_time(before, k, now)]
    for kind in kinds:
        old, files = entry_of(before.manifest, kind), {}
        if can_be_kept(kind, sources, holds, before, digest, held_today, dated):
            files = kept_files(old, file_of, is_clean)
        ids = [s["id"] for s in sources if s["kind"] == kind]
        built = entry_of(manifest, kind)
        if built is not None:
            (out / built["file"]).unlink()
        if dump is not None:  # the exit gate reads the dumps of what was built today
            (Path(dump) / (kind + ".txt")).unlink(missing_ok=True)
        manifest["lists"] = [l for l in manifest["lists"] if l["kind"] != kind]
        for field in ("withheld", "incomplete"):
            manifest[field] = [k for k in manifest.get(field, []) if k != kind]
        today = own_lines(lines, kind, ids)
        lines = [l for l in lines if l not in today]
        was = own_lines(before.lines, kind, ids)
        if files:
            for name, data in files.items():
                (out / name).write_bytes(data)
            manifest["lists"].append(old)
            if kind in before.manifest.get("incomplete", []):
                manifest["incomplete"].append(kind)
            at = date_of(before.manifest, kind)
            manifest.setdefault("carried", []).append({"kind": kind, "generated_at": at})
            # The next day compares with what people have: the counts are those of the day it was built.
            lines += was + ["kept %s generated_at=%s" % (kind, at)]
        else:
            manifest["withheld"].append(kind)
            held = ",".join(sorted(i for i in ids if i in held_today))
            lines += [l for l in today if l.startswith(("source ", "held"))] + [l for l in was if l.startswith("whole ")]
            lines.append("kind_withheld %s held=%s entries=0 floor=1" % (kind, held))
    if not manifest["lists"]:
        raise CarryError("no list is left: nothing is published")
    manifest["lists"].sort(key=lambda l: KINDS.index(l["kind"]))
    for field in ("withheld", "incomplete", "carried"):
        value = sorted(manifest.pop(field, []), key=lambda v: KINDS.index(v if isinstance(v, str) else v["kind"]))
        if value:
            manifest[field] = value
    if kinds:
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    # The line that ends the report stays the last of korin's.
    ends = [l for l in lines if l.startswith("publishable ")]
    return "\n".join([l for l in lines if l not in ends] + ends) + "\n"


def kept_files(entry, file_of, is_clean):
    """{name: bytes} of a list already published and, if it is copyleft, of its source asset: both whole and of each
    other; {} if anything is missing, is not the one of the manifest or cannot be published today."""
    import publish_lists as pl  # it reads problems() from here
    try:
        name, source = pl.list_rows({"lists": [entry]})[0][1::2]
        data = file_of(name)
        if not pl.FILE_RE.match(name) or data is None or len(data) != entry["size"] \
                or hashlib.sha256(data).hexdigest() != entry["sha256"]:
            return {}
        if entry["kind"] in DANGER_KINDS and not is_clean(entry["kind"], data):
            return {}
        if source is None:
            return {name: data}
        asset = file_of(source)
        if asset is None:
            return {}
        pl.check_bundle(entry["kind"], asset, data)
        return {name: data, source: asset}
    except (pl.PublishError, ValueError, KeyError, TypeError):
        return {}


def is_whole_today(manifest, build_out, now):
    """Whether the publication is of this day (UTC) and nothing is missing from it: then the second run of the day has
    nothing to do."""
    return (parse_time(manifest["generated_at"]).date() == now.date()
            and not any(manifest.get(f) for f in ("carried", "withheld", "incomplete"))
            and not any(l.startswith("held ") for l in build_out.split("\n")))


def count_lines(manifest):
    """What the run summary says of a parsed manifest: kinds and dates, never why."""
    carried = carried_dates(manifest)
    withheld = [k for k in manifest.get("withheld", []) if k in KINDS]
    say = lambda items: " (%s)" % ", ".join(items) if items else ""  # noqa: E731
    return ["- Lists of today: %d" % (len(manifest["lists"]) - len(carried)),
            "- Lists kept from an earlier publication: %d%s" % (len(carried), say(
                "%s of %s" % (k, at[:10]) for k, at in carried.items()) if carried else ""),
            "- Lists withheld: %d%s" % (len(withheld), say(withheld))]


def main(argv=None, out=print):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for cmd in ("names", "apply"):
        p = sub.add_parser(cmd)
        p.add_argument("--sources", required=True)
        p.add_argument("--holds", required=True)
        p.add_argument("--before", help="the directory with the verified manifest.json and its build.out")
        if cmd == "names":
            p.add_argument("--release", required=True, help="the release as the API gives it")
            continue
        for flag in ("--root", "--out", "--dump", "--report", "--upstream", "--kept", "--psl", "--never-block", "--brands", "--tenancy", "--hosting",
                     "--popularity", "--popularity-top"):
            p.add_argument(flag, required=True)
    w = sub.add_parser("whole")
    w.add_argument("--before", required=True, help="the directory with every file of the release, its signature verified")
    w.add_argument("--release", required=True, help="the release as the API gives it")
    w.add_argument("--repo", required=True)
    c = sub.add_parser("count")
    c.add_argument("--manifest", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "count":
            for line in count_lines(strict_json.load_manifest(Path(a.manifest).read_bytes())):
                out(line)
            return 0
        if a.cmd == "whole":
            try:
                before = Before(a.before)
                done = is_whole_today(before.manifest, "\n".join(before.lines), datetime.datetime.now(datetime.timezone.utc))
                if done:
                    import publish_lists as pl
                    missing = pl.published_defects(a.before, strict_json.loads(Path(a.release).read_bytes())["body"], a.repo)
                    if missing:
                        print("::warning::what is published today is not whole: %s" % ", ".join(missing), file=sys.stderr)
                    done = not missing
            except (OSError, ValueError, KeyError, TypeError):  # the run itself says what is wrong with it
                done = False
            out("whole=%s" % str(done).lower())
            return 0
        sources = strict_json.loads(Path(a.sources).read_bytes())["sources"]
        holds = read_holds(Path(a.holds).read_text(encoding="utf-8"))
        before = Before(a.before) if a.before else None
        if a.cmd == "names":
            import publish_lists as pl
            if not WRITE_CARRIED or before is None:
                return 0
            there = {x.get("name") for x in strict_json.loads(Path(a.release).read_bytes()).get("assets", [])
                     if x.get("state") == "uploaded"}
            for kind in down_kinds(sources, holds, before):
                for name in pl.list_rows({"lists": [entry_of(before.manifest, kind)]})[0][1::2]:
                    if name in there and (pl.FILE_RE.match(name) or pl.SOURCE_RE.match(name)):
                        out(name)
            return 0

        def file_of(name):
            path = Path(a.kept) / name
            return path.read_bytes() if path.is_file() and not path.is_symlink() else None

        def is_clean(kind, data):
            import check_live_release as clr
            a.popularity_pending, a.canaries, a.regression = False, str(clr.ccs.CANARIES_FILE), str(clr.ccs.REGRESSION_FILE)
            parsed = clr.fp_triage._kfl(data)
            return not any(clr.blocks(parsed, n) for names in clr.references_from_args(a).values() for n in names)

        report = Path(a.report)
        text = apply(a.out, report.read_text(encoding="utf-8"), before, sources, holds, inputs_digest(a.root),
                     set(strict_json.loads(Path(a.upstream).read_bytes())["upstream_changed_at"]), file_of, is_clean, a.dump)
        tmp = report.with_name(report.name + ".new")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, report)
        return 0
    except CarryError as e:
        print("::error::%s" % e, file=sys.stderr)
    except Exception as e:  # whatever is wrong with what was read, nothing goes on with it
        print("::error::the lists kept from before cannot be worked out (%s)" % type(e).__name__, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
