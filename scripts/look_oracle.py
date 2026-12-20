#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The oracle of director decisions-7 §25.4 (close item R16): for every file of a case, its size and SHA-256 on the
lower file system (`/data/media/0`, read by the host through `adb root`) against the FUSE view (`/sdcard`, read by
the shell) and, unless the case is the control, against EgtKorin's row (COMPLETE, the lower size and hash).

Inputs (each read as data, never run; paths relative to the storage root):
- `--lower-sizes`, `--fuse-sizes`: `stat -c '%s %n'` lines; `--lower-shas`, `--fuse-shas`: `sha256sum` lines;
- `--rows`: lines `row <status> <size> <sha256|-> <path>` (LookOracleTest's dump of `file_scan_results`);
- `--events` (optional): lines `ev <path> <C,M,W,...>` (the test looker's CREATE, MODIFY and CLOSE_WRITE, §25.5.1).

Prints one line: `look case=… config=… files=N stuck=K row_diff=M missing=J stuck_modify=… verdict=green|red …`;
for an EICAR case, `judged_by=row:<id>` after the verdict (§98 (2)): that row, not this line, is its judge.
With `--expect-stuck` (the positive control, director decisions-7 §27.3) the verdict is green only when K > 0.
With `--stuck-not-complete` (director decisions-7 §36.2, the looker while EgtKorin watches) the verdict is green only
when the oracle proves some file stuck and every stuck file has a row that is not COMPLETE; files under a folder named
by `--apart` (the folder renamed after its files were written, open with the director) are listed apart, not judged.
Exits 0 on a green verdict and 1 on a red one (review I-2).
A file is **stuck** when the FUSE view differs from the lower bytes; **missing** when FUSE does not list it.
"""
import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

SHOWN = 5
# Director decisions-7 §29.1: up to this many differing files are all listed (`diff_all=`), so look_rows.py can tell a
# predicted red from one that is not; past it, `diff_all=over`.
DIFF_ALL_MAX = 300
# Director decisions-7 §43.6: the positive control's two-write files are under this folder of the case's.
TWO = "two"
# Director decisions-7 §98 (2): the EICAR cases' file is quarantined, so their folder (files=0) reads `verdict=red` by
# design; the summary line names the look_rows.py row that judges the case, `judged_by=row:<id>`. Never read this line
# as the verdict: the judge is the `row=` table.
JUDGED_BY_ROW = {"never_closed": "t3", "self_look": "self-look", "dropper_late": "dropper-late",
                 "dropper_append": "dropper-append", "held_empty": "held-empty"}
_LISTING = re.compile(r"^(\d+) ([0-9a-f]{64}) (.+)$")
_ROW = re.compile(r"^row (\S+) (-?\d+) ([0-9a-f]{64}|-) (.+)$")
_EVENT = re.compile(r"^ev (.+) ([A-Z](?:,[A-Z])*)$")


def listing(text):
    """`<size> <sha256> <path>` lines into {path: (size, sha)}; other lines are passed over."""
    out = {}
    for raw in text.splitlines():
        m = _LISTING.match(raw.rstrip("\r"))
        if m:
            out[m.group(3)] = (int(m.group(1)), m.group(2))
    return out


_SIZE = re.compile(r"^(\d+) (.+)$")
_SUM = re.compile(r"^([0-9a-f]{64}) [ *](.+)$")


def joined(sizes_text, shas_text):
    """`stat -c '%s %n'` lines and `sha256sum` lines into {path: (size, sha)}, for the paths in both."""
    sizes = {}
    for raw in sizes_text.splitlines():
        m = _SIZE.match(raw.rstrip("\r"))
        if m:
            sizes[m.group(2)] = int(m.group(1))
    out = {}
    for raw in shas_text.splitlines():
        m = _SUM.match(raw.rstrip("\r"))
        if m and m.group(2) in sizes:
            out[m.group(2)] = (sizes[m.group(2)], m.group(1))
    return out


def rows(text):
    """`row <status> <size> <sha|-> <path>` lines into {path: (status, size, sha or None)}."""
    out = {}
    for raw in text.splitlines():
        m = _ROW.match(raw.rstrip("\r"))
        if m:
            sha = None if m.group(3) == "-" else m.group(3)
            out[m.group(4)] = (m.group(1), int(m.group(2)), sha)
    return out


def events(text):
    """`ev <path> <C,M,W>` lines into {path: [kinds]}."""
    out = {}
    for raw in text.splitlines():
        m = _EVENT.match(raw.rstrip("\r"))
        if m:
            out[m.group(1)] = m.group(2).split(",")
    return out


@dataclass
class Result:
    files: int
    stuck: list = field(default_factory=list)
    row_diff: list = field(default_factory=list)
    missing: list = field(default_factory=list)
    stuck_modify: int = 0
    stuck_no_modify: int = 0
    stuck_no_events: int = 0
    lower: dict = field(default_factory=dict)
    fuse: dict = field(default_factory=dict)
    # Director decisions-7 §43.6: a size through the mount above 0 and below the lower file system's («frozen prefix»).
    frozen: list = field(default_factory=list)

    @property
    def green(self):
        return self.files > 0 and not (self.stuck or self.row_diff or self.missing)

    @property
    def two_compared(self):
        """Review h42 I-3: the two-write files both listings have, the only ones a frozen prefix can be seen in."""
        return sum(1 for p in self.lower if under(p, TWO) and p in self.fuse)


def under(path, folder):
    """Whether [path] has a segment [folder] (a folder of that name above the file)."""
    return f"/{folder}/" in f"/{path}"


def compare(lower, fuse, row_map, event_map, want_rows):
    """Every file of [lower] against [fuse] and, when [want_rows], against its row in [row_map]."""
    r = Result(files=len(lower), lower=lower, fuse=fuse)
    for path in sorted(lower):
        want = lower[path]
        seen = fuse.get(path)
        if seen is None:
            r.missing.append(path)
        elif seen != want:
            r.stuck.append(path)
            if 0 < seen[0] < want[0]:
                r.frozen.append(path)
            kinds = event_map.get(path)
            if kinds is None:
                r.stuck_no_events += 1
            elif "M" in kinds and "W" in kinds and kinds.index("M") < kinds.index("W"):
                r.stuck_modify += 1
            else:
                r.stuck_no_modify += 1
        if want_rows:
            row = row_map.get(path)
            if row is None or row != ("COMPLETE", want[0], want[1]):
                r.row_diff.append(path)
    return r


@dataclass
class Stuck:
    """§36.2: the stuck files and their rows' status (`none`: no row), judged ones and those under the apart folder."""
    judged: dict
    apart: dict

    @property
    def bad(self):
        return [p for p, status in self.judged.items() if status in ("none", "COMPLETE")]

    @property
    def green(self):
        return bool(self.judged) and not self.bad

    @property
    def apart_verdict(self):
        """Director decisions-7 §42.1: the apart files judged the same way; `none` when no stuck file is apart."""
        if not self.apart:
            return "none"
        return "red" if any(status in ("none", "COMPLETE") for status in self.apart.values()) else "green"


def stuck_rows(r, row_map, apart=None):
    """Every stuck file of [r] with its row's status; those with a path segment [apart] go apart."""
    judged, away = {}, {}
    for path in r.stuck:
        row = row_map.get(path)
        status = row[0] if row else "none"
        (away if apart and under(path, apart) else judged)[path] = status
    return Stuck(judged, away)


def stuck_line(case, config, r, s):
    """§36.2's summary line: the stuck files judged by their rows, the apart ones listed with their rows' status."""
    def listed(m):
        if len(m) > DIFF_ALL_MAX:
            return "over"
        return ",".join(f"{p}:{r.fuse.get(p, (None,))[0]}/{r.lower[p][0]}:{status}" for p, status in m.items())

    complete = sum(1 for st in s.judged.values() if st == "COMPLETE")
    no_row = sum(1 for st in s.judged.values() if st == "none")
    parts = [
        f"look case={case} config={config} files={r.files} stuck={len(r.stuck)} stuck_judged={len(s.judged)} "
        f"stuck_complete={complete} stuck_no_row={no_row} missing={len(r.missing)}",
        f"stuck_apart={len(s.apart)} apart_complete={sum(1 for st in s.apart.values() if st == 'COMPLETE')} "
        f"apart_no_row={sum(1 for st in s.apart.values() if st == 'none')} apart_verdict={s.apart_verdict}",
        f"verdict={'green' if s.green else 'red'} proven={'yes' if s.judged else 'no'}",
    ]
    # Director decisions-7 §44.5 (n-4): a file of the case that is not stuck (both listings have it with the same size
    # and hash, not empty), the control of the reads through MediaStore.
    parts.append("control_path=" + next(
        (p for p in sorted(r.lower) if r.lower[p][0] > 0 and r.fuse.get(p) == r.lower[p]),
        "none"))
    if s.judged:
        parts.append("stuck_all=" + listed(s.judged))
    if s.apart:
        parts.append("apart_all=" + listed(s.apart))
    return " ".join(parts)


def is_green(r, expect_stuck=False):
    """The verdict: no difference; for the positive control (§27.3), at least one stuck file."""
    return r.files > 0 and len(r.stuck) > 0 if expect_stuck else r.green


def line(case, config, r, expect_stuck=False):
    """The case's one summary line (the matrix keeps it). With [expect_stuck], the positive control (§27.3): green only
    when the oracle sees at least one file whose size through the mount differs from its size on the lower file
    system (else the oracle is unproven on this device), and every such file is listed with both sizes."""
    def sizes(path):
        return f"{path}:{r.fuse.get(path, (None,))[0]}/{r.lower[path][0]}"

    green = is_green(r, expect_stuck)
    parts = [
        f"look case={case} config={config} files={r.files} stuck={len(r.stuck)} row_diff={len(r.row_diff)} "
        f"missing={len(r.missing)}",
        f"stuck_modify={r.stuck_modify} stuck_no_modify={r.stuck_no_modify} stuck_no_events={r.stuck_no_events}",
        f"verdict={'green' if green else 'red'}",
    ]
    if case in JUDGED_BY_ROW:
        parts.append(f"judged_by=row:{JUDGED_BY_ROW[case]}")
    if expect_stuck:
        parts.append("control=positive oracle=" + ("proven" if green else "unproven"))
        # §43.6: logged with both sizes; look_rows.py's row `frozen-prefix` is red at one, to the director.
        parts.append(f"frozen={len(r.frozen)}")
        if r.frozen:
            parts.append("frozen_all=" + ",".join(sizes(p) for p in r.frozen))
        # Review h42 I-3: how many of two/'s files were compared at all (look_rows.py wants the writer's count), and
        # m-6: which stuck files are two/'s, apart (they can prove 8c too).
        stuck_two = [p for p in r.stuck if under(p, TWO)]
        parts.append(f"two_compared={r.two_compared} stuck_two={len(stuck_two)}")
        if stuck_two:
            parts.append("stuck_two_all=" + ",".join(sizes(p) for p in stuck_two))
    if r.stuck and expect_stuck:
        parts.append("stuck_all=" + ",".join(sizes(p) for p in r.stuck))
    elif r.stuck:
        parts.append("stuck_first=" + ",".join(sizes(p) for p in r.stuck[:SHOWN]))
    if r.row_diff:
        parts.append("row_diff_first=" + ",".join(r.row_diff[:SHOWN]))
    if r.missing:
        parts.append("missing_first=" + ",".join(r.missing[:SHOWN]))
    differing = sorted(set(r.stuck) | set(r.row_diff) | set(r.missing))
    if differing:
        parts.append("diff_all=" + (",".join(differing) if len(differing) <= DIFF_ALL_MAX else "over"))
    if r.stuck:
        # Director decisions-7 §48.4 (M-10): the stuck files that read empty through the mount while the lower file
        # has bytes, the saved copy the user would find empty.
        parts.append(f"stuck_empty={sum(1 for p in r.stuck if r.fuse[p][0] == 0 < r.lower[p][0])}")
    return " ".join(parts)


def _read(path):
    return Path(path).read_text(encoding="utf-8", errors="replace") if path else ""


def parser():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--case", required=True)
    p.add_argument("--config", default="both")
    p.add_argument("--lower-sizes", required=True)
    p.add_argument("--lower-shas", required=True)
    p.add_argument("--fuse-sizes", required=True)
    p.add_argument("--fuse-shas", required=True)
    p.add_argument("--rows")
    p.add_argument("--events")
    p.add_argument("--expect-stuck", action="store_true", help="the positive control (§27.3)")
    p.add_argument("--stuck-not-complete", action="store_true",
                   help="§36.2: every stuck file must have a row that is not COMPLETE (needs --rows)")
    p.add_argument("--apart", help="§36.2: stuck files under a folder of this name are listed apart, not judged")
    return p


def main(argv=None):
    a = parser().parse_args(argv)
    row_map = rows(_read(a.rows))
    r = compare(
        joined(_read(a.lower_sizes), _read(a.lower_shas)),
        joined(_read(a.fuse_sizes), _read(a.fuse_shas)),
        row_map,
        events(_read(a.events)),
        want_rows=a.rows is not None,
    )
    if a.stuck_not_complete:
        s = stuck_rows(r, row_map, a.apart)
        print(stuck_line(a.case, a.config, r, s))
        return 0 if s.green else 1
    print(line(a.case, a.config, r, expect_stuck=a.expect_stuck))
    # Review I-2: the exit status is the verdict, so no caller can read a difference or an unproven control as a pass.
    return 0 if is_green(r, a.expect_stuck) else 1


if __name__ == "__main__":
    sys.exit(main())
