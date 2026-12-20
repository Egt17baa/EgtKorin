#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The look phase's cases as rows of the real-time matrix (review I-2, director decisions-7 §25.4, §26.3, §27.3).

Reads look.txt (the lines scripts/realtime_matrix.sh and LookOracleTest wrote; data, never run) and prints one line
per row, `LookOracleTest row=<id> result=pass|fail ms=- bound=- triggers=both reason=…`, which the table reads like
RealtimeMatrixTest's rows. Every row must pass for the column to be green, so every case can fail the job:
- a case with no verdict line did not run: its row fails «not run» (with the reason it logged, e.g. no_adb_root);
- a red oracle line, a JUnit failure (`junit=failed`) or a case-specific condition fails it;
- T1's rows (the bursts) also fail while the positive control (8c) is unproven on this version.

Director decisions-7 §29.1: each failed row is marked `red=predicted` or `red=not_predicted` (a pass: `red=-`).
Predicted: t2, t2-media and t2-download when every differing file is one of the X or X + 100 ms pauses, and
self-look; any other red, a JUnit failure or a case not run is not predicted. A predicted red is still a fail.

Director decisions-7 §30.2.1, a fact (SharedObserverFactTest): two FileObservers on one folder in EgtKorin's process,
the second stopped, a file written; does the first still hear it (`observers`: one path; `observers-paths`: the same
folder under two paths)? «Does not hear» is `result=fact red=fact`, a fact for the director that does not turn the
column red; a case not run, a JUnit failure or a control that heard nothing fails, not predicted.

Director decisions-7 §36.2: `stuck-watched`, the positive control's looker while EgtKorin watches: every file the
oracle proves stuck has a row that is not COMPLETE (a COMPLETE one, or no row, is red, not predicted); with no stuck
file it proves nothing and fails; unproven while 8c is.

Director decisions-7 §35.1: per way of writing (direct, MediaStore, IS_PENDING, DownloadManager), the closes whose look
read bytes with no MODIFY and no gap (`rt8 look premise case=<case> broken=<n>`) must be 0: rows `premise-*`, red
otherwise and red when the line is missing (not run), never predicted.
"""
import re
import sys
from dataclasses import dataclass
from pathlib import Path

REASON_MAX = 300

# Rows judged by an oracle line `look case=<case> config=<config> … verdict=…`.
ORACLE_CASES = {
    "8o": ("burst", "both"),
    "8o-fo": ("burst", "file-observer"),
    "8o-ms": ("burst", "media-store"),
    "8o-walks": ("burst", "walks"),
    "8o-media": ("burst_media", "both"),
    "8o-pending": ("burst_pending", "both"),
    "8o-download": ("burst_download", "both"),
    "t2": ("writers", "both"),
    "t2-media": ("writers_media", "both"),
    "t2-download": ("writers_download", "both"),
    "t3": ("never_closed", "both"),
    "self-look": ("self_look", "both"),
    "mtime-writes": ("fuse_mtime", "both"),
    "modify": ("modify", "both"),
    "dropper-late": ("dropper_late", "both"),
    "dropper-append": ("dropper_append", "both"),
    "held-empty": ("held_empty", "both"),
    "stuck-watched": ("stuck_watched", "both"),
    "save-as": ("save_as", "both"),
}
# T3 and T-evade write EICAR, which EgtKorin moves into the quarantine: the oracle then finds the folder empty. That
# counts only when the case's own line says the file is held (`held=yes`).
MOVED_CASES = {"t3": "t3", "self-look": "self_look", "dropper-late": "dropper_late",
               "dropper-append": "dropper_append", "held-empty": "held_empty"}
# Director decisions-7 §33.1.4: the droppers (no close), each judged by its own outcome line within its stated bound;
# held_empty (§38.3 (a)) is judged as one, and by its own line too.
DROPPER_ROWS = ("dropper-late", "dropper-append", "held-empty")
# T1: the bursts, which count only once the positive control proved the oracle on this version (§27.3).
T1_ROWS = ("8o", "8o-fo", "8o-ms", "8o-walks", "8o-media", "8o-pending", "8o-download")
# Director decisions-7 §36.2: the looker while EgtKorin watches; its oracle (look_oracle.py --stuck-not-complete) is
# green only when some file is stuck and every stuck file has a row that is not COMPLETE. Like T1, it counts only once
# the positive control proved the oracle on this version.
STUCK_ROWS = ("stuck-watched",)
# Director decisions-7 §42.1 (P-1): §36.2 judged twice more, each also only once the positive control proved the
# oracle: the files under `renamed/` (`stuck-renamed`, from stuck_watched's own oracle line), and every stuck file again
# over the rows a new EgtKorin process dumped after it started and passed (`stuck-restart`).
STUCK_MORE_ROWS = ("stuck-renamed", "stuck-restart")
# §42.2: the stuck files read through MediaStore from inside an app, a fact; a missing line is a harness red.
MEDIA_ROWS = ("media-reads",)
# §29.1: the pauses whose reds are predicted (LookGate.X_MS and X + 100 ms; a test pins them to LookGate.kt), the rows
# where they are, and the file names of a pause: writers `p<ms>-i`, `e<ms>-i`, `two-<ms>`; MediaStore `mo<ms>-i`,
# `me<ms>-i`; downloads `p<ms>-i`.
PREDICTED_PAUSES_MS = (3000, 3100)
PREDICTED_AT_PAUSES = ("t2", "t2-media", "t2-download")
PREDICTED_WHOLE = ("self-look",)
_PAUSE_NAME = re.compile(r"^(?:p|e|mo|me|two-)(\d+)[-.]")
# §38.2: the debug build's probe left the matrix (its CheckJNI abort is the platform's); the not-debuggable build is
# judged: alive, and while the name exists unread (>= 1) and «Tiempo real» never shown.
NONUTF8_ROWS = {"nonutf8-nd": "not-debuggable"}
# §41.1: the twin-first phase's grace after the write, 4X (X = 3 s).
TWIN_FIRST_GRACE_MS = 12_000
OBSERVER_ROWS = {"observers": "one", "observers-paths": "two"}
# §35.1: the premise «a write raises MODIFY» per way of writing, read from the case that writes that way.
PREMISE_ROWS = {"premise-direct": "writers", "premise-media": "writers_media", "premise-pending": "burst_pending",
                "premise-download": "writers_download"}
# §41.2 m-4: the arrivals EgtKorin called unexplained in the look cases with no twin (all but the non-UTF-8 one).
ARRIVAL_ROWS = ("arrivals",)
# Director decisions-7 §43.6: the positive control's second looker; one frozen prefix is red, to the director.
FROZEN_ROWS = ("frozen-prefix",)
# §44.5 H-C: the share of two-write files whose stat came between their two writes, at least, on every try.
BETWEEN_SHARE = (400, 500)
# Director decisions-7 §45.3, §45.5: a row «not judged» (`result=not_judged red=not_judged`): never green, never red;
# the table names it for the director, who rules it. A judgement returns None (falsy: never read as a pass) for it.
# Only `frozen-prefix` «not established» reads so now.
NOT_JUDGED = "not_judged"
# Director decisions-7 §48.4 (M-10): the «Guardar como» pattern (created and closed empty, opened later, a pause, then
# written), three bursts (`rt8 look save_as burst=N written=W`), judged by the lower-layer oracle. A stuck file with
# EgtKorin on is a product red (`red=product`), to the director; a green with the oracle unproven is «not judged».
SAVE_AS_BURSTS = 3
# Director decisions-7 §53.1: a stuck file is harm; a row still not the lower file's bytes, with no stuck file, after
# the pass settled, is a missed write (detection). Both are product reds, to the director.
PRODUCT_HARM = "product-harm"
PRODUCT_DETECTION = "product-detection"
# hz fix 2 (NI-1): with the case's modify-read-empty count unknown, a row_diff may be either: a product red naming both.
PRODUCT_EITHER = "product-harm-or-detection"
# §53.2: a green needs the window hit, an EgtKorin look between a file's reopen and its first write, on this many files.
IN_WINDOW_MIN = 60
# §45.5: the row kept on every version, the director's count on 093ad8b: 0 COMPLETE rows with size 0 in every dump.
COMPLETE_EMPTY_ROWS = ("complete-empty",)
ROW_IDS = ("t0", "8c", *FROZEN_ROWS, "isdir", *ORACLE_CASES, *STUCK_MORE_ROWS, *MEDIA_ROWS, *COMPLETE_EMPTY_ROWS,
           *NONUTF8_ROWS, *OBSERVER_ROWS, *PREMISE_ROWS, *ARRIVAL_ROWS)


@dataclass
class Row:
    id: str
    result: str
    reason: str = ""
    red: str = ""

    def line(self):
        reason = re.sub(r"\s+", " ", self.reason).strip()[:REASON_MAX]
        return (f"LookOracleTest row={self.id} result={self.result} ms=- bound=- triggers=both red={self.red or '-'} "
                f"reason={reason}")


def _field(name, text):
    m = re.search(rf"(?:^| ){re.escape(name)}=(\S*)", text)
    return m.group(1) if m else None


def _lines(text, prefix):
    return [ln for ln in text.splitlines() if ln.startswith(prefix)]


def _oracle(text, case, config):
    """(passed, reason) for the case's oracle lines: a JUnit failure, no verdict (not run), or the last verdict."""
    lines = _lines(text, f"look case={case} config={config} ")
    if any(_field("junit", ln) == "failed" for ln in lines):
        return False, "junit failed (instrument.txt)"
    judged = [ln for ln in lines if _field("verdict", ln)]
    if not judged:
        return False, "not run: no oracle line"
    last = judged[-1]
    verdict = _field("verdict", last)
    rest = last[len(f"look case={case} config={config} "):]
    if verdict == "not_run":
        return False, f"not run: {_field('reason', last) or rest}"
    if verdict != "green":
        return False, rest
    return True, ""


def _running(text, key):
    """The `rt8 look <key> app_running=` value, or None."""
    lines = _lines(text, f"rt8 look {key} app_running=")
    return _field("app_running", lines[-1]) if lines else None


def _control(text, key, case):
    ok, why = _oracle(text, case, "control")
    running = _running(text, key)
    if ok and running != "no":
        return False, f"EgtKorin was running (app_running={running or 'unknown'})"
    if ok and case == "pc":
        return _pc_two(text)
    return ok, why


def _pc_tries(text):
    """The positive control's oracle lines, each with the `prefix=` its own try's line logged before it (None)."""
    tries, prefix = [], None
    for ln in text.splitlines():
        if ln.startswith("rt8 look pc app_running="):
            prefix = _field("prefix", ln)
        elif ln.startswith("look case=pc config=control "):
            tries.append((ln, prefix))
    return tries


def _two_whole(line, prefix):
    """Review h42 I-3: (passed, reason): the try's listings compared every file the writer made under two/ (its
    `files=`), and it made some."""
    made = re.search(r"(?:^|,)files=(\d+)", prefix or "")
    compared = _field("two_compared", line)
    if made and int(made.group(1)) > 0 and compared == made.group(1):
        return True, ""
    return False, (f"not established: two/ compared {compared or 'unknown'} of {made.group(1) if made else 'unknown'} "
                   "(a listing short or without two/)")


def _pc_two(text):
    """Review h42 I-3, m-6: 8c, when only two/'s files proved it (`stuck_two` = `stuck`), needs them all compared; a
    line that does not say which files proved it proves nothing."""
    line, prefix = _pc_tries(text)[-1]
    stuck, two = _field("stuck", line), _field("stuck_two", line)
    if two is None or _field("two_compared", line) is None:
        return False, "not judged: the control's line does not say its two/ files (stuck_two=, two_compared=)"
    if two == stuck:
        return _two_whole(line, prefix)
    return True, ""


def _frozen(text):
    """Director decisions-7 §43.6: (passed, reason). «No frozen prefix» was never established: in the positive control
    a second looker stats each two-write file after its first write. A file whose size through the mount is above 0
    and below its size on the lower file system after its writer closed is the defect, on any try of the control. With
    no stat between the two writes of any file, nothing was established either."""
    judged = [ln for ln in _lines(text, "look case=pc config=control ") if _field("frozen", ln) is not None]
    if not judged:
        return False, "not run: no frozen= in the positive control's line"
    for ln in judged:
        if _field("frozen", ln) != "0":
            return False, (f"to the director (§43.6): frozen={_field('frozen', ln)} file(s) with a size through the "
                           f"mount above 0 and below the lower one: {_field('frozen_all', ln)}")
    # Fix round 1 (review M-3): no try said its two-write files: the handshake never ran (§45.2), not run.
    if not any(_field("prefix", ln) for ln in _lines(text, "rt8 look pc app_running=")):
        return False, "not run: no try of the positive control said its two-write files (prefix=)"
    # Review h42 I-3: frozen=0 counts only over listings that compared every two-write file, on every try.
    for ln, prefix in _pc_tries(text):
        if _field("frozen", ln) is not None:
            whole, why = _two_whole(ln, prefix)
            if not whole:
                return None, why
    # Director decisions-7 §44.5 H-C: the writer hands each file's stat over between its two writes (a handshake);
    # every try needs at least 400 of 500 of them (BETWEEN_SHARE) there, else nothing is established on this version.
    tries = [_field("prefix", ln) for ln in _lines(text, "rt8 look pc app_running=")]
    if not tries:
        return None, "not established: no try of the positive control said its two-write files (prefix=)"
    for n, prefix in enumerate(tries, 1):
        made = re.search(r"(?:^|,)files=(\d+)", prefix or "")
        between = re.search(r"(?:^|,)between=(\d+)", prefix or "")
        files, got = (int(made.group(1)) if made else 0), (int(between.group(1)) if between else None)
        if not files or got is None or got * BETWEEN_SHARE[1] < files * BETWEEN_SHARE[0]:
            return None, (f"not established: {got if got is not None else 'unknown'} of {files or 'unknown'} stats "
                           f"between the two writes on try {n} (fewer than {BETWEEN_SHARE[0]} of {BETWEEN_SHARE[1]}; "
                           f"prefix={prefix})")
    return True, ""


def _isdir(text):
    if any(_field("junit", ln) == "failed" for ln in _lines(text, "look case=isdir config=none ")):
        return False, "junit failed (instrument.txt)"
    if not _lines(text, "rt8 look isdir "):
        return False, "not run: no isdir line"
    return True, ""


def _gone(text, case):
    """True when the case's last oracle line found no file and nothing missing: the folder is empty."""
    judged = [ln for ln in _lines(text, f"look case={case} config=both ") if _field("verdict", ln)]
    return bool(judged) and (_field("files", judged[-1]), _field("stuck", judged[-1]), _field("missing", judged[-1])) \
        == ("0", "0", "0")


def _moved(text, rid, case, judged):
    """An EICAR case: green, or its folder empty with the file held in the quarantine (`held=yes`)."""
    if any(_field("junit", ln) == "failed" for ln in _lines(text, f"look case={case} config=both ")):
        return judged
    if not judged[0] and _gone(text, case):
        held = [_field("held", ln) for ln in _lines(text, f"rt8 look {MOVED_CASES[rid]} ") if _field("held", ln)]
        if held and held[-1] == "yes":
            return True, ""
        return False, f"the file is gone and not in the quarantine (held={held[-1] if held else 'unknown'})"
    return judged


def _self_look(text):
    # Director decisions-7 §33.2: R-107 is tested only on a file its own writer's look left stuck.
    # Director decisions-7 §44.5 H-A: the shell read takes MediaStore's uri from the trace; a trace without its head.
    if _lines(text, "rt8 look self_look shell_read=not_judged"):
        return None, "the trace lost its head (log_lost), so the shell did not read MediaStore's descriptor"
    tried = _lines(text, "rt8 look self_look tries=")
    if not tried or _field("stuck", tried[-1]) != "yes":
        return False, (f"R-107 untested: no file stuck by its own writer's look (tries="
                       f"{_field('tries', tried[-1]) if tried else 'none'})")
    reads = [_field("shell_read_eicar", ln) for ln in _lines(text, "rt8 look self_look shell_read_")]
    held = [_field("held", ln) for ln in _lines(text, "rt8 look self_look ") if _field("held", ln)]
    if reads and reads[-1] == "yes" and not (held and held[-1] == "yes"):
        return False, "another process read EICAR from MediaStore's descriptor while EgtKorin did not hold it (§25.5)"
    return True, ""


def _t3(text):
    lines = _lines(text, "rt8 look t3 ")
    seen = [_field("seen_ms", ln) for ln in lines]
    if not seen or seen[-1] is None or not re.fullmatch(r"\d+", seen[-1]):
        return False, f"EICAR held open not analysed whole within the bound (seen_ms={seen[-1] if seen else 'none'})"
    # Director decisions-7 §33.5: then quarantined, or (the move refused) its detection row and its alert.
    last = lines[-1]
    held, verdict, alert = _field("held", last), _field("verdict", last), _field("alert", last)
    if held == "yes" or (verdict == "KNOWN_MALWARE" and alert == "yes"):
        return True, ""
    return False, (f"EICAR held open: neither quarantined nor detected and alerted (held={held} verdict={verdict} "
                   f"alert={alert} outcome_ms={_field('outcome_ms', last)})")


def _dropper(text, rid):
    key = MOVED_CASES[rid]
    lines = _lines(text, f"rt8 look {key} outcome_ms=")
    if not lines:
        return False, f"not run: no outcome line ({key})"
    last = lines[-1]
    ms, held, verdict, alert = (_field(k, last) for k in ("outcome_ms", "held", "verdict", "alert"))
    if ms and re.fullmatch(r"\d+", ms) and (held == "yes" or (verdict == "KNOWN_MALWARE" and alert == "yes")):
        return True, ""
    return False, (f"{key}: EICAR kept open, no close: neither quarantined nor detected and alerted within "
                   f"bound_ms={_field('bound_ms', last)} (outcome_ms={ms} held={held} verdict={verdict} alert={alert})")


def _held_empty(text):
    """Director decisions-7 §38.3 (a), §40.2: no lookup by path of the held file before its first MODIFY (the
    script's count from the trace, every kind of lookup), with its CREATE heard (else the gate was not tested); its
    outcome is judged as a dropper's."""
    lines = _lines(text, "rt8 look held_empty looks_before_modify=")
    if not lines:
        return False, "not run: no judge line (held_empty)"
    last = lines[-1]
    looks, modify = _field("looks_before_modify", last), _field("modify_seen", last)
    # Director decisions-7 §44.5 H-A: the trace lost its head; nothing read from it is judged.
    if _field("reason", last) == "log_lost":
        return None, "the trace lost its head (reason=log_lost); its lookups cannot be counted"
    if modify != "yes":
        return False, f"held_empty: no MODIFY heard on the held file (modify_seen={modify})"
    if looks != "0":
        return False, f"held_empty: looked at {looks} time(s) before its first MODIFY"
    if _field("create_heard", last) != "yes":
        return False, f"held_empty: not judged, the file's CREATE was not heard (create_heard={_field('create_heard', last)})"
    return True, ""


def _nonutf8(text, build):
    lines = _lines(text, f"look nonutf8 build={build} ")
    if not lines:
        return False, "not run: no probe line"
    last = lines[-1]
    if _field("verdict", last) == "not_run":
        return False, f"not run: {_field('reason', last)}"
    before, after = _field("pid_before", last), _field("pid_after", last)
    problems = []
    if before in (None, "none") or before != after:
        problems.append(f"pid {before} -> {after}")
    if _field("jni_errors", last) != "0":
        problems.append(f"jni_errors={_field('jni_errors', last)}")
    if _field("crashed", last) != "no":
        problems.append("crashed")
    if _field("junit", last) != "ok":
        problems.append(f"junit={_field('junit', last)}")
    # Director decisions-7 §42.2 H-3: the trace lost the case's first line; nothing read from it is whole.
    if _field("log_lost", last) == "yes":
        return False, "not run: log_lost" + (" (" + " ".join(problems) + ")" if problems else "")
    if problems:
        return False, " ".join(problems)
    return _nonutf8_unread(text, build, last)


def _nonutf8_unread(text, build, probe):
    """§38.2 (R-108): where the shell wrote the name (Android 14/15), it is unread at least once and «Tiempo real» is
    never shown while it exists: in the watch, after a manual full pass (which must not end complete) and with a clean
    file named like the mangled one. §40.1, §41.1, the twin: there first (judged from the unreadable file's write on,
    after the 4X grace; the twin stored and the claim shown before, else not judged; and a §40 rule saw it before any
    listing, `twin_first_by=rule` in the probe's line), made after (from its creation on, and
    after the 15-minute check) and deleted while the unreadable file exists (one entry left). Where the shell could
    not write the name (36 and later), nothing to judge: «not judged» (§98 (1))."""
    lines = [ln for ln in _lines(text, f"build={build} rt8 look nonutf8 shell=")]
    if not lines:
        return False, "no judged line (rt8 look nonutf8 shell=…)"
    judged = lines[-1]
    if _field("shell", judged) != "written":
        # Director decisions-7 §98 (1): nothing to judge is no pass; the row is «not judged», never green, never red.
        return None, f"the shell could not write the name here (shell={_field('shell', judged)}): nothing to judge"
    problems = []
    # §41.1: rule (b) acts at the close + the debounce's two quiet times + the queue: judged from 4X after the write.
    grace = _field("grace_first_ms", judged)
    if not (grace and grace.isdigit() and int(grace) >= TWIN_FIRST_GRACE_MS):
        problems.append(f"not judged: grace_first_ms={grace}, below {TWIN_FIRST_GRACE_MS}")
    # §41.1: green needs the rule's own line for the twin's folder, before any listing of it.
    if _field("twin_first", judged) == "written" and _field("twin_first_by", probe) != "rule":
        problems.append(f"twin_first_by={_field('twin_first_by', probe)}: no §40 rule saw the twin before a listing "
                        "(to the director; not a product failure by itself)")
    # §41 (review m-C): the configuration the test found armed when it wrote the unreadable file.
    if _field("twin_first", judged) == "written" and _field("first_triggers", judged) != "file-observer":
        problems.append(f"not judged: first_triggers={_field('first_triggers', judged)}, not file-observer")
    for key in ("shown_before", "shown_before_first"):
        if _field(key, judged) != "yes":
            problems.append(f"not judged: «Tiempo real» not shown before the name was written ({key}="
                            f"{_field(key, judged)})")
    unread = _field("unread", probe)
    if not (unread and unread.isdigit() and int(unread) >= 1):
        problems.append(f"unread={unread}")
    for key in ("shown_twin_first", "shown_watch", "shown_twin_after", "shown_twin", "shown_twin_deleted",
                "shown_full"):
        if _field(key, judged) != "no":
            problems.append(f"{key}={_field(key, judged)}")
    for key, good in (("full_completed", "no"), ("twin", "written"), ("twin_first", "written"),
                      ("twin_deleted", "yes"), ("left_after_delete", "1")):
        if _field(key, judged) != good:
            problems.append(f"{key}={_field(key, judged)}")
    return not problems, " ".join(problems)


def _observers(text, paths):
    """(result, reason) for §30.2.1's fact: pass, fact (the first does not hear after the second is stopped) or fail."""
    if any(_field("junit", ln) == "failed" for ln in _lines(text, "look observers ")):
        return "fail", "junit failed (instrument.txt)"
    skipped = [ln for ln in _lines(text, "look observers ") if _field("verdict", ln) == "not_run"]
    lines = _lines(text, f"rt8 look observers paths={paths} ")
    if not lines:
        return "fail", f"not run: {_field('reason', skipped[-1]) if skipped else 'no observers line'}"
    last = lines[-1]
    controls = {k: _field(k, last) for k in ("alone", "fresh")}
    if any(v != "yes" for v in controls.values()):
        return "fail", "control heard nothing, the fact is unproven: " + " ".join(f"{k}={v}" for k, v in controls.items())
    seen = " ".join(f"{k}={_field(k, last)}" for k in ("same_inode", "both_first", "both_second"))
    after = _field("after_stop_first", last)
    # Re-review 2 of look, m-3: only `no` is the fact; a value missing or neither yes nor no proves nothing.
    if after not in ("yes", "no"):
        return "fail", f"after_stop_first={after} is neither yes nor no: the fact is unproven"
    if after == "yes":
        return "pass", ""
    return "fact", (f"the first observer does not hear a write once the second is stopped "
                    f"(after_stop_first={_field('after_stop_first', last)} {seen})")


def _premise(text, case):
    """§35.1: (passed, reason): the case's last premise line says 0 closes read bytes with no MODIFY."""
    lines = _lines(text, f"rt8 look premise case={case} ")
    if not lines:
        return False, f"not run: no premise line for {case}"
    broken = _field("broken", lines[-1])
    if broken == "0":
        return True, ""
    return False, f"premise broken: {broken} closes of {case} read bytes with no MODIFY and no gap (§35.1)"


def _arrivals(text):
    """Director decisions-7 §41.2 m-4: (passed, reason). Every look case with no twin logs how many events EgtKorin
    called an arrival one file cannot explain (`unexplained_events`) and how many first looks found the stored row's
    own file (`stored_file`). With no twin each is a false loss (a recovery, and «Tiempo real» off for its pass): any
    count that is not 0 is red and names its case; so is `unknown` (the script found no whole trace for the case) and a
    case of ORACLE_CASES with no line (§41, review m-B)."""
    lines = _lines(text, "rt8 look arrivals case=")
    if not lines:
        return False, "not run: no arrivals line"
    # §41 (review m-B): every case judged with the oracle has its own line; a case with none has no evidence of 0.
    seen = {(_field("case", ln), _field("config", ln)) for ln in lines}
    missing = [f"{case}/{config} no line" for case, config in ORACLE_CASES.values() if (case, config) not in seen]
    lost = {(_field("case", ln), _field("config", ln)) for ln in _lines(text, "rt8 look trace_parts ")
            if _field("judged", ln) == "no"}
    unjudged, bad = [], []
    for ln in lines:
        events, stored = _field("unexplained_events", ln), _field("stored_file", ln)
        said = f"{_field('case', ln)}/{_field('config', ln)} unexplained_events={events} stored_file={stored}"
        # Director decisions-7 §44.5: a count the script could not read (`unknown`: no whole trace) is no arrival.
        # Review hz M-2: «not judged» as a result only where the trace lost its head with the case kept (H-A,
        # `trace_parts … judged=no`); else (logcat failed, the test died first: §41 m-B) still no evidence of 0.
        if not (re.fullmatch(r"\d+", events or "") and re.fullmatch(r"\d+", stored or "")):
            (unjudged if (_field("case", ln), _field("config", ln)) in lost else missing).append(said)
        elif events != "0" or stored != "0":
            bad.append(said)
    why = []
    if bad:
        why.append("unexplained arrivals in a case with no twin (§40.1 rule 1, a false loss): " + "; ".join(bad))
    if missing:
        why.append("not run or no whole trace: " + "; ".join(missing))
    if unjudged:
        why.append("not judged (no whole trace): " + "; ".join(unjudged))
    if bad or missing:
        return False, " | ".join(why)
    # Fix round 1 (review M-2): only counts lost with the trace's head: «not judged» as a result (§45.3).
    if unjudged:
        return None, "no whole trace (the trace lost its head, H-A): " + "; ".join(unjudged)
    return True, ""


def _stuck_line(text, case):
    """The case's last oracle line with a verdict and what follows the case and config, or (None, None)."""
    judged = [ln for ln in _lines(text, f"look case={case} config=both ") if _field("verdict", ln)]
    if not judged:
        return None, None
    return judged[-1], judged[-1][len(f"look case={case} config=both "):]


def _settled(text, case, periodic=False, watch=False):
    """Review h42 I-2: (passed, reason): the case's pass settled (`settled=ok`) before its rows were dumped; from the
    script's `rt8 look outcome` line, which it takes from the instrumentation's stream first. Else the rows may be a
    pass's middle: not judged. With [periodic] (stuck_restart), its 15-minute check ran a pass to its end:
    `periodic=true` and, re-review n-3, the check's own run stamp written by that call (`stamped=yes`: PeriodicFileCheck.run() answers
    true with no pass when access is missing, and records no run then) with access read just before it (`access=yes`).
    With [watch] (stuck_watched, re-review n-2), the watch's own pass caught up too (`watch=caught_up`)."""
    lines = _lines(text, f"rt8 look outcome case={case} ")
    if not lines:
        return False, f"not judged: no outcome line ({case}): whether its pass settled is unknown"
    last = lines[-1]
    want = {"settled": "ok"}
    if periodic:
        want |= {"periodic": "true", "stamped": "yes", "access": "yes"}
    if watch:
        want["watch"] = "caught_up"
    if any(_field(k, last) != v for k, v in want.items()):
        return False, (f"not judged: the rows may be a pass's middle, or no pass ran ({case} "
                       + " ".join(f"{k}={_field(k, last)}" for k in want) + ")")
    return True, ""


def _stuck_renamed(text):
    """Director decisions-7 §42.1: (passed, reason). The stuck files under `renamed/` (a folder written and then
    renamed while EgtKorin watched), judged as §36.2 judges the others: each has a row that is not COMPLETE. From
    stuck_watched's own oracle line (`apart_verdict=`)."""
    if any(_field("junit", ln) == "failed" for ln in _lines(text, "look case=stuck_watched config=both ")):
        return False, "junit failed (instrument.txt)"
    last, rest = _stuck_line(text, "stuck_watched")
    if last is None:
        return False, "not run: no oracle line"
    if _field("verdict", last) == "not_run":
        return False, f"not run: {_field('reason', last) or rest}"
    verdict = _field("apart_verdict", last)
    if verdict == "green":
        return True, ""
    if verdict == "none":
        return False, "not proven: no stuck file under renamed/ (" + rest + ")"
    if verdict is None:
        return False, "not run: no apart_verdict in the oracle line"
    return False, (f"a stuck file under renamed/ with a COMPLETE row or none: apart_complete="
                   f"{_field('apart_complete', last)} apart_no_row={_field('apart_no_row', last)} "
                   f"apart_all={_field('apart_all', last)}")


def _stuck_restart(text):
    """Director decisions-7 §42.1 (P-1): (passed, reason). The rows of stuck_watched's folder dumped by a new EgtKorin
    process that started and passed again: the oracle's verdict over them (every stuck file has a row that is not
    COMPLETE), the files under `renamed/` included when any is stuck, and the rows must be another process's."""
    ok, why = _oracle(text, "stuck_restart", "both")
    last, _ = _stuck_line(text, "stuck_restart")
    if not ok:
        return False, why
    ok, why = _settled(text, "stuck_restart", periodic=True)
    if not ok:
        return False, why
    state = _lines(text, "rt8 look stuck_restart state ")
    if not state:
        return False, "not run: no state line (stuck_restart)"
    if _field("new_process", state[-1]) != "yes":
        return False, (f"not judged: the rows are not a new process's (new_process={_field('new_process', state[-1])} "
                       f"pid_before={_field('pid_before', state[-1])} pid_after={_field('pid_after', state[-1])})")
    if _field("apart_verdict", last) not in ("green", "none"):
        return False, (f"after the restart, a stuck file under renamed/ with a COMPLETE row or none: apart_complete="
                       f"{_field('apart_complete', last)} apart_no_row={_field('apart_no_row', last)} "
                       f"apart_verdict={_field('apart_verdict', last)}")
    return True, ""


def _answered(line, control=False):
    """Review h42 I-1: a path's line is an answer only with no error and a cursor (`query_rows=0`, MediaStore has no
    row, is one). Director decisions-7 §44.5 (n-4): with a passing [control], a read that failed after the row was
    found (`answer=read_failed`: an id, and the error logged) is an answer too, a fact."""
    if control and _field("answer", line) == "read_failed":
        return re.fullmatch(r"\d+", _field("id", line) or "") is not None and _field("error", line) not in (None, "-")
    return _field("error", line) == "-" and re.fullmatch(r"\d+", _field("query_rows", line) or "") is not None


def _media_control(text):
    """n-4: (passed, reason) of the media reads' control: a file of the case that is not stuck, asked by the same
    process with the same query, read whole (its row found, its bytes the lower file's)."""
    lines = _lines(text, "rt8 look stuck_watched media_control ")
    if not lines:
        return False, "no control line"
    if _field("control", lines[-1]) != "passed":
        return False, lines[-1][len("rt8 look stuck_watched "):]
    return True, ""


def _media_reads(text):
    """Director decisions-7 §42.2: (passed, reason). The total line of the reads through MediaStore: every path asked
    has its answer, and at least one was asked. What was read (`match=`) is the fact, not judged. Review h42 I-1: a
    line with an error or no cursor is no answer (the script counts `errors=` and `no_cursor=`, and every path's line
    is read again here); m-7: the paths reached the app (`push=0`) and it was asked as many (`app_asked=`)."""
    lines = _lines(text, "rt8 look stuck_watched media_reads=")
    if not lines:
        return False, "not run: no media_reads line"
    last = lines[-1]
    rest = last[len("rt8 look stuck_watched "):]
    got, asked = _field("media_reads", last), _field("asked", last)
    if not (asked and asked.isdigit() and int(asked) > 0):
        # Director decisions-7 §53.3, §57.3 H3: never red; with nothing asked there is no fact to read.
        return None, "nothing asked, no fact to read: " + rest
    push = _field("push", last)
    if push is not None and push != "0":
        return False, f"the paths' push failed (push={push}): " + rest
    control, said = _media_control(text)
    if not control:
        # Director decisions-7 §53.3: a Plan 6 fact, never red; without its control «not judged» (§45.3).
        return None, f"not established: the control query did not pass ({said}): " + rest
    paths = _lines(text, "rt8 look stuck_watched media_read path=")
    unanswered = [ln for ln in paths if _field("answer", ln) != "none" and not _answered(ln, control)]
    if unanswered:
        return False, f"unknown: {len(unanswered)} paths with an error or no cursor: " + rest
    if any(_field("answer", ln) == "none" for ln in paths):
        return False, "a path asked has no answer: " + rest
    for key in ("errors", "no_cursor"):
        if _field(key, last) != "0":
            return False, (f"unknown: {key}={_field(key, last)}" if _field(key, last) else
                           f"unknown: no {key}= in the total") + ": " + rest
    if push is None:
        return False, "unknown: no push= in the total: " + rest
    if _field("read_failed", last) is None:
        return False, "unknown: no read_failed= in the total: " + rest
    if int(got or 0) + int(_field("read_failed", last) or 0) != int(asked):
        return False, "a path asked has no answer: " + rest
    if _field("app_asked", last) != asked:
        return False, f"the app was asked app_asked={_field('app_asked', last)} of asked={asked}: " + rest
    if _field("junit", last) != "ok":
        return False, "junit failed (instrument.txt): " + rest
    return True, ""


def _diff_all(text, case, config):
    """The last oracle line's differing files, or None (no list, or `over`)."""
    judged = [ln for ln in _lines(text, f"look case={case} config={config} ") if _field("verdict", ln)]
    listed = _field("diff_all", judged[-1]) if judged else None
    return None if listed in (None, "", "over") else listed.split(",")


def _at_predicted_pause(path):
    m = _PAUSE_NAME.match(path.rsplit("/", 1)[-1])
    return bool(m) and int(m.group(1)) in PREDICTED_PAUSES_MS


def _red(text, rid, reason):
    """§29.1: `predicted` or `not_predicted` for a failed row."""
    if reason.startswith(("not run", "not judged", "junit failed")):
        return "not_predicted"
    if rid in PREDICTED_WHOLE:
        return "predicted"
    if rid in PREDICTED_AT_PAUSES:
        case, config = ORACLE_CASES[rid]
        diffs = _diff_all(text, case, config)
        if diffs and all(_at_predicted_pause(p) for p in diffs):
            return "predicted"
    return "not_predicted"


def _row(text, rid, ok, why):
    """The row of [rid] from its judgement: pass, fail (marked predicted or not; §48.4, a product red) or, §45.3, not
    judged."""
    if ok is None:
        return Row(rid, NOT_JUDGED, "not judged: " + why, NOT_JUDGED)
    if not ok and why.startswith("PRODUCT red (harm)"):
        return Row(rid, "fail", why, PRODUCT_HARM)
    if not ok and why.startswith("PRODUCT red (detection)"):
        return Row(rid, "fail", why, PRODUCT_DETECTION)
    if not ok and why.startswith("PRODUCT red (harm or detection)"):
        return Row(rid, "fail", why, PRODUCT_EITHER)
    return Row(rid, "pass" if ok else "fail", why, "" if ok else _red(text, rid, why))


def _complete_empty(text):
    """Director decisions-7 §45.5: (passed, reason). The script counts, over every rows dump of the run, the COMPLETE
    rows of size 0 (`rt8 look complete_empty dumps= rows= complete_empty=`); one is red, and so is no dump counted."""
    lines = _lines(text, "rt8 look complete_empty ")
    if not lines:
        return False, "not run: no complete_empty line"
    last = lines[-1]
    dumps, found = _field("dumps", last), _field("complete_empty", last)
    if not (dumps and dumps.isdigit() and int(dumps) > 0):
        return False, f"not run: no rows dump counted (dumps={dumps})"
    # Fix round 1 (review I-3): a failed `run-as` pull is no evidence of 0. Director decisions-7 §57.3 H1: the proof
    # that a pull worked is the number of rows the case logged it dumped; an empty dump is «run» only when that number
    # is 0 (the EICAR cases, their file quarantined). A dump that differs from its count, or has none, is «not run».
    rows, unproven = _field("rows", last), _field("unproven_dumps", last)
    if not (rows and rows.isdigit() and int(rows) > 0):
        return False, f"not run: the dumps hold no rows (rows={rows})"
    if unproven != "0":
        return False, (f"not run: rows dumps not as many rows as their case logged, or no count: "
                       f"unproven_dumps={unproven or 'none'} {_field('unproven_dumps_all', last) or ''}").rstrip()
    if found != "0":
        return False, (f"COMPLETE rows of size 0 in the dumps: complete_empty={found} rows={_field('rows', last)} "
                       f"{_field('complete_empty_all', last) or ''}")
    return True, ""


def _save_as(text, proven):
    """Director decisions-7 §48.4 (M-10), §53.1, §53.2: (passed, reason). A stuck file in the oracle's line is a product
    red (harm) whatever else is missing: it is the evidence. A row still not the lower file's bytes with no stuck and
    no missing file, the pass settled and its rows dump not empty, is a product red too (detection, a missed write).
    Otherwise the oracle's verdict, then the case's three bursts, every file they wrote compared. «Not judged» (§45.3):
    a green with the oracle unproven on this version (8c), bursts lost with the trace's head, or the window hit on
    fewer than IN_WINDOW_MIN files (an EgtKorin look between a file's reopen and its first write)."""
    case, config = ORACLE_CASES["save-as"]
    judged = [ln for ln in _lines(text, f"look case={case} config={config} ") if _field("verdict", ln)]
    last = judged[-1] if judged else ""
    rest = last[len(f"look case={case} config={config} "):]
    stuck = _field("stuck", last)
    if stuck and stuck.isdigit() and int(stuck) > 0:
        return False, (f"PRODUCT red (harm): stuck={stuck} file(s) with EgtKorin on, the «Guardar como» pattern "
                       f"(decisions-7 §48.4, §53.1), to the director: {rest}")
    ok, why = _oracle(text, case, config)
    if not ok:
        row_diff, missing = _field("row_diff", last), _field("missing", last)
        if why == rest and missing == "0" and row_diff and row_diff.isdigit() and int(row_diff) > 0:
            return _save_as_detection(text, rest)
        return ok, why
    bursts = _lines(text, "rt8 look save_as burst=")
    if len(bursts) < SAVE_AS_BURSTS:
        lost = [ln for ln in _lines(text, f"rt8 look trace_parts case={case} config={config} ")
                if _field("judged", ln) == "no"]
        if lost:
            return None, (f"{len(bursts)} of {SAVE_AS_BURSTS} bursts in the trace, which lost its head "
                          f"(reason={_field('reason', lost[-1])}); the oracle saw no stuck file")
        return False, f"not run: {len(bursts)} of {SAVE_AS_BURSTS} bursts logged"
    written = sum(int(_field("written", ln)) if (_field("written", ln) or "").isdigit() else 0 for ln in bursts)
    if _field("files", last) != str(written):
        return False, f"the oracle compared files={_field('files', last)} of {written} written by the bursts"
    if not proven:
        return None, "no stuck file, but the oracle is unproven on this version: the positive control (8c) did not pass"
    window = _lines(text, "rt8 look save_as in_window=")
    hit = _field("in_window", window[-1]) if window else None
    if not (hit and hit.isdigit() and int(hit) >= IN_WINDOW_MIN):
        said = window[-1][len("rt8 look save_as "):] if window else "no in_window line"
        return None, (f"the window was not shown hit: in_window={hit or 'unknown'}, at least {IN_WINDOW_MIN} files "
                      f"with an EgtKorin look between the reopen and the first write needed (§53.2; {said})")
    # hz fix 2 (Nm-1, Nm-4): the count and the reopen-to-write gap per pause, shown on the green row too.
    return True, window[-1][len("rt8 look save_as "):]


def _save_as_detection(text, rest):
    """§53.1, hz fix 2 (NI-1, Nm-3): a row not the lower file's bytes, no file stuck or missing in the listing. The
    case's own dump must hold rows, and the pass must have settled. Then the empty reads tell the class. Director
    decisions-7 §57.3 H5: an empty read inside the window (the reopen's truncation, read as 0 bytes before the file's
    write; c9fcf0d: 40, 43, 0, 1 and 80 of them, all before the write) is no harm by itself. Only an empty read after
    the file's write (`modify_read_empty_after_write=N`, N > 0: a file stuck during the case whose view healed before
    the listing) is harm; a known 0 (or no empty read at all), a missed write, is detection; unknown names both. NI-1
    stands: a file read empty after its write is never labelled detection, and none of this is ever green."""
    dump = _lines(text, "rt8 look save_as dump_rows=")
    rows = _field("dump_rows", dump[-1]) if dump else None
    if not (rows and rows.isdigit() and int(rows) > 0):
        return False, f"not run: the case's rows dump holds no rows (dump_rows={rows or 'none'}): {rest}"
    settled, why = _settled(text, "save_as", watch=True)
    if not settled:
        return None, why.removeprefix("not judged: ") + ": " + rest
    window = _lines(text, "rt8 look save_as in_window=")
    mre = _field("modify_read_empty", window[-1]) if window else None
    # No empty read at all: none after a write either.
    after = "0" if mre == "0" else (_field("modify_read_empty_after_write", window[-1]) if window else None)
    if after and after.isdigit() and int(after) > 0:
        return False, (f"PRODUCT red (harm): stuck during the case, healed before the listing (modify_read_empty={mre} "
                       f"modify_read_empty_after_write={after}: read empty after the file's write; decisions-7 §53.1, "
                       f"§57.3), to the director: {rest}")
    if after == "0" and mre and mre.isdigit():
        return False, (f"PRODUCT red (detection): a row that is not a complete analysis of the lower file's bytes, "
                       f"with no stuck file, after the pass settled (modify_read_empty={mre}, none after a write: "
                       f"in-window reads, no harm by themselves; decisions-7 §53.1, §57.3), to the director: {rest}")
    return False, (f"PRODUCT red (harm or detection): a row not the lower file's bytes after the pass settled, and "
                   f"whether a file was read empty after its write is unknown (modify_read_empty={mre or 'none'} "
                   f"modify_read_empty_after_write={after or 'none'}): harm if it was stuck and healed, detection if "
                   f"the write was missed (decisions-7 §53.1), to the director: {rest}")


# Review hz I-2 (H-B, §44.4, §45.5): on these versions the view heals before the oracle lists; where 8c proved the
# oracle and stuck_watched's listing shows no stuck file, these rows read «not judged» (a platform cause), with the
# case trace's `rt8 scan modify-read-empty` count as the fact. On 34, 35 and 36 they stay required.
HEALING_SDKS = ("37",)
HEALED_ROWS = ("stuck-watched", "stuck-renamed", "stuck-restart", "media-reads")


def _healed(text, proven):
    """The «not judged» reason for HEALED_ROWS when the stuck view healed before the listing, else None."""
    sdk = _lines(text, "rt8 look sdk ")
    if not (proven and sdk and _field("sdk", sdk[-1]) in HEALING_SDKS):
        return None
    last, _ = _stuck_line(text, "stuck_watched")
    files = _field("files", last or "")
    if not (last and _field("stuck", last) == "0" and _field("missing", last) == "0" and files and files.isdigit()
            and int(files) > 0):
        return None
    fact = _lines(text, "rt8 look stuck_watched modify_read_empty=")
    count = _field("modify_read_empty", fact[-1]) if fact else "unknown"
    return (f"healed before the listing on API {_field('sdk', sdk[-1])} (H-B; §44.4, §45.5): stuck=0 of files={files} "
            f"with the oracle proven by 8c; the fact: modify_read_empty={count} in the case's trace")


def _heal(text, out, proven):
    """HEALED_ROWS that failed for want of a stuck file read «not judged» where the view healed (never green)."""
    why = _healed(text, proven)
    if why is None:
        return
    for rid in HEALED_ROWS:
        ok, reason = out[rid]
        if ok or reason.startswith("junit failed"):
            continue
        if rid == "stuck-restart":
            restart, _ = _stuck_line(text, "stuck_restart")
            if not (restart and _field("stuck", restart) == "0"):
                continue
        if rid == "media-reads":
            lines = _lines(text, "rt8 look stuck_watched media_reads=")
            if not lines or _field("asked", lines[-1]) != "0":
                continue
        out[rid] = (None, why)


def judge(text):
    """Every look row, in ROW_IDS order."""
    out = {}
    out["t0"] = _control(text, "t0", "t0")
    out["8c"] = _control(text, "pc", "pc")
    out["frozen-prefix"] = _frozen(text)
    out["isdir"] = _isdir(text)
    for rid, (case, config) in ORACLE_CASES.items():
        out[rid] = _oracle(text, case, config)
    for rid, case in (("t3", "never_closed"), ("self-look", "self_look"),
                      *((r, ORACLE_CASES[r][0]) for r in DROPPER_ROWS)):
        out[rid] = _moved(text, rid, case, out[rid])
    for rid in DROPPER_ROWS:
        if out[rid][0]:
            out[rid] = _dropper(text, rid)
    if out["held-empty"][0]:
        out["held-empty"] = _held_empty(text)
    if out["t3"][0]:
        out["t3"] = _t3(text)
    if out["self-look"][0]:
        out["self-look"] = _self_look(text)
    out["stuck-renamed"] = _stuck_renamed(text)
    for rid in ("stuck-watched", "stuck-renamed"):
        if out[rid][0]:
            out[rid] = _settled(text, "stuck_watched", watch=True)
    out["stuck-restart"] = _stuck_restart(text)
    out["media-reads"] = _media_reads(text)
    proven = out["8c"][0]
    for rid in (*T1_ROWS, *STUCK_ROWS, *STUCK_MORE_ROWS):
        if out[rid][0] and not proven:
            out[rid] = (False, "oracle unproven on this version: the positive control (8c) did not pass")
    _heal(text, out, proven)
    for rid, build in NONUTF8_ROWS.items():
        out[rid] = _nonutf8(text, build)
    for rid, case in PREMISE_ROWS.items():
        out[rid] = _premise(text, case)
    for rid in ARRIVAL_ROWS:
        out[rid] = _arrivals(text)
    out["complete-empty"] = _complete_empty(text)
    out["save-as"] = _save_as(text, proven)
    rows = [_row(text, rid, ok, why) for rid, (ok, why) in ((r, out[r]) for r in ROW_IDS if r not in OBSERVER_ROWS)]
    for rid, paths in OBSERVER_ROWS.items():
        result, why = _observers(text, paths)
        rows.append(Row(rid, result, why, {"pass": "", "fact": "fact"}.get(result, "not_predicted")))
    return rows


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: look_rows.py <look.txt>", file=sys.stderr)
        return 2
    text = Path(args[0]).read_text(encoding="utf-8", errors="replace") if Path(args[0]).exists() else ""
    for row in judge(text):
        print(row.line())
    return 0


if __name__ == "__main__":
    sys.exit(main())
