# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Director decisions-7 §79.3 (H-6, run 50573601147 on API 37.2: `nonutf8-nd` «not run: leftover» after
`twin_first_cleanup by=root … said=unrooted`): realtime_matrix.sh's root_rm and as_root try `adb root` as oracle()
does since §42.2 H-5, at most three tries 2 s apart, each one logged. The functions are taken from the script as they
are and run against the stand-in `adb` of test_realtime_matrix_h42.py; one whole run checks that what as_root returns
to its callers carries no log line."""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_realtime_matrix_h42 as rm  # noqa: E402

SCRIPT = (rm.ROOT / "scripts" / "realtime_matrix.sh").read_text(encoding="utf-8")
# The twin-first folder's cleanup as the script asks it (the stand-in answers `left=0 dir=no`).
CLEANUP = ("echo \"left=$(find '/data/media/0/Download/egtkorin-look-nonutf8-7-tw' -mindepth 1 2>/dev/null | wc -l)\" "
           "\"dir=$([ -e '/data/media/0/Download/egtkorin-look-nonutf8-7-tw' ] && echo yes || echo no)\"")
REFUSED = "rc=1 said=adb:_unable_to_connect_for_root:_closed id_u=2000"
ROOTED = "rc=0 said=restarting_adbd_as_root id_u=0"


def functions():
    """The script's root helpers (try_root, root_rm, as_root) verbatim, as defined before `spent`."""
    head = SCRIPT[:SCRIPT.index("\nspent() {")]
    found = re.findall(r"(?ms)^(?:try_root|root_rm|as_root)\(\) \{\n.*?^\}\n", head)
    assert any(f.startswith("root_rm()") for f in found) and any(f.startswith("as_root()") for f in found)
    return "".join(found)


def call(fn, arg, fails, look=True):
    """FN ARG under `set -euo pipefail` against the stand-in, `adb root` refused on the tries in FAILS; returns
    (stdout, stderr, look file or None, adb calls, sleeps)."""
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "bin").mkdir()
        (d / "fake").mkdir()
        (d / "fake" / "calls.txt").write_text("")
        (d / "bin" / "adb").write_text(rm.ADB, encoding="utf-8")
        (d / "bin" / "sleep").write_text(f'#!/bin/sh\necho "$@" >> {d}/sleeps.txt\n', encoding="utf-8")
        for f in (d / "bin").iterdir():
            f.chmod(0o755)
        (d / "sleeps.txt").write_text("")
        setup = f'look_file={d}/look.txt\n: > "$look_file"\n' if look else ""
        body = f"set -euo pipefail\n{setup}{functions()}\n{fn} \"$1\"\n"
        e = dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}", FAKE=str(d / "fake"),
                 FAKE_ROOT_FAILS=" ".join(map(str, fails)))
        done = subprocess.run(["bash", "-c", body, "bash", arg], env=e, capture_output=True, text=True, timeout=60,
                              check=False)
        assert done.returncode == 0, done.stderr
        return (done.stdout, done.stderr, (d / "look.txt").read_text() if look else None,
                (d / "fake" / "calls.txt").read_text().splitlines(), (d / "sleeps.txt").read_text().split())


def tries(text, fn):
    return [ln for ln in text.splitlines() if ln.startswith(f"rt8 root_try fn={fn} ")]


def unrooted_after(test, calls):
    """`adb unroot` and then `adb wait-for-device` after the last `adb root`, as before."""
    last_root = max(i for i, c in enumerate(calls) if c == "adb root")
    unroot = calls.index("adb unroot", last_root)
    test.assertEqual("adb wait-for-device", calls[unroot + 1])


class AsRootTest(unittest.TestCase):

    def test_two_refusals_then_rooted_returns_the_commands_output_and_logs_three_tries(self):
        out, err, look, calls, sleeps = call("as_root", CLEANUP, fails=(1, 2))
        self.assertEqual("left=0 dir=no", out)
        want = [f"rt8 root_try fn=as_root try=1 {REFUSED}", f"rt8 root_try fn=as_root try=2 {REFUSED}",
                f"rt8 root_try fn=as_root try=3 {ROOTED}"]
        self.assertEqual(want, tries(look, "as_root"))
        self.assertEqual(want, tries(err, "as_root"))
        self.assertEqual(3, calls.count("adb root"))
        self.assertEqual(3, calls.count("adb shell id -u"))
        self.assertEqual(["2", "2"], sleeps)
        self.assertEqual(1, sum(1 for c in calls if c.startswith("adb shell echo \"left=")))
        unrooted_after(self, calls)

    def test_three_refusals_print_unrooted_run_nothing_and_log_three_tries(self):
        out, err, look, calls, _ = call("as_root", CLEANUP, fails=(1, 2, 3))
        self.assertEqual("unrooted", out)
        self.assertEqual([f"rt8 root_try fn=as_root try={n} {REFUSED}" for n in (1, 2, 3)], tries(look, "as_root"))
        self.assertEqual(3, len(tries(err, "as_root")))
        self.assertEqual(3, calls.count("adb root"))
        self.assertFalse([c for c in calls if c.startswith("adb shell echo")])
        unrooted_after(self, calls)

    def test_rooted_at_once_tries_once(self):
        out, _, look, calls, sleeps = call("as_root", CLEANUP, fails=())
        self.assertEqual("left=0 dir=no", out)
        self.assertEqual([f"rt8 root_try fn=as_root try=1 {ROOTED}"], tries(look, "as_root"))
        self.assertEqual(1, calls.count("adb root"))
        self.assertEqual([], sleeps)


class RootRmTest(unittest.TestCase):
    RM = "adb shell rm -rf /data/media/0/Download/egtkorin-look-*"

    def test_two_refusals_then_rooted_removes_and_logs_three_tries(self):
        out, _, look, calls, sleeps = call("root_rm", "Download/egtkorin-look-*", fails=(1, 2))
        want = [f"rt8 root_try fn=root_rm try=1 {REFUSED}", f"rt8 root_try fn=root_rm try=2 {REFUSED}",
                f"rt8 root_try fn=root_rm try=3 {ROOTED}"]
        self.assertEqual(want, tries(look, "root_rm"))
        self.assertEqual(want, tries(out, "root_rm"))
        self.assertIn(self.RM, calls)
        self.assertEqual(["2", "2"], sleeps)
        unrooted_after(self, calls)

    def test_three_refusals_remove_nothing_and_log_three_tries(self):
        out, _, look, calls, _ = call("root_rm", "Download/egtkorin-look-*", fails=(1, 2, 3))
        want = [f"rt8 root_try fn=root_rm try={n} {REFUSED}" for n in (1, 2, 3)]
        self.assertEqual(want, tries(look, "root_rm"))
        self.assertEqual(want, tries(out, "root_rm"))
        self.assertFalse([c for c in calls if "rm -rf" in c])
        unrooted_after(self, calls)

    def test_before_the_look_file_exists_it_logs_to_stdout_only(self):
        """The non-UTF-8 probe's removal runs before look.txt is named (`set -u`)."""
        out, _, _, calls, _ = call("root_rm", "Download/egtkorin-nonutf8-*", fails=(1,), look=False)
        self.assertEqual([f"rt8 root_try fn=root_rm try=1 {REFUSED}", f"rt8 root_try fn=root_rm try=2 {ROOTED}"],
                         tries(out, "root_rm"))
        self.assertIn("adb shell rm -rf /data/media/0/Download/egtkorin-nonutf8-*", calls)


class WholeRunTest(unittest.TestCase):
    """The script whole: as_root's tries are logged and what it returns is still only the command's output."""

    @classmethod
    def setUpClass(cls):
        cls.look, cls.calls, cls.out = rm.run(not_debuggable=True)

    def test_the_twin_first_cleanup_is_rooted_and_logged(self):
        self.assertIn(f"rt8 root_try fn=as_root try=1 {ROOTED}", self.look)
        self.assertIn("rt8 look nonutf8 twin_first_cleanup by=root left=0 dir=no", self.look)
        self.assertNotIn("reason=leftover", self.look)

    def test_as_roots_answer_carries_no_log_line(self):
        line = next(ln for ln in self.look.splitlines() if ln.startswith("rt8 look inotify "))
        self.assertNotIn("root_try", line)
        self.assertNotIn("root_try", self.out.get("look-pc-control.try1.timing", ""))


if __name__ == "__main__":
    unittest.main()
