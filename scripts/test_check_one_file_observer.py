#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_one_file_observer.py."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_one_file_observer as co  # noqa: E402

W, C = co.WATCHER, co.COUNTER
WATCHER = """class FileWatcher(
    private val burst: BurstCounter = BurstCounter.process,
) {
    fun androidObserver() {
        val mask =
            FileObserver.CLOSE_WRITE or FileObserver.MODIFY
        val observer =
            object : FileObserver(dir, mask) {}
    }
}
"""
COUNTER = "class BurstCounter { companion object { val process = BurstCounter() } }\n"


def run(*extra, watcher=WATCHER):
    return co.check([(W, watcher), (C, COUNTER)] + list(extra))


class CheckTest(unittest.TestCase):
    def test_the_product_passes(self):
        self.assertEqual(co.main(["--root", str(Path(__file__).resolve().parent.parent)]), 0)

    def test_the_wiring_passes(self):
        self.assertEqual(run(), [])

    def test_a_second_observer_fails(self):
        self.assertEqual(len(run(("a/Other.kt", "val o = object : FileObserver(f) {}\n"))), 1)

    def test_an_observer_in_a_comment_or_string_passes(self):
        self.assertEqual(run(("a/Other.kt", '// FileObserver(f)\nval s = "FileObserver(f)"\n')), [])

    def test_an_alias_fails(self):
        self.assertEqual(len(run(("a/Other.kt", "import android.os.FileObserver as Fo\n"))), 1)

    def test_another_counter_fails(self):
        self.assertEqual(len(run(("a/Other.kt", "val b = BurstCounter()\n"))), 1)

    def test_a_counter_passed_to_the_watcher_fails(self):
        self.assertEqual(len(run(("a/Host.kt", "FileWatcher(roots, burst = mine)\n"))), 1)

    def test_a_mask_without_modify_fails(self):
        self.assertEqual(len(run(watcher=WATCHER.replace(" or FileObserver.MODIFY", ""))), 1)

    def test_a_variable_named_burst_elsewhere_passes(self):
        self.assertEqual(run(("a/Notifications.kt", "var burst = 0\nburst = 1\n")), [])

    def test_a_default_other_than_the_process_counter_fails(self):
        self.assertEqual(len(run(watcher=WATCHER.replace("= BurstCounter.process", "= mine"))), 1)

    def test_no_observer_fails(self):
        self.assertEqual(len(co.check([(C, COUNTER)])), 1)


if __name__ == "__main__":
    unittest.main()
