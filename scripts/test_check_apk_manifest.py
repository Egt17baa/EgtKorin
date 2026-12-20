#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_apk_manifest.py. Uses `aapt2 dump` output recorded from build-tools 37.0.0 and a fake
aapt2 script; the real aapt2 runs on the release and prueba APKs in the android workflow."""
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_apk_manifest as cm  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "check_apk_manifest.py"
EXPECTED_FILE = Path(__file__).resolve().parent.parent / "android" / "expected-permissions.txt"
EXPORTED_FILE = Path(__file__).resolve().parent.parent / "android" / "expected-exported.txt"
PKG = "io.github.egt17baa.egtkorin"
NS = "http://schemas.android.com/apk/res/android:"

PERMISSIONS = """package: io.github.egt17baa.egtkorin
permission: io.github.egt17baa.egtkorin.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION
uses-permission: name='android.permission.INTERNET'
uses-permission: name='android.permission.ACCESS_NETWORK_STATE'
uses-permission: name='android.permission.FOREGROUND_SERVICE'
uses-permission: name='android.permission.FOREGROUND_SERVICE_SPECIAL_USE'
uses-permission: name='android.permission.POST_NOTIFICATIONS'
uses-permission: name='android.permission.RECEIVE_BOOT_COMPLETED'
uses-permission: name='android.permission.QUERY_ALL_PACKAGES'
uses-permission: name='android.permission.REQUEST_DELETE_PACKAGES'
uses-permission: name='android.permission.WAKE_LOCK'
uses-permission: name='android.permission.MANAGE_EXTERNAL_STORAGE'
uses-permission: name='io.github.egt17baa.egtkorin.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION'
uses-permission: name='android.permission.CAMERA'
"""
CAMERA_LINE = "uses-permission: name='android.permission.CAMERA'"
SCAN_ACTIVITY = PKG + ".scan.zxing.ScanCaptureActivity"
ANALYZER_SERVICE = PKG + ".analyzer.FileAnalyzerService"
CAMERA_FEATURES = ("android.hardware.camera", "android.hardware.camera.autofocus", "android.hardware.camera.any")


def s(name, value):
    return '            A: %s%s(0x01010003)="%s" (Raw: "%s")' % (NS, name, value, value)


def component(tag, name, exported=None, permission=None, intent_filter=False, filters=None, attrs=()):
    lines = ["          E: %s (line=1)" % tag, s("name", name)]
    if permission is not None:
        lines.append(s("permission", permission))
    if exported is not None:
        lines.append("            A: %sexported(0x01010010)=%s" % (NS, exported))
    for k, v in attrs:  # (name, raw value as aapt2 prints it)
        lines.append("            A: %s%s(0x01010011)=%s" % (NS, k, v))
    for actions, categories, data in (filters or ()):
        lines.append("              E: intent-filter (line=2)")
        for tag_, values in (("action", actions), ("category", categories)):
            for v in values:
                lines += ["                  E: %s (line=2)" % tag_,
                          '                    A: %sname(0x01010003)="%s" (Raw: "x")' % (NS, v)]
        if data:
            lines.append("                  E: data (line=2)")
            lines += ['                    A: %s%s(0x01010003)="%s" (Raw: "x")' % (NS, k, v) for k, v in data]
    if intent_filter:
        lines += ["              E: intent-filter (line=2)", "                  E: action (line=2)",
                  '                    A: %sname(0x01010003)="android.intent.action.MAIN" (Raw: "x")' % NS]
    return lines


LAUNCHER = (["android.intent.action.MAIN"], ["android.intent.category.LAUNCHER"], None)


def q(value):
    """A string value as aapt2 prints it."""
    return '"%s" (Raw: "%s")' % (value, value)


def feature(name, required="false"):
    lines = ["      E: uses-feature (line=7)"]
    if name is not None:
        lines.append(s("name", name).replace("            ", "        "))
    if required is not None:
        lines.append("        A: %srequired(0x0101028e)=%s" % (NS, required))
    return lines


def scan_activity(process=":scan", exported="false", extra_attrs=(), intent_filter=False):
    attrs = [("process", q(process))] if process is not None else []
    attrs += [("excludeFromRecents", "true"), ("stateNotNeeded", "true")] + list(extra_attrs)
    return component("activity", SCAN_ACTIVITY, exported, intent_filter=intent_filter, attrs=attrs)


def analyzer_service(process=":analyzer", isolated="true"):
    attrs = [("process", q(process))] if process is not None else []
    if isolated is not None:
        attrs.append(("isolatedProcess", isolated))
    return component("service", ANALYZER_SERVICE, "false", attrs=attrs)


def tree(allow_backup="false", extra=(), features=CAMERA_FEATURES, scan=True, analyzer=True):
    lines = [
        "N: android=http://schemas.android.com/apk/res/android (line=2)",
        "  E: manifest (line=2)",
        '    A: package="%s" (Raw: "%s")' % (PKG, PKG),
        "      E: uses-permission (line=5)",
        s("name", "android.permission.INTERNET").replace("            ", "        "),
    ]
    for f in features:
        lines += feature(f)
    lines.append("      E: application (line=13)")
    if allow_backup is not None:
        lines.append("        A: %sallowBackup(0x01010280)=%s" % (NS, allow_backup))
    lines += component("activity", PKG + ".MainActivity", "true", filters=[LAUNCHER])
    lines += component("service", PKG + ".filter.EgtKorinVpnService", "false", "android.permission.BIND_VPN_SERVICE",
                       intent_filter=True)
    lines += component("receiver", PKG + ".filter.BootReceiver", "false", intent_filter=True)
    lines += component("provider", "androidx.startup.InitializationProvider", "false")
    lines += component("service", "androidx.work.impl.background.systemjob.SystemJobService", "true",
                       "android.permission.BIND_JOB_SERVICE")
    lines += component("receiver", "androidx.work.impl.diagnostics.DiagnosticsReceiver", "true",
                       "android.permission.DUMP", filters=[(["androidx.work.diagnostics.REQUEST_DIAGNOSTICS"], [], None)])
    lines += component("receiver", "androidx.work.impl.utils.ForceStopRunnable$BroadcastReceiver")
    if scan:
        lines += scan_activity()
    if analyzer:
        lines += analyzer_service()
    for e in extra:
        lines += e
    return "\n".join(lines) + "\n"


class PermissionsTest(unittest.TestCase):
    def expected(self):
        return cm.expected_lines(EXPECTED_FILE.read_text(encoding="utf-8"))

    def test_repository_file_matches_the_recorded_release_dump(self):
        actual = cm.normalised_permissions(PERMISSIONS, PKG)
        self.assertEqual(cm.compare_permissions(actual, self.expected()), [])

    def test_prueba_id_is_normalised_too(self):
        dump = PERMISSIONS.replace(PKG, PKG + ".prueba")
        actual = cm.normalised_permissions(dump, PKG + ".prueba")
        self.assertEqual(cm.compare_permissions(actual, self.expected()), [])

    def test_order_does_not_matter(self):
        actual = list(reversed(cm.normalised_permissions(PERMISSIONS, PKG)))
        self.assertEqual(cm.compare_permissions(actual, self.expected()), [])

    def test_an_extra_permission_fails(self):
        dump = PERMISSIONS + "uses-permission: name='android.permission.READ_CONTACTS'\n"
        errors = cm.compare_permissions(cm.normalised_permissions(dump, PKG), self.expected())
        self.assertEqual(len(errors), 1)
        self.assertIn("READ_CONTACTS", errors[0])

    def test_a_max_sdk_variant_is_another_line(self):
        dump = PERMISSIONS.replace("'android.permission.WAKE_LOCK'", "'android.permission.WAKE_LOCK' maxSdkVersion='30'")
        errors = cm.compare_permissions(cm.normalised_permissions(dump, PKG), self.expected())
        self.assertEqual(len(errors), 2, errors)

    def test_a_missing_permission_fails(self):
        dump = PERMISSIONS.replace("uses-permission: name='android.permission.INTERNET'\n", "")
        errors = cm.compare_permissions(cm.normalised_permissions(dump, PKG), self.expected())
        self.assertEqual(errors, ["expected permission missing from the APK: uses-permission: "
                                  "name='android.permission.INTERNET'"])

    def test_another_package_id_is_not_normalised(self):
        dump = PERMISSIONS.replace(PKG, "com.example")
        self.assertTrue(cm.compare_permissions(cm.normalised_permissions(dump, PKG), self.expected()))

    def test_storage_is_all_files_access_only(self):
        # Plan 5b §5.9, Android 14+ only (2026-12-11): MANAGE_EXTERNAL_STORAGE, and no READ_/WRITE_EXTERNAL_STORAGE,
        # not even with maxSdkVersion='29'.
        expected = self.expected()
        self.assertIn("uses-permission: name='android.permission.MANAGE_EXTERNAL_STORAGE'", expected)
        self.assertFalse([line for line in expected if "_EXTERNAL_STORAGE'" in line and "MANAGE_" not in line])
        for legacy in ("READ", "WRITE"):
            dump = PERMISSIONS + "uses-permission: name='android.permission.%s_EXTERNAL_STORAGE' maxSdkVersion='29'\n" % legacy
            errors = cm.compare_permissions(cm.normalised_permissions(dump, PKG), expected)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("%s_EXTERNAL_STORAGE" % legacy, errors[0])

    def test_camera_is_pinned_on_purpose(self):
        # Plan 5c Task 21b (amendment 71): the live QR scan. Taking CAMERA out of the APK or out of the file is red.
        expected = self.expected()
        self.assertIn(CAMERA_LINE, expected)
        without = cm.normalised_permissions(PERMISSIONS.replace(CAMERA_LINE + "\n", ""), PKG)
        self.assertEqual(cm.compare_permissions(without, expected),
                         ["expected permission missing from the APK: " + CAMERA_LINE])
        actual = cm.normalised_permissions(PERMISSIONS, PKG)
        self.assertEqual(cm.compare_permissions(actual, [e for e in expected if e != CAMERA_LINE]),
                         ["permission not in the expected list: " + CAMERA_LINE])

    def test_comments_and_blank_lines_are_ignored(self):
        self.assertEqual(cm.expected_lines("# c\n\n  a  \n#d\nb\n"), ["a", "b"])


def check(xmltree):
    return cm.check_manifest(xmltree, cm.parse_exported(EXPORTED_FILE.read_text(encoding="utf-8")))


class ManifestTest(unittest.TestCase):
    def test_reviewed_manifest_passes(self):
        self.assertEqual(check(tree()), [])

    def test_allow_backup_must_be_false(self):
        self.assertEqual(len(check(tree(allow_backup="true"))), 1)
        self.assertEqual(len(check(tree(allow_backup=None))), 1, "absent means true")

    def test_old_aapt2_boolean_format(self):
        old = tree().replace("=false", "=(type 0x12)0x0").replace("=true", "=(type 0x12)0xffffffff")
        self.assertEqual(check(old), [])
        bad = tree(allow_backup="(type 0x12)0xffffffff")
        self.assertEqual(len(check(bad)), 1)

    def test_an_unreviewed_exported_component_fails(self):
        extra = component("receiver", PKG + ".Leak", "true")
        errors = check(tree(extra=[extra]))
        self.assertEqual(errors, ["receiver %s.Leak is exported and not in the reviewed list" % PKG])

    def test_implicit_export_through_an_intent_filter_fails(self):
        extra = component("service", PKG + ".Implicit", intent_filter=True)
        self.assertEqual(len(check(tree(extra=[extra]))), 1)

    def test_reviewed_component_with_the_wrong_permission_fails(self):
        pi = "androidx.profileinstaller.action."
        extra = component("receiver", "androidx.profileinstaller.ProfileInstallReceiver", "true", filters=[
            ([pi + a], [], None) for a in ("INSTALL_PROFILE", "SKIP_FILE", "SAVE_PROFILE", "BENCHMARK_OPERATION")])
        errors = check(tree(extra=[extra]))
        self.assertEqual(len(errors), 1)
        self.assertIn("android.permission.DUMP", errors[0])

    def test_vpn_service_must_not_be_exported(self):
        t = tree().replace(
            '%sexported(0x01010010)=false\n              E: intent-filter' % NS,
            '%sexported(0x01010010)=true\n              E: intent-filter' % NS, 1)
        errors = check(t)
        self.assertEqual(errors, ["service %s.filter.EgtKorinVpnService is exported and not in the reviewed list" % PKG])

    def test_an_extra_action_on_the_launcher_fails(self):
        t = tree().replace('"android.intent.action.MAIN" (Raw: "x")',
                           '"android.intent.action.MAIN" (Raw: "x")\n                  E: action (line=2)\n'
                           '                    A: %sname(0x01010003)="android.intent.action.SEND" (Raw: "x")' % NS, 1)
        errors = check(t)
        self.assertEqual(len(errors), 2, errors)  # the filter is now another one: extra and missing
        self.assertTrue(any("android.intent.action.SEND" in e and "not in the reviewed" in e for e in errors))

    def test_a_second_filter_with_a_data_scheme_fails(self):
        extra = (["android.intent.action.VIEW"], ["android.intent.category.BROWSABLE"], [("scheme", "egtkorin")])
        lines = component("activity", PKG + ".MainActivity", "true", filters=[LAUNCHER, extra])
        full = tree().splitlines()
        i = full.index("          E: activity (line=1)")
        j = next(k for k in range(i + 1, len(full)) if full[k].startswith("          E: "))
        t = "\n".join(full[:i] + lines + full[j:]) + "\n"
        errors = check(t)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("scheme=egtkorin", errors[0])

    def test_a_missing_reviewed_filter_fails(self):
        full = tree().splitlines()
        i = full.index("          E: activity (line=1)")
        j = next(k for k in range(i + 1, len(full)) if full[k].startswith("          E: "))
        t = "\n".join(full[:i] + component("activity", PKG + ".MainActivity", "true") + full[j:]) + "\n"
        errors = check(t)
        self.assertEqual(len(errors), 1)
        self.assertIn("lacks the reviewed intent filter", errors[0])

    def test_an_exported_provider_fails_even_if_listed(self):
        extra = component("provider", PKG + ".Files", "true")
        errors = check(tree(extra=[extra]))
        self.assertEqual(len(errors), 1)
        self.assertIn("must never be exported", errors[0])
        with self.assertRaises(ValueError):
            cm.parse_exported("provider %s.Files - -\n" % PKG)

    def test_a_provider_with_an_intent_filter_and_no_exported_fails(self):
        extra = component("provider", PKG + ".Files", intent_filter=True)
        self.assertEqual(len(check(tree(extra=[extra]))), 1)

    def test_an_exported_receiver_not_listed_fails(self):
        extra = component("receiver", PKG + ".Remote", "true", "android.permission.DUMP")
        self.assertEqual(check(tree(extra=[extra])),
                         ["receiver %s.Remote is exported and not in the reviewed list" % PKG])

    def test_a_listed_service_must_keep_its_permission(self):
        t = tree().replace(
            s("permission", "android.permission.BIND_JOB_SERVICE"), "")
        errors = check(t)
        self.assertEqual(len(errors), 1)
        self.assertIn("BIND_JOB_SERVICE", errors[0])

    def test_the_exported_file_lists_only_the_known_doors(self):
        listed = cm.parse_exported(EXPORTED_FILE.read_text(encoding="utf-8"))
        self.assertEqual(listed[("activity", PKG + ".MainActivity")][0], None)
        self.assertNotIn(("service", PKG + ".filter.EgtKorinVpnService"), listed)
        self.assertFalse([k for k in listed if k[0] == "provider"])

    def share_activity(self, filters):
        return component("activity", PKG + ".ui.files.ShareActivity", "true", filters=filters)

    SHARE = [(["android.intent.action.SEND"], ["android.intent.category.DEFAULT"], [("mimeType", "*/*")]),
             (["android.intent.action.SEND_MULTIPLE"], ["android.intent.category.DEFAULT"], [("mimeType", "*/*")])]

    def test_the_share_activity_with_its_reviewed_filters_passes(self):
        # Plan 5b Task 24: «Compartir con EgtKorin», reviewed: SEND and SEND_MULTIPLE of any type, no permission.
        listed = cm.parse_exported(EXPORTED_FILE.read_text(encoding="utf-8"))
        self.assertEqual(listed[("activity", PKG + ".ui.files.ShareActivity")][0], None)
        self.assertEqual(check(tree(extra=[self.share_activity(self.SHARE)])), [])

    def test_the_share_activity_takes_no_other_way_in(self):
        for extra in (
            (["android.intent.action.VIEW"], ["android.intent.category.DEFAULT"], [("mimeType", "*/*")]),
            (["android.intent.action.SEND"], ["android.intent.category.DEFAULT"], [("scheme", "file")]),
            (["android.intent.action.SEND", "android.intent.action.VIEW"], ["android.intent.category.DEFAULT"],
             [("mimeType", "*/*")]),
        ):
            errors = check(tree(extra=[self.share_activity(self.SHARE + [extra])]))
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("not in the reviewed list", errors[0])
        errors = check(tree(extra=[self.share_activity(self.SHARE[:1])]))
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("lacks the reviewed intent filter", errors[0])

    PROCESS_TEXT = [(["android.intent.action.PROCESS_TEXT"], ["android.intent.category.DEFAULT"],
                     [("mimeType", "text/plain")])]

    def process_text_activity(self, filters):
        return component("activity", PKG + ".ui.check.ProcessTextActivity", "true", filters=filters)

    def test_the_process_text_activity_with_its_reviewed_filter_passes(self):
        # Plan 5c Task 23: «Comprobar con EgtKorin», reviewed: PROCESS_TEXT of text/plain only, no permission.
        listed = cm.parse_exported(EXPORTED_FILE.read_text(encoding="utf-8"))
        self.assertEqual(listed[("activity", PKG + ".ui.check.ProcessTextActivity")][0], None)
        extra = [self.share_activity(self.SHARE), self.process_text_activity(self.PROCESS_TEXT)]
        self.assertEqual(check(tree(extra=extra)), [])

    def test_the_process_text_activity_takes_no_other_way_in(self):
        for extra in (
            (["android.intent.action.SEND"], ["android.intent.category.DEFAULT"], [("mimeType", "text/plain")]),
            (["android.intent.action.PROCESS_TEXT"], ["android.intent.category.DEFAULT"], [("mimeType", "*/*")]),
            (["android.intent.action.VIEW"], ["android.intent.category.BROWSABLE"], [("scheme", "https")]),
        ):
            errors = check(tree(extra=[self.process_text_activity(self.PROCESS_TEXT + [extra])]))
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("not in the reviewed list", errors[0])
        errors = check(tree(extra=[self.process_text_activity([])]))
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("lacks the reviewed intent filter", errors[0])

    def test_bad_exported_file_lines_are_rejected(self):
        for bad in ("activity only-two\n", "widget a - -\n", "activity a -\n", "activity a - -\nactivity a - -\n"):
            with self.assertRaises(ValueError, msg=bad):
                cm.parse_exported(bad)

    def test_a_resource_reference_for_exported_fails(self):
        extra = component("service", PKG + ".Ref", "@0x7f050001")
        errors = check(tree(extra=[extra]))
        self.assertEqual(len(errors), 1)
        self.assertIn("not a literal boolean", errors[0])


class ScanManifestTest(unittest.TestCase):
    """Plan 5c Task 21b (amendment 71, director decisions-7 §87.2 and §92.3): the camera capture in its own `:scan`
    process, the processes pinned, the camera features never required and pinned exactly."""

    def errors_with(self, needle, t):
        errors = check(t)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn(needle, errors[0])

    def test_capture_activity_is_not_exported_and_runs_in_scan(self):
        self.assertEqual(check(tree()), [])
        self.assertEqual(check(tree().replace('=":scan" (Raw: ":scan")', '="%s:scan" (Raw: "%s:scan")' % (PKG, PKG))),
                         [], "the process written with the package is the same process")
        errors = check(tree(scan=False, extra=[scan_activity(exported="true")]))
        self.assertEqual(len(errors), 2, errors)  # not explicitly false, and exported without review
        self.assertTrue(all("exported" in e for e in errors), errors)
        self.errors_with("android:exported", tree(scan=False, extra=[scan_activity(exported=None)]))
        self.errors_with("intent filter", tree(scan=False, extra=[scan_activity(intent_filter=True)]))
        self.errors_with("process", tree(scan=False, extra=[scan_activity(process=None)]))
        self.errors_with("runs in :analyzer", tree(scan=False, extra=[scan_activity(process=":analyzer")]))
        self.errors_with("excludeFromRecents", tree(scan=False, extra=[component(
            "activity", SCAN_ACTIVITY, "false", attrs=[("process", q(":scan"))])]))
        self.errors_with("absent", tree(scan=False))
        # Another app's process with the same suffix is not ours.
        self.errors_with("process", tree(scan=False, extra=[scan_activity(process="com.example:scan")]))

    def test_scan_process_holds_only_the_capture_activity(self):
        for tag in ("service", "receiver", "provider", "activity"):
            extra = component(tag, PKG + ".Other", "false", attrs=[("process", q(":scan"))])
            self.errors_with(":scan", tree(extra=[extra]))
        extra = component("service", PKG + ".Other", "false", attrs=[("process", q(":analyzer")),
                                                                     ("isolatedProcess", "true")])
        self.errors_with(":analyzer", tree(extra=[extra]))
        self.errors_with("isolatedProcess", tree(analyzer=False, extra=[analyzer_service(isolated="false")]))
        self.errors_with("isolatedProcess", tree(analyzer=False, extra=[analyzer_service(isolated=None)]))
        self.errors_with("runs in :scan", tree(analyzer=False, extra=[analyzer_service(process=":scan")]))
        self.errors_with(":other", tree(extra=[component("service", PKG + ".Other", "false",
                                                         attrs=[("process", q(":other"))])]))
        self.errors_with("absent", tree(analyzer=False))
        app = tree().replace("      E: application (line=13)\n",
                             "      E: application (line=13)\n        A: %sprocess(0x01010011)=%s\n" % (NS, q(":x")))
        self.assertTrue([e for e in check(app) if "<application>" in e], check(app))

    def test_no_camera_foreground_service_type(self):
        fgs = "androidx.work.impl.foreground.SystemForegroundService"
        for raw in ("(type 0x11)0x40", "(type 0x11)0x40000041", q("camera"), q("dataSync|camera")):
            extra = component("service", fgs, "false", attrs=[("foregroundServiceType", raw)])
            self.errors_with("camera", tree(extra=[extra]))
        for raw in ("(type 0x11)0x40000000", "(type 0x11)0x1", q("specialUse")):
            extra = component("service", fgs, "false", attrs=[("foregroundServiceType", raw)])
            self.assertEqual(check(tree(extra=[extra])), [], raw)

    def test_camera_features_are_never_required(self):
        for f in CAMERA_FEATURES:
            others = [x for x in CAMERA_FEATURES if x != f]
            for required in ("true", None, "(type 0x12)0xffffffff"):
                t = tree(features=others, extra=())
                t = t.replace("      E: application (line=13)\n",
                              "\n".join(feature(f, required)) + "\n      E: application (line=13)\n")
                self.errors_with("required", t)

    def test_uses_feature_set_is_pinned_exactly(self):
        for f in ("android.hardware.camera.front", "android.hardware.camera.flash", "android.hardware.wifi",
                  "android.hardware.screen.landscape"):
            self.errors_with(f, tree(features=CAMERA_FEATURES + (f,)))
        self.errors_with("android.hardware.camera.any", tree(features=CAMERA_FEATURES[:2]))
        glES = tree().replace("      E: application (line=13)\n",
                              "      E: uses-feature (line=7)\n        A: %sglEsVersion(0x01010281)=(type 0x11)0x20000\n"
                              "      E: application (line=13)\n" % NS)
        self.errors_with("uses-feature", glES)

    def test_library_capture_activity_absent_from_apk(self):
        extra = component("activity", "com.journeyapps.barcodescanner.CaptureActivity", "false")
        self.errors_with("com.journeyapps.barcodescanner.CaptureActivity", tree(extra=[extra]))


class MainTest(unittest.TestCase):
    def fake_aapt2(self, d, permissions, xmltree, fail=False):
        (d / "perm.txt").write_text(permissions, encoding="utf-8")
        (d / "tree.txt").write_text(xmltree, encoding="utf-8")
        aapt2 = d / "aapt2"
        aapt2.write_text(
            "#!/bin/sh\n%s"
            '[ "$2" = permissions ] && exec cat "%s"\nexec cat "%s"\n' % (
                "echo broken >&2; exit 3\n" if fail else "", d / "perm.txt", d / "tree.txt"),
            encoding="utf-8")
        aapt2.chmod(aapt2.stat().st_mode | stat.S_IXUSR)
        return aapt2

    def run_main(self, permissions=PERMISSIONS, xmltree=None, fail=False):
        with tempfile.TemporaryDirectory() as t:
            aapt2 = self.fake_aapt2(Path(t), permissions, xmltree or tree(), fail)
            return subprocess.run(
                [sys.executable, str(SCRIPT), "--aapt2", str(aapt2), "--expected", str(EXPECTED_FILE), "--exported", str(EXPORTED_FILE),
                 "--package", PKG, "app.apk"], capture_output=True, text=True, env=dict(os.environ))

    def test_passes(self):
        r = self.run_main()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ok app.apk", r.stdout)

    def test_fails_on_permission_and_manifest_problems_together(self):
        r = self.run_main(PERMISSIONS + "uses-permission: name='android.permission.RECORD_AUDIO'\n",
                          tree(allow_backup="true"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("RECORD_AUDIO", r.stderr)
        self.assertIn("allowBackup", r.stderr)

    def test_fails_when_aapt2_fails(self):
        r = self.run_main(fail=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("broken", r.stderr)


if __name__ == "__main__":
    unittest.main()
