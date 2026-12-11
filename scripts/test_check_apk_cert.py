#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_apk_cert.py. Uses recorded `apksigner verify --verbose --print-certs` output and a fake
apksigner script; the real apksigner is exercised by the release workflow."""
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_apk_cert as cc  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "check_apk_cert.py"
REPO_README = Path(__file__).resolve().parent.parent / "README.md"
DIGEST = "99e9e61d84a94b372883e28cf84b2c85b52ac800bb833cd603b5dd822f4ceb0a"
# What the pinned apksigner (build-tools 37.0.0) prints on stderr for `verify --max-sdk-version 27` on a
# minSdk 34 APK, before the stack trace.
PROBE_34 = ("Exception in thread \"main\" java.lang.IllegalArgumentException: minSdkVersion from APK (34) > "
            "maxSdkVersion (27)\n\tat com.android.apksig.ApkVerifier.verifyAndGetMinSdkVersion(ApkVerifier.java:704)\n")
README_FP = "7F:AA:6B:25:F8:36:BF:FA:EE:64:E3:01:83:97:68:7C:83:67:76:1B:DB:9C:10:88:A5:0F:CB:06:DE:60:A5:58"


# Defaults: what the pinned apksigner prints for a minSdk 34 APK signed with
# --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true: the v2 block is there, but
# apksigner does not verify v2 when minSdk >= 28 and a v3 block exists, so it reports v2 false.
def output(v1="false", v2="false", v3="true", v31="false", signers=1, digests=(DIGEST,), verifies="Verifies"):
    lines = [
        verifies,
        "Verified using v1 scheme (JAR signing): %s" % v1,
        "Verified using v2 scheme (APK Signature Scheme v2): %s" % v2,
        "Verified using v3 scheme (APK Signature Scheme v3): %s" % v3,
        "Verified using v3.1 scheme (APK Signature Scheme v3.1): %s" % v31,
        "Verified using v3.2 scheme (APK Signature Scheme v3.2): false",
        "Verified using v4 scheme (APK Signature Scheme v4): false",
        "Verified for SourceStamp: false",
        "Number of signers: %d" % signers,
    ]
    for d in digests:
        lines += [
            "V3.0 Signer: certificate DN: CN=throwaway",
            "V3.0 Signer: certificate SHA-256 digest: %s" % d,
            "V3.0 Signer: certificate SHA-1 digest: 55ec1acf499198e220ad747263d02c6edbf45c1e",
            "V3.0 Signer: public key SHA-256 digest: fc4f454efda9de3c88387472d5c2290fb9f96fb118deaf692e77abf6d91a2a6d",
        ]
    return "\n".join(lines) + "\n"


def colon_upper(hexdigest):
    return ":".join(hexdigest[i:i + 2] for i in range(0, 64, 2)).upper()


class ReleaseConstant(unittest.TestCase):
    """The gate's default is the release certificate, hard-coded; the README must publish the same value."""

    def test_default_is_the_release_certificate(self):
        self.assertEqual(cc.RELEASE_CERT_SHA256, README_FP)

    def test_repository_readme_publishes_it(self):
        self.assertTrue(cc.readme_has(REPO_README.read_text(encoding="utf-8"), cc.RELEASE_CERT_SHA256))

    def test_readme_has(self):
        self.assertTrue(cc.readme_has("Huella:\n`%s`\n" % README_FP, README_FP))
        self.assertTrue(cc.readme_has("`%s`" % README_FP, README_FP.lower().replace(":", "")))
        self.assertFalse(cc.readme_has("Huella:\n`%s`\n" % colon_upper(DIGEST), README_FP))
        self.assertFalse(cc.readme_has("", README_FP))
        # A substring of a longer hex run is not the fingerprint.
        self.assertFalse(cc.readme_has("`%s:00`" % README_FP, README_FP))


class Normalise(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(cc.normalise(colon_upper(DIGEST)), DIGEST)
        self.assertEqual(cc.normalise(DIGEST.upper()), DIGEST)
        self.assertEqual(cc.normalise("  %s\n" % DIGEST), DIGEST)

    def test_rejects_non_sha256(self):
        for bad in ["", "abc", DIGEST[:-2], DIGEST + "00", "zz" + DIGEST[2:], "55ec1acf499198e220ad747263d02c6edbf45c1e"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                cc.normalise(bad)


class MinSdk(unittest.TestCase):
    def test_probe_names_the_min_sdk(self):
        self.assertEqual(cc.min_sdk_from_probe(1, PROBE_34), 34)
        self.assertEqual(cc.min_sdk_from_probe(1, PROBE_34.replace("(34)", "(28)")), 28)

    def test_probe_verified_means_at_most_27(self):
        self.assertEqual(cc.min_sdk_from_probe(0, "WARNING: something\n"), 27)

    def test_probe_other_failure_is_unknown(self):
        self.assertIsNone(cc.min_sdk_from_probe(1, "DOES NOT VERIFY\nERROR: No APK Signature Scheme v2 signature\n"))
        self.assertIsNone(cc.min_sdk_from_probe(1, ""))
        # Only the refusal for --max-sdk-version 27 counts.
        self.assertIsNone(cc.min_sdk_from_probe(1, PROBE_34.replace("maxSdkVersion (27)", "maxSdkVersion (30)")))

    def test_probe_reads_only_the_exception_line(self):
        # m1 of the signature-gate review: the message elsewhere (a warning quoting it, a path) is not the probe's
        # answer, nor is a minSdkVersion that does not exceed the maximum.
        quoted = "WARNING: saw 'minSdkVersion from APK (34) > maxSdkVersion (27)' earlier\n"
        self.assertIsNone(cc.min_sdk_from_probe(1, quoted))
        self.assertIsNone(cc.min_sdk_from_probe(1, "x" + PROBE_34))
        self.assertIsNone(cc.min_sdk_from_probe(1, PROBE_34.replace("(34)", "(27)")))
        self.assertIsNone(cc.min_sdk_from_probe(1, PROBE_34.replace("(34)", "(12)")))
        self.assertEqual(cc.min_sdk_from_probe(1, "Picked up JAVA_TOOL_OPTIONS: -Xmx1g\n" + PROBE_34), 34)
        bare = PROBE_34.replace('Exception in thread "main" ', "")
        self.assertEqual(cc.min_sdk_from_probe(1, bare), 34)

    def test_required_schemes(self):
        always = {"v1": "false", "v3": "true", "v3.1": "false"}
        for min_sdk in (28, 33, 34, 37):
            with self.subTest(min_sdk=min_sdk):
                self.assertEqual(cc.required_schemes(min_sdk), always)
        for min_sdk in (None, 24, 26, 27):
            with self.subTest(min_sdk=min_sdk):
                self.assertEqual(cc.required_schemes(min_sdk), dict(always, v2="true"))


class Check(unittest.TestCase):
    def test_accepts_matching_v3_single_signer_min_sdk_34(self):
        self.assertEqual(cc.check(output(), colon_upper(DIGEST), 34), [])

    def test_v2_is_not_needed_from_min_sdk_28(self):
        for v2 in ("true", "false"):
            for min_sdk in (28, 34):
                with self.subTest(v2=v2, min_sdk=min_sdk):
                    self.assertEqual(cc.check(output(v2=v2), DIGEST, min_sdk), [])

    def test_v2_is_required_below_28_or_when_min_sdk_is_unknown(self):
        for min_sdk in (None, 26, 27):
            with self.subTest(min_sdk=min_sdk):
                self.assertEqual(cc.check(output(v2="true"), DIGEST, min_sdk), [])
                errors = cc.check(output(v2="false"), DIGEST, min_sdk)
                self.assertTrue(any("v2" in e for e in errors), errors)

    def test_rejects_other_fingerprint(self):
        errors = cc.check(output(), README_FP, 34)
        self.assertEqual(len(errors), 1)
        self.assertIn("does not match", errors[0])

    def test_rejects_v1(self):
        for min_sdk in (None, 26, 34):
            with self.subTest(min_sdk=min_sdk):
                self.assertTrue(any("v1" in e for e in cc.check(output(v1="true", v2="true"), DIGEST, min_sdk)))

    def test_requires_v3(self):
        for min_sdk in (None, 26, 34):
            for v2 in ("true", "false"):
                with self.subTest(min_sdk=min_sdk, v2=v2):
                    self.assertTrue(any("v3 " in e for e in cc.check(output(v2=v2, v3="false"), DIGEST, min_sdk)))

    def test_rejects_v31_rotation(self):
        for min_sdk in (None, 34):
            with self.subTest(min_sdk=min_sdk):
                self.assertTrue(any("v3.1" in e for e in cc.check(output(v2="true", v31="true"), DIGEST, min_sdk)))

    def test_rejects_missing_scheme_line(self):
        for scheme in ("v1", "v3", "v3.1"):
            with self.subTest(scheme=scheme):
                text = "\n".join(l for l in output().splitlines()
                                 if not l.startswith("Verified using %s scheme" % scheme)) + "\n"
                self.assertTrue(any(scheme + " " in e for e in cc.check(text, DIGEST, 34)))
        text = output(v2="true").replace("Verified using v2 scheme (APK Signature Scheme v2): true\n", "")
        self.assertTrue(any("v2" in e for e in cc.check(text, DIGEST, 26)))

    def test_rejects_not_verified(self):
        self.assertTrue(cc.check(output(verifies="DOES NOT VERIFY"), DIGEST, 34))

    def test_rejects_several_signers(self):
        self.assertTrue(cc.check(output(signers=2, digests=(DIGEST, DIGEST)), DIGEST, 34))

    def test_rejects_extra_certificate(self):
        other = "00" * 32
        self.assertTrue(cc.check(output(digests=(DIGEST, other)), DIGEST, 34))

    def test_rejects_no_certificate(self):
        self.assertTrue(cc.check(output(digests=()), DIGEST, 34))

    def test_public_key_digest_is_not_the_certificate(self):
        pk = "fc4f454efda9de3c88387472d5c2290fb9f96fb118deaf692e77abf6d91a2a6d"
        self.assertTrue(cc.check(output(), pk, 34))

    def test_bad_expected_is_an_error(self):
        self.assertTrue(cc.check(output(), "not-a-fingerprint", 34))


class JarSignature(unittest.TestCase):
    """apksigner does not verify (and reports v1 false for) a v1 signature on a minSdk >= 24 APK,
    so v1 absence is also checked on the zip entries."""

    def test_unsigned_entries_pass(self):
        names = ["AndroidManifest.xml", "classes.dex", "META-INF/androidx.core_core.version",
                 "META-INF/services/hh", "META-INF/androidx/annotation/annotation/LICENSE.txt",
                 "META-INF/com/android/build/gradle/app-metadata.properties"]
        self.assertEqual(cc.jar_signature_entries(names), [])

    def test_v1_entries_are_reported(self):
        names = ["classes.dex", "META-INF/MANIFEST.MF", "META-INF/THROWAWA.SF", "META-INF/THROWAWA.RSA",
                 "META-INF/K.DSA", "META-INF/K.EC", "META-INF/x.sf"]
        self.assertEqual(cc.jar_signature_entries(names), names[1:])


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        self.out = d / "out.txt"
        self.fake = d / "apksigner"
        self.probe = d / "probe.txt"
        # Fake apksigner. `verify --verbose --print-certs APK`: prints the recorded output, exits with $FAKE_RC.
        # `verify --max-sdk-version 27 APK` (the minSdk probe): prints the recorded probe output on stderr,
        # exits with $FAKE_PROBE_RC. Any other arguments: exit 9.
        self.fake.write_text(
            "#!/bin/sh\n"
            'if [ "$1 $2 $3" = "verify --verbose --print-certs" ]; then cat "%s"; exit "${FAKE_RC:-0}"; fi\n'
            'if [ "$1 $2 $3" = "verify --max-sdk-version 27" ]; then cat "%s" >&2; exit "${FAKE_PROBE_RC:-1}"; fi\n'
            'echo "bad args: $*" >&2; exit 9\n' % (self.out, self.probe))
        self.fake.chmod(self.fake.stat().st_mode | stat.S_IXUSR)
        self.apk = d / "app.apk"
        self.make_apk([])

    def make_apk(self, extra):
        with zipfile.ZipFile(self.apk, "w") as z:
            for name in ["AndroidManifest.xml", "classes.dex", "META-INF/androidx.core_core.version"] + extra:
                z.writestr(name, b"x")

    def run_cli(self, expected, text, rc=0, extra=(), probe=PROBE_34, probe_rc=1):
        self.out.write_text(text)
        self.probe.write_text(probe)
        env = dict(os.environ, FAKE_RC=str(rc), FAKE_PROBE_RC=str(probe_rc))
        exp = [] if expected is None else ["--expected", expected]
        return subprocess.run([sys.executable, str(SCRIPT), "--apksigner", str(self.fake)] + exp + list(extra)
                              + [str(self.apk)], capture_output=True, text=True, env=env)

    def test_default_expected_is_the_release_certificate(self):
        r = self.run_cli(None, output())
        self.assertEqual(r.returncode, 1)
        self.assertIn("expected %s" % cc.normalise(README_FP), r.stderr)
        r = self.run_cli(None, output(digests=(cc.normalise(README_FP),)))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_fingerprint_out_is_the_measured_digest(self):
        fp_out = Path(self.tmp.name) / "fp.txt"
        r = self.run_cli(DIGEST.upper(), output(), extra=["--fingerprint-out", str(fp_out)])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(fp_out.read_text(), colon_upper(DIGEST) + "\n")

    def test_fingerprint_out_not_written_on_failure(self):
        fp_out = Path(self.tmp.name) / "fp.txt"
        r = self.run_cli(README_FP, output(), extra=["--fingerprint-out", str(fp_out)])
        self.assertEqual(r.returncode, 1)
        self.assertFalse(fp_out.exists())

    def test_require_in_readme(self):
        readme = Path(self.tmp.name) / "README.md"
        readme.write_text("Huella:\n`%s`\n" % README_FP)
        ok = output(digests=(cc.normalise(README_FP),))
        r = self.run_cli(None, ok, extra=["--require-in-readme", str(readme)])
        self.assertEqual(r.returncode, 0, r.stderr)
        readme.write_text("Huella:\n`%s`\n" % colon_upper(DIGEST))
        r = self.run_cli(None, ok, extra=["--require-in-readme", str(readme)])
        self.assertEqual(r.returncode, 1)
        self.assertIn("README", r.stderr)

    def test_pass(self):
        r = self.run_cli(colon_upper(DIGEST), output())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ok", r.stdout)

    def test_fail_on_readme_fingerprint(self):
        r = self.run_cli(README_FP, output())
        self.assertEqual(r.returncode, 1)
        self.assertIn("does not match", r.stderr)

    def test_fail_on_v1_entries_even_if_apksigner_says_false(self):
        self.make_apk(["META-INF/MANIFEST.MF", "META-INF/KEY.SF", "META-INF/KEY.RSA"])
        r = self.run_cli(DIGEST, output())
        self.assertEqual(r.returncode, 1)
        self.assertIn("v1", r.stderr)
        self.assertIn("META-INF/KEY.RSA", r.stderr)

    def test_pass_min_sdk_34_reports_v3(self):
        r = self.run_cli(DIGEST, output())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("minSdk 34, v3,", r.stdout)

    def test_min_sdk_below_28_requires_v2(self):
        r = self.run_cli(DIGEST, output(v2="false"), probe="", probe_rc=0)
        self.assertEqual(r.returncode, 1)
        self.assertIn("v2 scheme must be true", r.stderr)
        r = self.run_cli(DIGEST, output(v2="true"), probe="", probe_rc=0)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("v2+v3", r.stdout)

    def test_fail_when_min_sdk_is_unknown(self):
        r = self.run_cli(DIGEST, output(v2="true"), probe="ERROR: something else\n", probe_rc=1)
        self.assertEqual(r.returncode, 1)
        self.assertIn("--max-sdk-version 27", r.stderr)

    def test_fail_when_apksigner_fails(self):
        r = self.run_cli(DIGEST, output(), rc=1)
        self.assertEqual(r.returncode, 1)
        self.assertIn("apksigner", r.stderr)


if __name__ == "__main__":
    unittest.main()
