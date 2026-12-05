#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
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
README_FP = "7F:AA:6B:25:F8:36:BF:FA:EE:64:E3:01:83:97:68:7C:83:67:76:1B:DB:9C:10:88:A5:0F:CB:06:DE:60:A5:58"


def output(v1="false", v2="true", v3="true", v31="false", signers=1, digests=(DIGEST,), verifies="Verifies"):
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


class Check(unittest.TestCase):
    def test_accepts_matching_v2_v3_single_signer(self):
        self.assertEqual(cc.check(output(), colon_upper(DIGEST)), [])

    def test_rejects_other_fingerprint(self):
        errors = cc.check(output(), README_FP)
        self.assertEqual(len(errors), 1)
        self.assertIn("does not match", errors[0])

    def test_rejects_v1(self):
        self.assertTrue(any("v1" in e for e in cc.check(output(v1="true"), DIGEST)))

    def test_requires_v2_and_v3(self):
        self.assertTrue(any("v2" in e for e in cc.check(output(v2="false"), DIGEST)))
        self.assertTrue(any("v3 " in e for e in cc.check(output(v3="false"), DIGEST)))

    def test_rejects_v31_rotation(self):
        self.assertTrue(any("v3.1" in e for e in cc.check(output(v31="true"), DIGEST)))

    def test_rejects_missing_scheme_line(self):
        text = output().replace("Verified using v2 scheme (APK Signature Scheme v2): true\n", "")
        self.assertTrue(any("v2" in e for e in cc.check(text, DIGEST)))

    def test_rejects_not_verified(self):
        self.assertTrue(cc.check(output(verifies="DOES NOT VERIFY"), DIGEST))

    def test_rejects_several_signers(self):
        self.assertTrue(cc.check(output(signers=2, digests=(DIGEST, DIGEST)), DIGEST))

    def test_rejects_extra_certificate(self):
        other = "00" * 32
        self.assertTrue(cc.check(output(digests=(DIGEST, other)), DIGEST))

    def test_rejects_no_certificate(self):
        self.assertTrue(cc.check(output(digests=()), DIGEST))

    def test_public_key_digest_is_not_the_certificate(self):
        pk = "fc4f454efda9de3c88387472d5c2290fb9f96fb118deaf692e77abf6d91a2a6d"
        self.assertTrue(cc.check(output(), pk))

    def test_bad_expected_is_an_error(self):
        self.assertTrue(cc.check(output(), "not-a-fingerprint"))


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
        # Fake apksigner: checks its arguments, prints the recorded output, exits with $FAKE_RC.
        self.fake.write_text(
            "#!/bin/sh\n"
            '[ "$1 $2 $3" = "verify --verbose --print-certs" ] || { echo "bad args: $*" >&2; exit 9; }\n'
            'cat "%s"\nexit "${FAKE_RC:-0}"\n' % self.out)
        self.fake.chmod(self.fake.stat().st_mode | stat.S_IXUSR)
        self.apk = d / "app.apk"
        self.make_apk([])

    def make_apk(self, extra):
        with zipfile.ZipFile(self.apk, "w") as z:
            for name in ["AndroidManifest.xml", "classes.dex", "META-INF/androidx.core_core.version"] + extra:
                z.writestr(name, b"x")

    def run_cli(self, expected, text, rc=0, extra=()):
        self.out.write_text(text)
        env = dict(os.environ, FAKE_RC=str(rc))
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

    def test_fail_when_apksigner_fails(self):
        r = self.run_cli(DIGEST, output(), rc=1)
        self.assertEqual(r.returncode, 1)
        self.assertIn("apksigner", r.stderr)


if __name__ == "__main__":
    unittest.main()
