#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Fingerprint gate for a signed APK.

Runs `apksigner verify --verbose --print-certs APK` and passes only if the APK verifies, is signed
with the v3 scheme, not with v1 nor v3.1 (no key rotation yet), has exactly one signer, and every
certificate SHA-256 digest printed equals --expected.
v2 is required only if the APK's minSdkVersion is below 28. From Android 9 (API 28) the platform
verifies v3 and falls back to v2 only when there is no v3 block, and apksigner's ApkVerifier mirrors
that: it verifies v2 only if minSdkVersion < 28 or no v3/v3.1 block was found, so with minSdk >= 28
and a v3 block it reports v2 false even when the v2 block is there (tools/apksig ApkVerifier.java,
verify(DataSource), line 326 in build-tools 37.0.0). The minSdkVersion is the one apksigner itself
reads from the APK: `apksigner verify --max-sdk-version 27` refuses an APK whose minSdkVersion is
above 27 and names it. The app's minSdk is 34 (Android 14), where v2 is never used; v3 must verify.
apksigner neither verifies nor reports a v1 signature on a minSdk >= 24 APK, so v1 absence is also
checked on the zip itself: no META-INF/MANIFEST.MF and no META-INF/*.SF|RSA|DSA|EC.
--expected defaults to RELEASE_CERT_SHA256, the release certificate hard-coded here (a key rotation
needs an explicit change to this file); it accepts any case, with or without colons.
--require-in-readme FILE also fails unless FILE publishes the expected fingerprint as AB:CD:...
--fingerprint-out FILE receives, on success only, the measured certificate SHA-256 (AB:CD:... form).
Exit 0 on success, 1 on any failure (reasons on stderr). Standard library only.
"""
import argparse
import re
import subprocess
import sys
import zipfile

# SHA-256 of the release certificate (CN=Egt17baa), the one published in README.md.
RELEASE_CERT_SHA256 = "7F:AA:6B:25:F8:36:BF:FA:EE:64:E3:01:83:97:68:7C:83:67:76:1B:DB:9C:10:88:A5:0F:CB:06:DE:60:A5:58"
HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
# Certificate digest lines: "Signer #1 certificate SHA-256 digest: ..." and
# "V3.0 Signer: certificate SHA-256 digest: ..." ("public key SHA-256 digest" is a different line).
CERT_RE = re.compile(r"^(?:Signer #\d+|V\d+(?:\.\d+)? Signer(?: \([^)]*\))?):? certificate SHA-256 digest: (\S+)$")
SCHEME_RE = re.compile(r"^Verified using (v[0-9.]+) scheme \([^)]*\): (true|false)$")
SIGNERS_RE = re.compile(r"^Number of signers: (\d+)$")
JAR_SIG_RE = re.compile(r"^META-INF/(?:MANIFEST\.MF|[^/]+\.(?:SF|RSA|DSA|EC))$", re.IGNORECASE)
REQUIRED = {"v1": "false", "v3": "true", "v3.1": "false"}
# Android 9 (API 28): from here on the platform and apksigner use v3 and never consult v2 when a v3 block exists.
V3_MIN_SDK = 28
LAST_V2_SDK = V3_MIN_SDK - 1
# apksigner verify --max-sdk-version 27 on an APK whose minSdkVersion is higher (ApkVerifier) throws, and the JVM
# prints the exception's own line: 'Exception in thread "main" java.lang.IllegalArgumentException: minSdkVersion
# from APK (34) > maxSdkVersion (27)'. Only that whole line counts, and only with a minSdkVersion above 27.
# Whoever updates build-tools: if apksigner changes this message, the gate reads the minSdkVersion as unknown,
# requires v2 and fails closed, which blocks releases until this pattern is updated.
MIN_SDK_RE = re.compile(
    r'^(?:Exception in thread "main" )?java\.lang\.IllegalArgumentException: '
    r"minSdkVersion from APK \((\d+)\) > maxSdkVersion \(%d\)[ \t\r]*$" % LAST_V2_SDK,
    re.MULTILINE,
)


def normalise(fingerprint):
    """Lowercase hex SHA-256 without separators; ValueError if it is not one."""
    fp = re.sub(r"[\s:]", "", fingerprint).lower()
    if not HEX64.fullmatch(fp):
        raise ValueError("not a SHA-256 fingerprint")
    return fp


def colon_form(fingerprint):
    """AB:CD:... form of a SHA-256 fingerprint (the form keytool and the README use)."""
    fp = normalise(fingerprint).upper()
    return ":".join(fp[i:i + 2] for i in range(0, 64, 2))


def readme_has(text, fingerprint):
    """True if text holds the fingerprint in AB:CD:... form, not as part of a longer colon/hex run."""
    pattern = r"(?<![0-9A-Fa-f:])%s(?![0-9A-Fa-f:])" % re.escape(colon_form(fingerprint))
    return re.search(pattern, text) is not None


def cert_digests(text):
    """Certificate SHA-256 digests printed by apksigner (lowercase, in order)."""
    return [m.group(1).lower() for m in (CERT_RE.match(line.strip()) for line in text.splitlines()) if m]


def jar_signature_entries(names):
    """Zip entry names that belong to a v1 (JAR) signature."""
    return [n for n in names if JAR_SIG_RE.match(n)]


def required_schemes(min_sdk):
    """Scheme -> value apksigner must report, for an APK with this minSdkVersion (None: unknown)."""
    required = dict(REQUIRED)
    if min_sdk is None or min_sdk < V3_MIN_SDK:
        required["v2"] = "true"
    return required


def min_sdk_from_probe(returncode, text):
    """minSdkVersion of the APK from `apksigner verify --max-sdk-version 27` (exit code, stdout+stderr).

    Exit 0 means apksigner accepted 27 as a maximum, so the minSdkVersion is at most 27 (returned as 27);
    a refusal names the minSdkVersion; anything else is None (unknown).
    """
    if returncode == 0:
        return LAST_V2_SDK
    m = MIN_SDK_RE.search(text)
    if not m or int(m.group(1)) <= LAST_V2_SDK:
        return None
    return int(m.group(1))


def check(text, expected, min_sdk=None):
    """Return the list of problems found in apksigner's verbose output (empty means it passes).

    min_sdk is the APK's minSdkVersion; v2 is required unless it is known to be >= 28."""
    try:
        want = normalise(expected)
    except ValueError as e:
        return ["expected fingerprint: %s" % e]
    lines = [line.strip() for line in text.splitlines()]
    errors = []
    if not lines or lines[0] != "Verifies":
        errors.append("apksigner does not report 'Verifies'")
    schemes, signers, certs = {}, None, cert_digests(text)
    for line in lines:
        m = SCHEME_RE.match(line)
        if m:
            schemes[m.group(1)] = m.group(2)
        m = SIGNERS_RE.match(line)
        if m:
            signers = int(m.group(1))
    for scheme, value in required_schemes(min_sdk).items():
        got = schemes.get(scheme)
        if got != value:
            errors.append("%s scheme must be %s, apksigner says %s" % (scheme, value, got or "nothing"))
    if signers != 1:
        errors.append("expected exactly 1 signer, apksigner says %s" % signers)
    if not certs:
        errors.append("no certificate SHA-256 digest in the apksigner output")
    for cert in sorted(set(certs)):
        if cert != want:
            errors.append("certificate SHA-256 %s does not match the expected %s" % (cert, want))
    return errors


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--apksigner", required=True, help="path to the pinned build-tools apksigner")
    ap.add_argument("--expected", default=RELEASE_CERT_SHA256,
                    help="expected certificate SHA-256 (default: the release certificate)")
    ap.add_argument("--require-in-readme", metavar="FILE", help="fail unless FILE publishes the expected fingerprint")
    ap.add_argument("--fingerprint-out", metavar="FILE", help="write the measured fingerprint here on success")
    ap.add_argument("apk")
    args = ap.parse_args(argv)
    r = subprocess.run([args.apksigner, "verify", "--verbose", "--print-certs", args.apk],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print("error: apksigner verify failed (exit %d):\n%s%s" % (r.returncode, r.stdout, r.stderr), file=sys.stderr)
        return 1
    probe = subprocess.run([args.apksigner, "verify", "--max-sdk-version", str(LAST_V2_SDK), args.apk],
                           capture_output=True, text=True)
    min_sdk = min_sdk_from_probe(probe.returncode, probe.stdout + probe.stderr)
    errors = check(r.stdout, args.expected, min_sdk)
    if min_sdk is None:
        errors.append("apksigner verify --max-sdk-version %d neither verified the APK nor named a minSdkVersion"
                      " above %d (exit %d):\n%s%s"
                      % (LAST_V2_SDK, LAST_V2_SDK, probe.returncode, probe.stdout, probe.stderr))
    try:
        with zipfile.ZipFile(args.apk) as z:
            v1 = jar_signature_entries(z.namelist())
    except (OSError, zipfile.BadZipFile) as e:
        v1, errors = [], errors + ["cannot read the APK as a zip: %s" % e]
    if v1:
        errors.append("v1 (JAR) signature entries present: %s" % ", ".join(v1))
    if args.require_in_readme:
        try:
            with open(args.require_in_readme, encoding="utf-8") as f:
                if not readme_has(f.read(), args.expected):
                    errors.append("%s does not publish the expected fingerprint" % args.require_in_readme)
        except (OSError, ValueError) as e:
            errors.append("cannot check the README: %s" % e)
    if errors:
        for e in errors:
            print("error: %s" % e, file=sys.stderr)
        return 1
    measured = colon_form(cert_digests(r.stdout)[0])
    if args.fingerprint_out:
        with open(args.fingerprint_out, "w", encoding="ascii") as f:
            f.write(measured + "\n")
    schemes = "v3" if min_sdk >= V3_MIN_SDK else "v2+v3"
    print("ok %s: minSdk %s, %s, no v1, no v3.1, one signer, certificate SHA-256 %s"
          % (args.apk, min_sdk if min_sdk >= V3_MIN_SDK else "<= %d" % LAST_V2_SDK, schemes, measured))
    return 0


if __name__ == "__main__":
    sys.exit(main())
