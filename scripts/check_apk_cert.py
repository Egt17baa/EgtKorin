#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fingerprint gate for a signed APK.

Runs `apksigner verify --verbose --print-certs APK` and passes only if the APK verifies, is signed
with the v2 and v3 schemes, not with v1 (minSdk 26 does not need it) nor v3.1 (no key rotation
yet), has exactly one signer, and every certificate SHA-256 digest printed equals --expected.
apksigner neither verifies nor reports a v1 signature on a minSdk >= 24 APK, so v1 absence is also
checked on the zip itself: no META-INF/MANIFEST.MF and no META-INF/*.SF|RSA|DSA|EC.
--expected accepts any case, with or without colons (the README writes AB:CD:...).
Exit 0 on success, 1 on any failure (reasons on stderr). Standard library only.
"""
import argparse
import re
import subprocess
import sys
import zipfile

HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
# Certificate digest lines: "Signer #1 certificate SHA-256 digest: ..." and
# "V3.0 Signer: certificate SHA-256 digest: ..." ("public key SHA-256 digest" is a different line).
CERT_RE = re.compile(r"^(?:Signer #\d+|V\d+(?:\.\d+)? Signer(?: \([^)]*\))?):? certificate SHA-256 digest: (\S+)$")
SCHEME_RE = re.compile(r"^Verified using (v[0-9.]+) scheme \([^)]*\): (true|false)$")
SIGNERS_RE = re.compile(r"^Number of signers: (\d+)$")
JAR_SIG_RE = re.compile(r"^META-INF/(?:MANIFEST\.MF|[^/]+\.(?:SF|RSA|DSA|EC))$", re.IGNORECASE)
REQUIRED = {"v1": "false", "v2": "true", "v3": "true", "v3.1": "false"}


def normalise(fingerprint):
    """Lowercase hex SHA-256 without separators; ValueError if it is not one."""
    fp = re.sub(r"[\s:]", "", fingerprint).lower()
    if not HEX64.fullmatch(fp):
        raise ValueError("not a SHA-256 fingerprint")
    return fp


def jar_signature_entries(names):
    """Zip entry names that belong to a v1 (JAR) signature."""
    return [n for n in names if JAR_SIG_RE.match(n)]


def check(text, expected):
    """Return the list of problems found in apksigner's verbose output (empty means it passes)."""
    try:
        want = normalise(expected)
    except ValueError as e:
        return ["expected fingerprint: %s" % e]
    lines = [line.strip() for line in text.splitlines()]
    errors = []
    if not lines or lines[0] != "Verifies":
        errors.append("apksigner does not report 'Verifies'")
    schemes, signers, certs = {}, None, []
    for line in lines:
        m = SCHEME_RE.match(line)
        if m:
            schemes[m.group(1)] = m.group(2)
        m = SIGNERS_RE.match(line)
        if m:
            signers = int(m.group(1))
        m = CERT_RE.match(line)
        if m:
            certs.append(m.group(1).lower())
    for scheme, value in REQUIRED.items():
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
    ap.add_argument("--expected", required=True, help="expected certificate SHA-256 fingerprint")
    ap.add_argument("apk")
    args = ap.parse_args(argv)
    r = subprocess.run([args.apksigner, "verify", "--verbose", "--print-certs", args.apk],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print("error: apksigner verify failed (exit %d):\n%s%s" % (r.returncode, r.stdout, r.stderr), file=sys.stderr)
        return 1
    errors = check(r.stdout, args.expected)
    try:
        with zipfile.ZipFile(args.apk) as z:
            v1 = jar_signature_entries(z.namelist())
    except (OSError, zipfile.BadZipFile) as e:
        v1, errors = [], errors + ["cannot read the APK as a zip: %s" % e]
    if v1:
        errors.append("v1 (JAR) signature entries present: %s" % ", ".join(v1))
    if errors:
        for e in errors:
            print("error: %s" % e, file=sys.stderr)
        return 1
    print("ok %s: v2+v3, no v1, one signer, certificate SHA-256 %s" % (args.apk, normalise(args.expected)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
