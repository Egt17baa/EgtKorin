#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fingerprint gate for a signed APK.

Runs `apksigner verify --verbose --print-certs APK` and passes only if the APK verifies, is signed
with the v2 and v3 schemes, not with v1 (minSdk 26 does not need it) nor v3.1 (no key rotation
yet), has exactly one signer, and every certificate SHA-256 digest printed equals --expected.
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
REQUIRED = {"v1": "false", "v2": "true", "v3": "true", "v3.1": "false"}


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
    schemes, signers, certs = {}, None, cert_digests(text)
    for line in lines:
        m = SCHEME_RE.match(line)
        if m:
            schemes[m.group(1)] = m.group(2)
        m = SIGNERS_RE.match(line)
        if m:
            signers = int(m.group(1))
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
    errors = check(r.stdout, args.expected)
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
    print("ok %s: v2+v3, no v1, one signer, certificate SHA-256 %s" % (args.apk, measured))
    return 0


if __name__ == "__main__":
    sys.exit(main())
