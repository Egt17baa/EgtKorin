#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Writes or checks the full third-party licence texts that ship in the APK (LICENSES/third-party-*.txt).

The APK must carry the copyright notices and full licence texts of the libraries built into it (Apache-2.0 section
4(a), MIT, BSD-3-Clause, Unicode-3.0, Zlib; dictamen 2026-12-11-cambio-a-gpl-3.0-only, section 4.8). Two files,
both generated, committed, copied into the APK by the Gradle task `copyNotice` and shown on the "Licencias" screen:

- rust: LICENSES/third-party-rust.txt, from the JSON of cargo-about (the version pinned as cargoAbout in
  android/sdk-versions.properties, config core/about.toml) for korin-jni on the Android targets. The project's own
  crates (korin-*) are left out: they are EgtKorin, under LICENSE.
- android: LICENSES/third-party-android.txt, from the report of the licensee Gradle task for the release variant
  (android/app/build/reports/licensee/androidRelease/artifacts.json). Apache-2.0 artifacts get the text of
  LICENSES/Apache-2.0.txt; any other licence needs the upstream licence file, with its copyright line, in
  android/third-party-notices/<groupId>__<artifactId>.txt. A licence licensee leaves unidentified fails, except
  the exact (artifact, licence name, URL) rows reviewed in REVIEWED_UNIDENTIFIED, each matching the licensee
  allowDependency of android/app/build.gradle.kts.

`--check` fails (exit 1) if a licence text is missing or empty, if a library has no licence text, or if the committed
file is not exactly what the current input generates (then regenerate it with `--write`). Standard library only.
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUST_OUT = ROOT / "LICENSES" / "third-party-rust.txt"
ANDROID_OUT = ROOT / "LICENSES" / "third-party-android.txt"
APACHE = ROOT / "LICENSES" / "Apache-2.0.txt"
ANDROID_NOTICES = ROOT / "android" / "third-party-notices"
OWN_CRATE = re.compile(r"^korin-")
# A line of three or more '-' right after a non-blank line is a section title for the app's parser (Notice.kt).
_RULE = re.compile(r"^-{3,}$")
_MAX_INPUT = 16 << 20
# Licences licensee reports as unknown, reviewed by hand: (group, artifact, version) -> (name, url, SPDX identifier).
# zxing-android-embedded 4.3.0 (Plan 5c Task 21b, step 0 report): its POM says Apache-2.0 with a URL to its COPYING.
REVIEWED_UNIDENTIFIED = {
    ("com.journeyapps", "zxing-android-embedded", "4.3.0"): (
        "The Apache License, Version 2.0",
        "https://github.com/journeyapps/zxing-android-embedded/blob/master/COPYING",
        "Apache-2.0",
    ),
}


class LicenceError(Exception):
    pass


def _title(text):
    return "%s\n%s\n" % (text, "-" * len(text))


def _check_body(where, text):
    """The licence text, stripped of trailing blanks; LicenceError if empty or if it would read as a section title."""
    if not isinstance(text, str) or not text.strip():
        raise LicenceError("%s: empty licence text" % where)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").rstrip().split("\n")
    lines = [ln.rstrip() for ln in lines]
    for i in range(1, len(lines)):
        if _RULE.match(lines[i]) and lines[i - 1].strip():
            raise LicenceError("%s: line %d would be read as a section title by the app" % (where, i + 1))
    while lines and not lines[0].strip():
        lines.pop(0)
    return "\n".join(lines)


def _load_json(path):
    data = Path(path).read_bytes()
    if len(data) > _MAX_INPUT:
        raise LicenceError("%s: larger than 16 MiB" % path)
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise LicenceError("%s: not JSON: %s" % (path, e)) from e


def render_rust(about):
    """The text of LICENSES/third-party-rust.txt from cargo-about's JSON output."""
    if not isinstance(about, dict) or not isinstance(about.get("licenses"), list) \
            or not isinstance(about.get("crates"), list):
        raise LicenceError("cargo-about JSON: needs licenses and crates arrays")
    covered = set()
    groups = []
    for lic in about["licenses"]:
        users = sorted({(u["crate"]["name"], u["crate"]["version"]) for u in lic.get("used_by", [])
                        if not OWN_CRATE.match(u["crate"]["name"])})
        if not users:
            continue
        name = "%s (%s)" % (lic.get("name") or lic.get("id"), lic.get("id"))
        body = _check_body("%s for %s" % (name, users[0][0]), lic.get("text"))
        covered.update(users)
        groups.append((users, name, body))
    crates = sorted({(c["package"]["name"], c["package"]["version"]) for c in about["crates"]
                     if not OWN_CRATE.match(c["package"]["name"])})
    missing = [n for n in crates if n not in covered]
    if missing:
        raise LicenceError("no licence text for: %s" % ", ".join("%s %s" % m for m in missing))
    if not crates:
        raise LicenceError("cargo-about JSON lists no third-party crate")
    groups.sort(key=lambda g: (g[0][0], g[1]))
    out = [_title("Third-party licences: Rust engine (libkorin_jni.so)"),
           "Copyright notices and full licence texts of the Rust crates built into\n"
           "the app's engine (korin-jni on the Android targets, build-time procedural\n"
           "macros included). Generated by scripts/third_party_licenses.py from\n"
           "cargo-about (core/about.toml) and core/Cargo.lock; do not edit by hand.\n"
           "Where a crate offers a choice of licences, the text below is the one\n"
           "it is used under.\n"]
    for users, name, body in groups:
        head = "%s - %s" % (users[0][0], name) if len(users) == 1 else \
            "%s and %d more - %s" % (users[0][0], len(users) - 1, name)
        out.append("\n" + _title(head))
        out.append("Used by: %s\n\n" % ", ".join("%s %s" % u for u in users))
        out.append(body + "\n")
    return "".join(out)


def render_android(artifacts, apache_text, notices_dir):
    """The text of LICENSES/third-party-android.txt from licensee's artifacts.json."""
    if not isinstance(artifacts, list) or not artifacts:
        raise LicenceError("licensee artifacts.json: needs a non-empty array")
    apache_users, others = [], []
    for a in artifacts:
        coord = "%s:%s %s" % (a.get("groupId"), a.get("artifactId"), a.get("version"))
        ids = sorted({x.get("identifier") for x in a.get("spdxLicenses") or []})
        if a.get("unknownLicenses"):
            reviewed = REVIEWED_UNIDENTIFIED.get((a.get("groupId"), a.get("artifactId"), a.get("version")))
            got = [(x.get("name"), x.get("url")) for x in a["unknownLicenses"]]
            if reviewed is None or ids or got != [reviewed[:2]]:
                raise LicenceError("%s: licence not identified by licensee" % coord)
            ids = [reviewed[2]]
        if not ids:
            raise LicenceError("%s: no licence" % coord)
        if "Apache-2.0" in ids:
            apache_users.append(coord)
            continue
        notice = Path(notices_dir) / ("%s__%s.txt" % (a.get("groupId"), a.get("artifactId")))
        if not notice.is_file():
            raise LicenceError("%s (%s): missing licence text %s" % (coord, " OR ".join(ids), notice))
        body = _check_body(str(notice), notice.read_text(encoding="utf-8"))
        others.append((coord, " OR ".join(ids), body))
    out = [_title("Third-party licences: Android libraries in the APK"),
           "Copyright notices and full licence texts of the libraries built into the\n"
           "app (release variant). Generated by scripts/third_party_licenses.py from\n"
           "the report of the licensee Gradle task and android/third-party-notices/;\n"
           "do not edit by hand.\n"]
    if apache_users:
        out.append("\n" + _title("Apache License 2.0 (Apache-2.0) - %d libraries" % len(apache_users)))
        out.append("Used by:\n%s\n\n" % "\n".join("- " + c for c in sorted(apache_users)))
        out.append(_check_body(str(APACHE), apache_text) + "\n")
    for coord, ids, body in sorted(others):
        out.append("\n" + _title("%s (%s)" % (coord, ids)))
        out.append(body + "\n")
    return "".join(out)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("kind", choices=("rust", "android"))
    p.add_argument("--input", required=True,
                   help="cargo-about JSON (rust) or licensee artifacts.json of the release variant (android)")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="fail if the committed file is not up to date")
    mode.add_argument("--write", action="store_true", help="write the file")
    p.add_argument("--output", help="the file (default: LICENSES/third-party-<kind>.txt)")
    a = p.parse_args(argv)
    out = Path(a.output) if a.output else (RUST_OUT if a.kind == "rust" else ANDROID_OUT)
    try:
        data = _load_json(a.input)
        if a.kind == "rust":
            text = render_rust(data)
        else:
            text = render_android(data, APACHE.read_text(encoding="utf-8"), ANDROID_NOTICES)
    except (LicenceError, OSError, KeyError, TypeError) as e:
        print("third_party_licenses: %s" % e, file=sys.stderr)
        return 1
    if a.write:
        out.write_text(text, encoding="utf-8")
        print("wrote %s" % out)
        return 0
    try:
        current = out.read_text(encoding="utf-8")
    except OSError as e:
        print("third_party_licenses: %s" % e, file=sys.stderr)
        return 1
    if current != text:
        print("third_party_licenses: %s is out of date; regenerate it with --write (docs/android.md)" % out,
              file=sys.stderr)
        return 1
    print("ok %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
