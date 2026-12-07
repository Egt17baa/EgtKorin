#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Manifest gate for a built APK: pinned permissions, no backup, nothing exported by accident.

Reads the APK's merged (final) manifest with the pinned build-tools aapt2 and passes only if:
- `aapt2 dump permissions APK` equals the --expected file line for line, ignoring order and blank
  lines and `#` comments in the file. The application id is written `${applicationId}` in the file,
  so the release and the `prueba` APK (another id) share it. Any permission a library merges in
  must be listed there, so a new one fails until it is reviewed (docs/android.md, "Permisos").
- the <application> element has android:allowBackup=false;
- every activity, activity-alias, service, receiver and provider is not exported, except the ones in
  EXPORTED below, each with exactly the permission that guards it (None: the launcher activity).
  A component without android:exported counts as exported if it has an intent filter.
Exit 0 on success, 1 on any failure (reasons on stderr). Standard library only.
"""
import argparse
import re
import subprocess
import sys

PLACEHOLDER = "${applicationId}"
ANDROID_NS = "http://schemas.android.com/apk/res/android:"
COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")

# Exported components that must stay exported, and the permission that guards each one. Only the
# system holds BIND_JOB_SERVICE and DUMP, so these are reachable by the system (and adb) only.
EXPORTED = {
    # The launcher entry point.
    ("activity", "io.github.egt17baa.egtkorin.MainActivity"): None,
    # WorkManager: the JobScheduler binds it (list updates).
    ("service", "androidx.work.impl.background.systemjob.SystemJobService"): "android.permission.BIND_JOB_SERVICE",
    # WorkManager diagnostics, `adb shell am broadcast` only.
    ("receiver", "androidx.work.impl.diagnostics.DiagnosticsReceiver"): "android.permission.DUMP",
    # Baseline profile installation (Compose), `adb`/Play only.
    ("receiver", "androidx.profileinstaller.ProfileInstallReceiver"): "android.permission.DUMP",
}

ELEMENT_RE = re.compile(r"^( *)E: (\S+) \(line=\d+\)$")
ATTR_RE = re.compile(r"^( *)A: (\S+?)(?:\(0x[0-9a-f]+\))?=(.*)$")
STRING_RE = re.compile(r'^"(.*)" \(Raw: ".*"\)$')


def expected_lines(text):
    """The non-blank, non-comment lines of the expected-permissions file, stripped."""
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]


def normalised_permissions(dump, package):
    """`aapt2 dump permissions` lines with the application id replaced by ${applicationId}."""
    out = []
    for line in dump.splitlines():
        line = line.strip()
        if not line:
            continue
        if line == "package: %s" % package:
            line = "package: %s" % PLACEHOLDER
        line = line.replace("'%s." % package, "'%s." % PLACEHOLDER)
        line = re.sub(r"^permission: %s\." % re.escape(package), "permission: %s." % PLACEHOLDER, line)
        out.append(line)
    return out


def compare_permissions(actual, expected):
    """Problems between the dumped and the expected lines (order ignored, duplicates kept)."""
    errors = []
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    for line in extra:
        errors.append("permission not in the expected list: %s" % line)
    for line in missing:
        errors.append("expected permission missing from the APK: %s" % line)
    if not errors and sorted(actual) != sorted(expected):
        errors.append("permission lines repeat differently from the expected list")
    return errors


def parse_value(raw):
    """An attribute value from `aapt2 dump xmltree`: a str, a bool, or the raw text for the rest."""
    m = STRING_RE.match(raw)
    if m:
        return m.group(1)
    if raw in ("true", "false"):
        return raw == "true"
    # Older aapt2: booleans as "(type 0x12)0xffffffff" / "(type 0x12)0x0".
    m = re.match(r"^\(type 0x12\)0x([0-9a-f]+)$", raw)
    if m:
        return int(m.group(1), 16) != 0
    return raw


def parse_xmltree(text):
    """Elements of `aapt2 dump xmltree` as dicts {tag, attrs, children}; returns the root list."""
    roots, stack = [], []  # stack of (indent, element)
    current_attrs_owner = None
    for line in text.splitlines():
        m = ELEMENT_RE.match(line)
        if m:
            indent, tag = len(m.group(1)), m.group(2)
            el = {"tag": tag, "attrs": {}, "children": []}
            while stack and stack[-1][0] >= indent:
                stack.pop()
            (stack[-1][1]["children"] if stack else roots).append(el)
            stack.append((indent, el))
            current_attrs_owner = el
            continue
        m = ATTR_RE.match(line)
        if m and current_attrs_owner is not None:
            name = m.group(2)
            if name.startswith(ANDROID_NS):
                name = "android:" + name[len(ANDROID_NS):]
            current_attrs_owner["attrs"][name] = parse_value(m.group(3))
    return roots


def find(elements, tag):
    for el in elements:
        if el["tag"] == tag:
            yield el
        yield from find(el["children"], tag)


def check_manifest(xmltree):
    """Problems in the manifest tree: allowBackup and exported components."""
    roots = parse_xmltree(xmltree)
    apps = list(find(roots, "application"))
    if len(apps) != 1:
        return ["expected one <application> element, found %d" % len(apps)]
    app = apps[0]
    errors = []
    if app["attrs"].get("android:allowBackup") is not False:
        errors.append("android:allowBackup is %r, expected false" % app["attrs"].get("android:allowBackup"))
    for el in app["children"]:
        if el["tag"] not in COMPONENTS:
            continue
        name = el["attrs"].get("android:name")
        exported = el["attrs"].get("android:exported")
        if exported is None:
            exported = any(c["tag"] == "intent-filter" for c in el["children"])
        elif not isinstance(exported, bool):
            errors.append("%s %s: android:exported is not a literal boolean (%s)" % (el["tag"], name, exported))
            continue
        if not exported:
            continue
        key = (el["tag"], name)
        if key not in EXPORTED:
            errors.append("%s %s is exported and not in the reviewed list" % key)
            continue
        want = EXPORTED[key]
        got = el["attrs"].get("android:permission")
        if got != want:
            errors.append("%s %s is exported with permission %s, expected %s" % (key + (got, want)))
    return errors


def run(aapt2, *args):
    r = subprocess.run([aapt2, "dump", *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("aapt2 dump %s failed (exit %d): %s" % (args[0], r.returncode, r.stderr.strip()))
    return r.stdout


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--aapt2", required=True, help="path to the pinned build-tools aapt2")
    ap.add_argument("--expected", required=True, help="expected `aapt2 dump permissions` lines")
    ap.add_argument("--package", required=True, help="the APK's application id")
    ap.add_argument("apk")
    args = ap.parse_args(argv)
    try:
        with open(args.expected, encoding="utf-8") as f:
            expected = expected_lines(f.read())
        dump = run(args.aapt2, "permissions", args.apk)
        tree = run(args.aapt2, "xmltree", "--file", "AndroidManifest.xml", args.apk)
    except (OSError, RuntimeError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    print(dump, end="")
    errors = compare_permissions(normalised_permissions(dump, args.package), expected) + check_manifest(tree)
    if errors:
        for e in errors:
            print("error: %s: %s" % (args.apk, e), file=sys.stderr)
        return 1
    print("ok %s: permissions as pinned in %s, allowBackup=false, exported components reviewed" % (args.apk, args.expected))
    return 0


if __name__ == "__main__":
    sys.exit(main())
