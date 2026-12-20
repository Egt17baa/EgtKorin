#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Manifest gate for a built APK: pinned permissions, no backup, nothing exported by accident.

Reads the APK's merged (final) manifest with the pinned build-tools aapt2 and passes only if:
- `aapt2 dump permissions APK` equals the --expected file line for line, ignoring order and blank
  lines and `#` comments in the file. The application id is written `${applicationId}` in the file,
  so the release and the `prueba` APK (another id) share it. Any permission a library merges in
  must be listed there, so a new one fails until it is reviewed (docs/android.md, "Permisos").
- the <application> element has android:allowBackup=false;
- every activity, activity-alias, service, receiver and provider is not exported, except the ones listed in
  the --exported file (android/expected-exported.txt), each with exactly the permission that guards it
  (`-`: none, the launcher activity) and exactly the intent filters (actions, categories, data) pinned
  there: an extra or missing action, category or data element on a listed component fails too. A component
  without android:exported counts as exported if it has an intent filter. A provider is never allowed to be exported, even if listed.
  EgtKorin has no door for other apps or the network: this file is reviewed line by line.
- the processes are pinned (Plan 5c Task 21b, director decisions-7 §87.2): besides the main one, only `:analyzer`
  (exactly FileAnalyzerService, android:isolatedProcess=true) and `:scan` (exactly ScanCaptureActivity, explicitly
  not exported, no intent filter, excludeFromRecents=true); no other android:process value, none on <application>;
- the uses-feature set is exactly the three camera features, each android:required=false (CAMERA would make
  `camera` and `camera.autofocus` required otherwise): a feature a library brings later fails until it is reviewed;
- the library's own com.journeyapps.barcodescanner.CaptureActivity is not in the APK (§92.3), and no service has a
  `camera` foregroundServiceType.
Exit 0 on success, 1 on any failure (reasons on stderr). Standard library only.
"""
import argparse
import re
import subprocess
import sys

PLACEHOLDER = "${applicationId}"
ANDROID_NS = "http://schemas.android.com/apk/res/android:"
COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")

# The app's processes besides the main one and the only component each may hold (Plan 5c Task 21b): the class names
# keep the namespace in the prueba APK too (only the application id changes).
NAMESPACE = "io.github.egt17baa.egtkorin"
PROCESSES = {
    ":analyzer": ("service", NAMESPACE + ".analyzer.FileAnalyzerService"),
    ":scan": ("activity", NAMESPACE + ".scan.zxing.ScanCaptureActivity"),
}
# The exact uses-feature set, every one android:required=false (decision (u) of amendment 71).
FEATURES = ("android.hardware.camera", "android.hardware.camera.autofocus", "android.hardware.camera.any")
# Components a library merges in that must have been removed (tools:node="remove").
REMOVED = ("com.journeyapps.barcodescanner.CaptureActivity",)
FGS_CAMERA = 0x40  # ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA
FLAGS_RE = re.compile(r"^\(type 0x1[01]\)0x([0-9a-f]+)$")

# The reviewed exported components live in android/expected-exported.txt: `kind name permission`, one
# per line, `-` when no permission guards it; `#` comments and blank lines are ignored.
EXPORTED_KINDS = ("activity", "activity-alias", "service", "receiver")

ELEMENT_RE = re.compile(r"^( *)E: (\S+) \(line=\d+\)$")
ATTR_RE = re.compile(r"^( *)A: (\S+?)(?:\(0x[0-9a-f]+\))?=(.*)$")
STRING_RE = re.compile(r'^"(.*)" \(Raw: ".*"\)$')


def expected_lines(text):
    """The non-blank, non-comment lines of the expected-permissions file, stripped."""
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]


def parse_filters(spec):
    """`-` or `;`-separated filters, each `+`-separated tokens (action:X, category:X, data:k=v&k=v)."""
    if spec == "-":
        return frozenset()
    return frozenset(frozenset(f.split("+")) for f in spec.split(";") if f)


def parse_exported(text):
    """The reviewed exported components: {(kind, name): (permission or None, filters)}. Raises ValueError."""
    out = {}
    for line in expected_lines(text):
        parts = line.split()
        if len(parts) != 4:
            raise ValueError("expected-exported line needs `kind name permission|- filters|-`: %r" % line)
        kind, name, perm, filters = parts
        if kind == "provider":
            raise ValueError("a provider is never allowed to be exported: %r" % line)
        if kind not in EXPORTED_KINDS:
            raise ValueError("unknown component kind in expected-exported: %r" % line)
        if (kind, name) in out:
            raise ValueError("duplicate expected-exported entry: %r" % line)
        out[(kind, name)] = (None if perm == "-" else perm, parse_filters(filters))
    return out


def element_filters(el):
    """The intent filters of a component as a frozenset of frozensets of tokens."""
    out = set()
    for f in el["children"]:
        if f["tag"] != "intent-filter":
            continue
        tokens = set()
        for c in f["children"]:
            if c["tag"] in ("action", "category"):
                tokens.add("%s:%s" % (c["tag"], c["attrs"].get("android:name")))
            elif c["tag"] == "data":
                tokens.add("data:" + "&".join("%s=%s" % (k[len("android:"):], v) for k, v in sorted(c["attrs"].items())))
            else:
                tokens.add("other:%s" % c["tag"])
        out.add(frozenset(tokens))
    return frozenset(out)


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


def process_of(value, package):
    """The private process an android:process value names (`:x`, also written `<package>:x`), or None."""
    if not isinstance(value, str):
        return None
    if value.startswith(":"):
        return value
    if package and value.startswith(package + ":"):
        return value[len(package):]
    return None


def check_features(roots):
    """Problems in the uses-feature set: exactly FEATURES, none required."""
    errors, seen = [], []
    for el in find(roots, "uses-feature"):
        name = el["attrs"].get("android:name")
        if name not in FEATURES:
            errors.append("uses-feature %s is not in the reviewed set (%s)" % (
                name or "without a name (%s)" % sorted(el["attrs"]), ", ".join(FEATURES)))
            continue
        seen.append(name)
        if el["attrs"].get("android:required") is not False:
            errors.append("uses-feature %s is required (android:required=%r): a camera feature is never required"
                          % (name, el["attrs"].get("android:required")))
    for name in FEATURES:
        if seen.count(name) != 1:
            errors.append("uses-feature %s is declared %d times, expected once" % (name, seen.count(name)))
    return errors


def camera_service_type(value):
    """True when a foregroundServiceType value includes `camera` (flags as aapt2 prints them, or names)."""
    m = FLAGS_RE.match(value) if isinstance(value, str) else None
    if m:
        return bool(int(m.group(1), 16) & FGS_CAMERA)
    return isinstance(value, str) and "camera" in value.split("|")


def check_processes(app, package):
    """Problems in the processes: only PROCESSES, each with exactly its component, set up as reviewed."""
    errors, found = [], {}
    if "android:process" in app["attrs"]:
        errors.append("<application> has android:process %r: the main process is the package" % app["attrs"]["android:process"])
    for el in app["children"]:
        if el["tag"] not in COMPONENTS:
            continue
        name = el["attrs"].get("android:name")
        if name in REMOVED:
            errors.append("%s %s is in the APK: the library's component must be removed (tools:node=remove)"
                          % (el["tag"], name))
        if el["tag"] == "service" and camera_service_type(el["attrs"].get("android:foregroundServiceType")):
            errors.append("service %s has a camera foregroundServiceType" % name)
        raw = el["attrs"].get("android:process")
        wanted = [p for p, comp in PROCESSES.items() if comp == (el["tag"], name)]
        if raw is None:
            if wanted:
                errors.append("%s %s has no android:process, expected %s" % (el["tag"], name, wanted[0]))
            continue
        process = process_of(raw, package)
        if process not in PROCESSES:
            errors.append("%s %s runs in an unreviewed process %r" % (el["tag"], name, raw))
            continue
        if PROCESSES[process] != (el["tag"], name):
            errors.append("%s %s runs in %s, which holds only %s %s" % ((el["tag"], name, process) + PROCESSES[process]))
            continue
        found[process] = el
    for process, (tag, name) in sorted(PROCESSES.items()):
        el = found.get(process)
        if el is None:
            if not any("%s %s" % (tag, name) in e for e in errors):
                errors.append("%s %s is absent from %s" % (tag, name, process))
            continue
        if process == ":analyzer" and el["attrs"].get("android:isolatedProcess") is not True:
            errors.append("service %s in :analyzer lacks android:isolatedProcess=true" % name)
        if process == ":scan":
            if el["attrs"].get("android:exported") is not False:
                errors.append("activity %s must be explicitly not exported (android:exported=%r)"
                              % (name, el["attrs"].get("android:exported")))
            if any(c["tag"] == "intent-filter" for c in el["children"]):
                errors.append("activity %s has an intent filter: it is opened only by the app's own button" % name)
            if el["attrs"].get("android:excludeFromRecents") is not True:
                errors.append("activity %s lacks android:excludeFromRecents=true" % name)
    return errors


def check_manifest(xmltree, exported_ok):
    """Problems in the manifest tree: allowBackup, exported components, processes and features."""
    roots = parse_xmltree(xmltree)
    apps = list(find(roots, "application"))
    if len(apps) != 1:
        return ["expected one <application> element, found %d" % len(apps)]
    app = apps[0]
    manifests = list(find(roots, "manifest"))
    package = manifests[0]["attrs"].get("package") if manifests else None
    errors = check_features(roots) + check_processes(app, package)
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
        if el["tag"] == "provider":
            errors.append("provider %s is exported: a provider must never be exported" % name)
            continue
        if key not in exported_ok:
            errors.append("%s %s is exported and not in the reviewed list" % key)
            continue
        want, want_filters = exported_ok[key]
        got = el["attrs"].get("android:permission")
        if got != want:
            errors.append("%s %s is exported with permission %s, expected %s" % (key + (got, want)))
        got_filters = element_filters(el)
        for f in sorted(got_filters - want_filters, key=sorted):
            errors.append("%s %s has an intent filter not in the reviewed list: %s" % (key + ("+".join(sorted(f)),)))
        for f in sorted(want_filters - got_filters, key=sorted):
            errors.append("%s %s lacks the reviewed intent filter: %s" % (key + ("+".join(sorted(f)),)))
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
    ap.add_argument("--exported", required=True, help="reviewed exported components (expected-exported.txt)")
    ap.add_argument("--package", required=True, help="the APK's application id")
    ap.add_argument("apk")
    args = ap.parse_args(argv)
    try:
        with open(args.expected, encoding="utf-8") as f:
            expected = expected_lines(f.read())
        with open(args.exported, encoding="utf-8") as f:
            exported_ok = parse_exported(f.read())
        dump = run(args.aapt2, "permissions", args.apk)
        tree = run(args.aapt2, "xmltree", "--file", "AndroidManifest.xml", args.apk)
    except (OSError, RuntimeError, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    print(dump, end="")
    errors = compare_permissions(normalised_permissions(dump, args.package), expected) + check_manifest(tree, exported_ok)
    if errors:
        for e in errors:
            print("error: %s: %s" % (args.apk, e), file=sys.stderr)
        return 1
    print("ok %s: permissions as pinned in %s, allowBackup=false, exported components, processes and features reviewed"
          % (args.apk, args.expected))
    return 0


if __name__ == "__main__":
    sys.exit(main())
