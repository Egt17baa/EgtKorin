#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Every dependency pinned in android/gradle/verification-metadata.xml was checked against the signature of its author.

Gradle compares the SHA-256 of each file with the pinned one, so a file cannot change later. What the sums do not say is
who made the file on the day it was pinned. Two files of android/gradle record it:
- dependency-signatures.txt: one row per component, `group:name:version KEY DIGEST`: the full fingerprint of the primary
  key that signed it and the SHA-256 of the sorted list of its files with their sums;
- dependency-keys.toml: whose each key is, for which groups it is good, and the files that no such signature covers,
  one by one, with the exact sum and the reason.

check   No network. In every CI run and in the release gate. Red if a file has neither a row nor an exception, if a sum
        changed, if the key of a row is not one of its group, if something in the two files is left over, or if the
        Gradle file has a setting or an entry that lets a file in without its SHA-256.
verify  Network, and only for the components that `check` has no good row for: none if nothing changed. Downloads each
        file and its signature, requires the pinned SHA-256, a good signature by a key of the group (asked for by its
        full fingerprint) made before the key expired, and that the key is not revoked. One request at a time; the first
        refusal ends the run. --write adds the rows. A new key or a new exception is written by a person, who looks for
        two sources of whose the key is. Components named in the command line are verified again.
        A signature with SHA-1 is good only for the components that dependency-keys.toml names; one of text, or from the
        future, never. Nothing tells a signature made later with an earlier date by who has an expired key.
news    No network. The keys, groups and exceptions that were not in an older dependency-keys.toml (--old-keys): a person
        decides on them.

core.yml repeats `verify` from the table of a reviewed commit, so a row written by hand does not pass.

Exit 0 when everything passes, 1 otherwise. Standard library, and gpg for verify.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
METADATA = "android/gradle/verification-metadata.xml"
ROWS = "android/gradle/dependency-signatures.txt"
KEYS = "android/gradle/dependency-keys.toml"
NS = "{https://schema.gradle.org/dependency-verification}"
SHA256 = re.compile(r"[0-9a-f]{64}")
FINGERPRINT = re.compile(r"[0-9A-F]{40}|[0-9A-F]{64}")
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*")
MODULE_URL = re.compile(r"(?:\.\./%s/)?%s" % (NAME.pattern, NAME.pattern))
COORDS = re.compile(r"%s:%s:%s" % ((NAME.pattern,) * 3))
# ok; expired: what it signed before that is good; revoked and unproven (no list or earlier version backs it): no row may use it.
STATES = ("ok", "expired", "revoked", "unproven")
NO_ROW = ("revoked", "unproven")
# RFC 9580: MD5, SHA-1 and RIPEMD-160.
WEAK = ("1", "2", "3")
HEADER = """# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# Written by scripts/check_dependency_signatures.py verify --write; do not edit by hand.
# group:name:version, full fingerprint of the key that signed it, SHA-256 of its files and their sums.
"""

GOOGLE = "https://dl.google.com/dl/android/maven2/"
CENTRAL = "https://repo.maven.apache.org/maven2/"
PORTAL = "https://plugins.gradle.org/m2/"
KEY_SERVERS = ("https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x",
               "https://keys.openpgp.org/vks/v1/by-fingerprint/")
USER_AGENT = "EgtKorin-dependency-signatures"
TIMEOUT = 60
TRIES = 3
MAX_BYTES = 300 * 1024 * 1024


class Bad(Exception):
    """A file that cannot be read as what it should be."""


class Stop(Exception):
    """A server refused or does not answer: nothing else is asked."""


def strings(value):
    return isinstance(value, list) and bool(value) and all(isinstance(v, str) and v.strip() for v in value) \
        and len(set(value)) == len(value)


def read_metadata(text):
    """({component: {file: sha256}}, problems) of the Gradle file."""
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, ValueError) as e:
        raise Bad("%s is not XML: %s" % (METADATA, e))
    if root.tag != NS + "verification-metadata" or sorted(c.tag for c in root) != [NS + "components", NS + "configuration"]:
        raise Bad("%s: expected one configuration and one components" % METADATA)
    problems = []
    settings = {}
    for s in root.find(NS + "configuration"):
        name = s.tag.removeprefix(NS)
        if name in settings or name not in ("verify-metadata", "verify-signatures") or len(s) or s.attrib:
            problems.append("%s: the setting %s is not allowed: it can let a file in without its sum" % (METADATA, name))
        settings[name] = (s.text or "").strip()
    if settings.get("verify-metadata") != "true":
        problems.append("%s: verify-metadata must be true" % METADATA)
    found = {}
    for c in root.find(NS + "components"):
        coords = ":".join(c.get(k) or "" for k in ("group", "name", "version"))
        if c.tag != NS + "component" or not COORDS.fullmatch(coords) or coords in found:
            raise Bad("%s: a component that is repeated or cannot be read: %s" % (METADATA, coords))
        files = found[coords] = {}
        for a in c:
            name = a.get("name") or ""
            if a.tag != NS + "artifact" or not NAME.fullmatch(name) or name in files:
                raise Bad("%s: a file of %s that is repeated or cannot be read: %s" % (METADATA, coords, name))
            sums = [s.get("value") or "" for s in a]
            # `also-trust`, `pgp` or a weaker sum would be a second way in.
            if len(a) != 1 or a[0].tag != NS + "sha256" or len(a[0]) or not SHA256.fullmatch(sums[0]):
                problems.append("%s: %s %s must have one SHA-256 and nothing else" % (METADATA, coords, name))
                files[name] = ""
            else:
                files[name] = sums[0]
        if not files:
            raise Bad("%s: %s has no files" % (METADATA, coords))
    if not found:
        raise Bad("%s has no components" % METADATA)
    return found, problems


def read_rows(text):
    """{component: (key, digest)}"""
    rows = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        part = line.split(" ")
        if len(part) != 3 or not COORDS.fullmatch(part[0]) or not FINGERPRINT.fullmatch(part[1]) \
                or not SHA256.fullmatch(part[2]) or part[0] in rows:
            raise Bad("%s: line %d is repeated or cannot be read" % (ROWS, n))
        rows[part[0]] = (part[1], part[2])
    return rows


def read_keys(text):
    """({fingerprint: entry}, {component: exception}, [component whose signatures are of SHA-1])"""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as e:
        raise Bad("%s is not TOML: %s" % (KEYS, e))
    old = data.pop("sha1", [])
    if old and not strings(old):
        raise Bad("%s: sha1 cannot be read" % KEYS)
    if set(data) != {"key", "exception"} or not all(isinstance(data[k], list) and all(isinstance(e, dict) for e in data[k])
                                                    for k in data):
        raise Bad("%s: expected [[key]] and [[exception]]" % KEYS)

    def said(entry, field):
        return isinstance(entry.get(field), str) and entry[field].strip()

    keys, exceptions = {}, {}
    for e in data["key"]:
        fp = e.get("fingerprint")
        if not isinstance(fp, str) or not FINGERPRINT.fullmatch(fp) or fp in keys \
                or set(e) - {"fingerprint", "owner", "groups", "state", "sources", "note"} \
                or not said(e, "owner") or not strings(e.get("groups")) or e.get("state") not in STATES:
            raise Bad("%s: a key that is repeated or cannot be read: %s" % (KEYS, fp))
        if not (strings(e.get("sources")) or "sources" not in e and said(e, "note")):
            raise Bad("%s: %s needs its sources, or a note that says what there is instead" % (KEYS, fp))
        keys[fp] = e
    for e in data["exception"]:
        coords, files = e.get("component"), e.get("files")
        if not isinstance(coords, str) or not COORDS.fullmatch(coords) or coords in exceptions \
                or set(e) - {"component", "files", "why", "key", "points_to"} or not said(e, "why") \
                or not isinstance(files, dict) or not files \
                or not all(isinstance(s, str) and SHA256.fullmatch(s) for s in files.values()):
            raise Bad("%s: an exception that is repeated or cannot be read: %s" % (KEYS, coords))
        exceptions[coords] = e
    return keys, exceptions, old


def digest(files):
    """What a row says of the files of a component that are signed: {file: sha256}."""
    return hashlib.sha256("".join("%s %s\n" % f for f in sorted(files.items())).encode()).hexdigest()


def signed_files(files, exception):
    """The files of a component that its row has to cover: all but those excepted with this very sum."""
    excepted = exception["files"] if exception else {}
    return {name: sha for name, sha in files.items() if not sha or excepted.get(name) != sha}


def check(metadata, rows, keys, want_rows=True):
    """Why the dependencies cannot be taken as checked, from the text of the three files: [] if they can. Without
    want_rows, only what has to be right before any row is made."""
    try:
        components, problems = read_metadata(metadata)
        table = read_rows(rows)
        known, exceptions, old = read_keys(keys)
    except Bad as e:
        return [str(e)]
    used = set()
    for coords, files in components.items():
        group = coords.split(":")[0]
        exception = exceptions.get(coords)
        left = signed_files(files, exception)
        row = table.get(coords)
        if not left:
            if row:
                problems.append("%s: all its files are exceptions, and it has a row" % coords)
            continue
        if not row:
            if want_rows:
                problems.append("%s: no signature was checked for %s" % (coords, ", ".join(sorted(left))))
            continue
        key = known.get(row[0])
        used.add((row[0], group))
        if row[1] != digest(left):
            problems.append("%s: its files or their sums are not the ones that were checked" % coords)
        if key is None or group not in key["groups"]:
            problems.append("%s: %s is not a key of %s" % (coords, row[0], group))
        elif key["state"] in NO_ROW:
            problems.append("%s: its key %s is %s" % (coords, row[0], key["state"]))
    for coords in sorted(set(table) - set(components)):
        problems.append("%s: a row of %s for nothing" % (coords, ROWS))
    for coords, e in exceptions.items():
        files = components.get(coords, {})
        for name, sha in e["files"].items():
            if files.get(name) != sha:
                problems.append("%s: an exception for a file that is not pinned with that sum: %s" % (coords, name))
        if "key" in e:
            used.add((e["key"], coords.split(":")[0]))
            if e["key"] not in known:
                problems.append("%s: its exception names a key that is not in the list" % coords)
        # The marker of a plugin only says which component to fetch, and that one is covered like any other.
        target = e.get("points_to")
        if coords.split(":")[1].endswith(".gradle.plugin") or target is not None:
            if not isinstance(target, str) or target == coords or target not in components:
                problems.append("%s: the marker of a plugin must say which component it points to" % coords)
    if want_rows:
        problems += ["%s: is in the list of old signatures, and has no row" % c for c in old if c not in table]
        for fp, key in known.items():
            for group in key["groups"]:
                if (fp, group) not in used:
                    problems.append("%s: nothing of %s uses it" % (fp, group))
    return problems


def news(before, after):
    """What dependency-keys.toml trusts now and did not before, one line each."""
    (keys, exceptions, old), (new_keys, new_exceptions, new_old) = read_keys(before), read_keys(after)
    said = []
    for fp, key in new_keys.items():
        was = keys.get(fp, {"groups": [], "state": NO_ROW[0]})
        groups = [g for g in key["groups"] if g not in was["groups"]]
        if groups or key["state"] not in NO_ROW and was["state"] in NO_ROW:
            said.append("key %s (%s, %s) for %s" % (fp, key["owner"], key["state"], ", ".join(groups or key["groups"])))
    for coords, e in new_exceptions.items():
        was = exceptions.get(coords, {"files": {}})["files"]
        files = [n for n, sha in e["files"].items() if was.get(n) != sha]
        if files:
            said.append("exception %s: %s. %s" % (coords, ", ".join(files), e["why"]))
    return said + ["old signature (SHA-1) taken for %s" % c for c in new_old if c not in old]


# --- verify ---------------------------------------------------------------------------------------------------------

def download(url):
    """The content, or None if the server says that there is none. Anything else ends the run."""
    for attempt in range(TRIES):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}), timeout=TIMEOUT) as r:
                data = r.read(MAX_BYTES + 1)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            why = "answered %d" % e.code
            if e.code < 500:
                raise Stop("%s %s" % (url, why))
        except Exception as e:  # the network, TLS or a broken answer: http.client and ssl have their own
            why = "failed (%s)" % type(e).__name__
        else:
            if len(data) > MAX_BYTES:
                raise Stop("%s is too large" % url)
            return data
        if attempt + 1 < TRIES:
            time.sleep(5 * (attempt + 1))
    raise Stop("%s %s" % (url, why))


def repositories(group):
    """Google's serves these groups to the build; the rest come from the other two."""
    return ((GOOGLE,) if re.match(r"com\.android|com\.google|androidx", group) else ()) + (CENTRAL, PORTAL)


def real_names(module):
    """{name: url} of the files of a Gradle module: a name in its own folder, or in that of another version."""
    try:
        files = [f for v in json.loads(module)["variants"] for f in v.get("files", [])]
        return {f["name"]: f["url"] for f in files if NAME.fullmatch(f["name"]) and MODULE_URL.fullmatch(f["url"])}
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return {}


def gpg(home, *args):
    done = subprocess.run(["gpg", "--homedir", str(home), "--batch", "--no-autostart", "--no-auto-key-retrieve", *args],
                          capture_output=True, text=True, errors="replace", timeout=300)
    return done.stdout


def expiries(home):
    """{fingerprint of a key or subkey: when it expires, or 0 if never}"""
    found, last = {}, None
    for line in gpg(home, "--with-colons", "--list-keys").splitlines():
        f = line.split(":")
        if f[0] in ("pub", "sub"):
            last = int(f[6]) if f[6].isdigit() else 0 if not f[6] else 1
        elif f[0] == "fpr" and last is not None:
            found[f[9]], last = last, None
    return found


def signer(home, allowed, signature, data, old=False):
    """(the key of `allowed` that signed data, None) or (None, why not)."""
    with tempfile.TemporaryDirectory() as d:
        sig, file = Path(d) / "sig", Path(d) / "file"
        sig.write_bytes(signature)
        file.write_bytes(data)
        status = gpg(home, "--status-fd", "1", "--verify", str(sig), str(file))
    said = [line.split()[1:] for line in status.splitlines() if line.startswith("[GNUPG:] ") and len(line.split()) > 1]
    words = [s[0] for s in said]
    unknown = [s[1] for s in said if s[0] in ("ERRSIG", "NO_PUBKEY") and len(s) > 1]
    if unknown:
        return None, "signed by %s, which is not a key of its group" % unknown[0]
    valid = [s for s in said if s[0] == "VALIDSIG"]
    if words.count("NEWSIG") != 1 or len(valid) != 1 or len(valid[0]) < 11 or not valid[0][3].isdigit() \
            or not {"GOODSIG", "EXPKEYSIG"} & set(words):
        return None, "its signature is not good (%s)" % " ".join(w for w in words if w.endswith("SIG"))
    own, made, primary = valid[0][1], int(valid[0][3]), valid[0][10]
    if valid[0][8] in WEAK and not old:
        return None, "signed with SHA-1 or a weaker digest"
    if valid[0][9] != "00":
        return None, "its signature is not of the exact bytes (class %s)" % valid[0][9]
    if made > time.time() + 86400:
        return None, "its signature was made in the future"
    if primary not in allowed:
        return None, "signed by %s, which is not a key of its group" % primary
    ends = expiries(home)
    if any(ends.get(fp, 1) and made >= ends.get(fp, 1) for fp in (own, primary)):
        return None, "signed by %s after that key expired" % primary
    return primary, None


def find(group, folder, name, sha, fetch):
    """(the pinned file, its signature) from the first repository that has both; None for what none has."""
    if name.startswith("../"):
        folder, name = folder.rstrip("/").rsplit("/", 1)[0] + "/", name[3:]
    data = None
    for repository in repositories(group):
        got = fetch(repository + folder + name)
        if got is None or hashlib.sha256(got).hexdigest() != sha:
            continue
        data = got
        signature = fetch(repository + folder + name + ".asc")
        if signature is not None:
            return data, signature
    return data, None


def verify_component(coords, files, keys, home, have, fetch, old=False):
    """(key, None) or (None, why not) of the files of a component, all signed by one key."""
    group, name, version = coords.split(":")
    allowed = {fp for fp, k in keys.items() if group in k["groups"] and k["state"] not in NO_ROW}
    for fp in sorted(allowed - have):
        for server in KEY_SERVERS:
            block = fetch(server + fp)
            if block:
                with tempfile.NamedTemporaryFile() as f:
                    f.write(block)
                    f.flush()
                    gpg(home, "--import", f.name)
        have.add(fp)
    folder = "%s/%s/%s/" % (group.replace(".", "/"), name, version)
    names, signers = {}, set()
    for file in sorted(files, key=lambda f: (not f.endswith(".module"), f)):
        data, signature = find(group, folder, names.get(file, file), files[file], fetch)
        if data is None:
            return None, "no repository has %s with the pinned sum" % file
        if file.endswith(".module"):
            names.update(real_names(data))
        if signature is None:
            return None, "%s has no signature (SHA-256 %s)" % (file, files[file])
        key, why = signer(home, allowed, signature, data, old)
        if key is None:
            return None, "%s: %s" % (file, why)
        signers.add(key)
    if len(signers) != 1:
        return None, "its files are signed by more than one key"
    return signers.pop(), None


def verify(metadata, rows, keys, again=(), fetch=download, say=print):
    """(text of the table with the new rows, problems). The table only changes for what has a good signature."""
    try:
        table = read_rows(rows)
    except Bad as e:
        return rows, [str(e)]
    problems = check(metadata, "", keys, want_rows=False)
    if problems:
        return rows, problems
    components, _ = read_metadata(metadata)
    known, exceptions, old = read_keys(keys)
    of_group = {(fp, group) for fp, k in known.items() for group in k["groups"]}
    signed = {c: left for c, f in components.items() if (left := signed_files(f, exceptions.get(c)))}
    table = {c: r for c, r in table.items() if c in signed and r[1] == digest(signed[c]) and (r[0], c.split(":")[0]) in of_group}
    for coords in again:
        if coords not in components:
            problems.append("%s is not a component of %s" % (coords, METADATA))
    todo = {c: left for c, left in signed.items() if c in again or c not in table}
    say("to verify: %d of %d components" % (len(todo), len(components)))
    with tempfile.TemporaryDirectory() as home:
        have = set()
        for coords, files in todo.items():
            try:
                key, why = verify_component(coords, files, known, home, have, fetch, coords in old)
            except Stop as e:
                problems.append("%s; stopped at %s, nothing else was asked" % (e, coords))
                break
            except (OSError, subprocess.SubprocessError) as e:
                problems.append("%s: gpg could not be run (%s)" % (coords, type(e).__name__))
                break
            if key is None:
                problems.append("%s: %s" % (coords, why))
                continue
            table[coords] = (key, digest(files))
            say("  %s %s" % (coords, key))
    return HEADER + "".join("%s %s %s\n" % (c, *r) for c, r in sorted(table.items())), problems


def main(argv=None, fetch=download):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=("check", "verify", "news"))
    parser.add_argument("component", nargs="*", help="verify: group:name:version to verify again")
    parser.add_argument("--write", action="store_true", help="verify: write the table if everything passed")
    parser.add_argument("--old-keys", help="news: the older dependency-keys.toml")
    for name, path in (("metadata", METADATA), ("rows", ROWS), ("keys", KEYS)):
        parser.add_argument("--" + name, default=str(ROOT / path))
    args = parser.parse_args(argv)
    try:
        texts = [Path(p).read_text(encoding="utf-8") for p in (args.metadata, args.rows, args.keys)]
        before = Path(args.old_keys or "").read_text(encoding="utf-8") if args.action == "news" else None
    except (OSError, UnicodeDecodeError) as e:
        problems = ["cannot read the files: %s" % e]
    else:
        if args.action == "news":
            try:
                print("\n".join("- " + n.replace("\n", " ") for n in news(before, texts[2])) or "nothing new")
                return 0
            except Bad as e:
                problems = [str(e)]
        elif args.action == "verify":
            texts[1], problems = verify(*texts, again=args.component, fetch=fetch)
            # The result has to pass the check that runs everywhere.
            problems = problems or check(*texts)
            if args.write and not problems:
                Path(args.rows).write_text(texts[1], encoding="utf-8")
        else:
            problems = check(*texts)
    for p in problems:
        print("::error::" + p.replace("\n", " "), file=sys.stderr)
    print("dependency signatures: %s" % ("%d problem(s)" % len(problems) if problems else "ok"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
