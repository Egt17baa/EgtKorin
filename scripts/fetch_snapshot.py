#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Fetch and verify the signed threat-list snapshot that is bundled in the APK.

Downloads manifest.json, manifest.sig and every list named by the manifest from
https://github.com/<repo>/releases/download/lists-current/ (or, with --from, reads them
from a local directory without any network access). The manifest signature is checked
with `korin manifest verify`; every list must then match the sha256 and size the signed
manifest declares. Files are written to --out only after every check passes; on any
failure nothing is written and the exit code is 1. There is no way to skip a check.

CRY-004: a manifest whose generated_at is more than 48 hours in the future is always
rejected. --lock <android/lists-snapshot.lock> is a floor: the manifest's generated_at
must not be older than the lock's, and a manifest with the lock's generated_at must be the
locked one (same SHA-256). So a build never bundles a snapshot older than the last one a
normal commit recorded, while later signed snapshots need no new commit. --write-lock
<file> verifies the snapshot the same way (with <file>, if it exists, as the floor) and
then records it in <file> (how the floor is raised; never together with --lock).
On success the bundled manifest's SHA-256 and generated_at are printed. A list the manifest names in `incomplete` is
bundled like any other, with a warning: the app shows it as partial until its first update.

--legal-out <dir> (Plan 5c Task 13) also fetches list-licences.json (the output licence of each list and its source
asset; legal information, not signed) when the release has it: every list file it names must be the signed
manifest's file of that kind, and every source asset it names (source-<kind>-<16 hex>.tar.gz, the one of that list
file) must match its SHA-256. They are written to <dir>, next to the snapshot and never inside it, for the APK
release to attach; a release without list-licences.json leaves <dir> empty.
Standard library only.
"""
import argparse
import contextlib
import datetime
import hashlib
import http.client
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import publish_lists  # noqa: E402
import strict_json  # noqa: E402

MAX_MANIFEST = 1 << 20  # same cap as the native verifier
SIG_SIZE = 64
MAX_LIST = 64 << 20  # sanity cap on a size claimed by the (already signed) manifest; the app uses the same
TIMEOUT = 60
CHUNK = 64 * 1024
USER_AGENT = "EgtKorin-snapshot"
RELEASE_PATH = "/%s/releases/download/lists-current/"
FILE_RE = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
RESERVED = {"manifest.json", "manifest.sig"}
MAX_FUTURE = datetime.timedelta(hours=48)  # same ceiling as the app's updater
GENERATED_AT_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
LOCK_NAME = "android/lists-snapshot.lock"
MAX_KEYS = 8  # as many as the app takes (data/keys)
MAX_LOCK = 4096
LOCK_KEYS = ("manifest_sha256", "generated_at")
LIST_LICENCES = "list-licences.json"
MAX_LIST_LICENCES = 1 << 20
SOURCE_RE = re.compile(r"^source-([a-z]{1,16})-([0-9a-f]{16})\.tar\.gz$")


class SnapshotError(Exception):
    """The snapshot cannot be fetched or verified."""


class NotFound(SnapshotError):
    """The release has no file of that name (HTTP 404)."""


def _allowed(url):
    parts = urllib.parse.urlsplit(url)
    if parts.username is not None or not parts.hostname:
        return False
    return parts.scheme == "https" or (parts.scheme == "http" and parts.hostname == "127.0.0.1")


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _allowed(urllib.parse.urljoin(req.full_url, newurl)):
            raise SnapshotError("redirect to a non-https url refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _download(opener, url, dest, limit, exact=None):
    """Stream url to dest, reading at most limit bytes (exact: it must be exactly that long)."""
    try:
        with opener.open(url, timeout=TIMEOUT) as resp, open(dest, "wb") as f:
            declared = resp.headers.get("Content-Length")
            if declared is not None and declared.isdigit() and int(declared) > limit:
                raise SnapshotError("%s: larger than allowed" % dest.name)
            total = 0
            while True:
                chunk = resp.read(min(CHUNK, limit + 1 - total))
                if not chunk:
                    if resp.length:  # the connection was closed before the end: http.client does not say it
                        raise http.client.IncompleteRead(b"", resp.length)
                    break
                total += len(chunk)
                if total > limit:
                    raise SnapshotError("%s: larger than allowed" % dest.name)
                f.write(chunk)
    except SnapshotError:
        raise
    except urllib.error.HTTPError as e:
        e.close()  # an error is a response too: left open, Python warns on stderr
        if e.code == 404:
            raise NotFound("%s: download failed (HTTP 404)" % dest.name)
        raise SnapshotError("%s: download failed (%s)" % (dest.name, type(e).__name__))
    except (urllib.error.URLError, http.client.HTTPException, OSError) as e:
        raise SnapshotError("%s: download failed (%s)" % (dest.name, type(e).__name__))
    if exact is not None and total != exact:
        raise SnapshotError("%s: size does not match manifest" % dest.name)


def _copy_local(src_dir, name, dest, limit, exact=None):
    src = src_dir / name
    try:
        st = os.lstat(src)
    except OSError:
        raise SnapshotError("%s: missing" % name)
    if not os.path.isfile(src) or src.is_symlink():
        raise SnapshotError("%s: not a regular file" % name)
    if st.st_size > limit or (exact is not None and st.st_size != exact):
        raise SnapshotError("%s: size not allowed" % name)
    try:
        shutil.copyfile(src, dest)
    except OSError as e:
        raise SnapshotError("%s: cannot read (%s)" % (name, type(e).__name__))


def _check_keys(keys):
    """Every key file is one: 64 lowercase hex characters. A bad one is an error, never left out in silence."""
    if not 1 <= len(keys) <= MAX_KEYS:
        raise SnapshotError("1 to %d public keys, not %d" % (MAX_KEYS, len(keys)))
    for key in keys:
        if not key.is_file():
            raise SnapshotError("public key file not found")
        try:
            with open(key, "rb") as f:
                text = f.read(MAX_LOCK).decode("ascii").strip()
        except (OSError, UnicodeDecodeError):
            text = ""
        if not re.fullmatch(r"[0-9a-f]{64}", text):
            raise SnapshotError("%s is not a public key" % key.name)


def _verify_manifest(korin, keys, sig, manifest):
    """The manifest is signed by one of [keys] (in a rotation, the old one and the new one)."""
    failed = None
    for key in keys:
        try:
            return _verify_with(korin, key, sig, manifest)
        except SnapshotError as e:
            failed = failed or e
    raise failed


def _verify_with(korin, public, sig, manifest):
    try:
        r = subprocess.run(
            [str(korin), "manifest", "verify", "--public", str(public), "--sig", str(sig), str(manifest)],
            capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SnapshotError("cannot run korin (%s)" % type(e).__name__)
    if r.returncode != 0:
        raise SnapshotError("manifest verification failed: %s" % (r.stderr.strip()[:200] or "no detail"))


def _parse_time(text):
    if not isinstance(text, str) or not GENERATED_AT_RE.match(text):
        return None
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def read_lock(path):
    """(manifest_sha256, generated_at) from a lock file: comments, blank lines and exactly the two keys."""
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_LOCK + 1)
    except OSError:
        raise SnapshotError("%s: cannot read the lock file" % LOCK_NAME)
    if len(raw) > MAX_LOCK:
        raise SnapshotError("%s: lock file too large" % LOCK_NAME)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise SnapshotError("%s: not ASCII" % LOCK_NAME)
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or key not in LOCK_KEYS or key in values:
            raise SnapshotError("%s: unexpected line" % LOCK_NAME)
        values[key] = value
    sha, generated_at = values.get("manifest_sha256"), values.get("generated_at")
    if sha is None or not SHA_RE.match(sha):
        raise SnapshotError("%s: manifest_sha256 must be 64 lowercase hex characters" % LOCK_NAME)
    if _parse_time(generated_at) is None:
        raise SnapshotError("%s: generated_at must be YYYY-MM-DDTHH:MM:SSZ" % LOCK_NAME)
    return sha, generated_at


def _write_lock(path, sha, generated_at):
    """Atomically replaces path with a lock pinning (sha, generated_at)."""
    path = Path(path)
    body = (
        "# SPDX-License-Identifier: GPL-3.0-only\n"
        "# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.\n"
        "# Floor for the threat-list snapshot bundled in the APK (CRY-004). The build fails if the\n"
        "# downloaded lists-current manifest.json is older than generated_at, or has this generated_at\n"
        "# but another SHA-256. Raise it with a normal commit: scripts/fetch_snapshot.py --write-lock\n"
        "# (docs/android.md).\n"
        "manifest_sha256=%s\ngenerated_at=%s\n" % (sha, generated_at)
    )
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _check_pin(manifest_sha, doc, lock, now):
    """CRY-004: never a manifest from the far future; with a lock, never one older than the lock."""
    generated = _parse_time(doc.get("generated_at"))
    if generated is None:
        raise SnapshotError("manifest.json: invalid generated_at")
    if generated > now + MAX_FUTURE:
        raise SnapshotError("manifest.json: generated_at is more than 48 hours in the future")
    if lock is None:
        return
    sha, generated_at = lock
    floor = _parse_time(generated_at)
    if generated < floor:
        raise SnapshotError("manifest.json: generated_at %s is older than %s (%s)"
                            % (doc["generated_at"], LOCK_NAME, generated_at))
    if generated == floor and manifest_sha != sha:
        raise SnapshotError("manifest.json does not match %s: same generated_at, other manifest_sha256"
                            % LOCK_NAME)


def _load(manifest_path):
    try:
        doc = strict_json.load_manifest(manifest_path.read_bytes())
    except (OSError, ValueError):
        raise SnapshotError("manifest.json: unreadable structure")
    if not isinstance(doc, dict):
        raise SnapshotError("manifest.json: unreadable structure")
    return _known_kinds(doc)


def _known_kinds(doc):
    """`doc` without the list entries of a kind this version does not know: korin verified the manifest and ignores
    them whole, so nothing of them is fetched, written or matched against list-licences.json. An
    entry that is not an object with a string kind stays, for _entries to refuse."""
    lists = doc.get("lists")
    if isinstance(lists, list):
        doc = dict(doc, lists=[e for e in lists if not (isinstance(e, dict) and isinstance(e.get("kind"), str)
                                                        and e["kind"] not in publish_lists.LIST_KINDS)])
    return doc


def _entries(doc):
    """Lists named by the (already verified) manifest, re-validated defensively."""
    try:
        lists = doc["lists"]
    except (KeyError, TypeError):
        raise SnapshotError("manifest.json: unreadable structure")
    out, seen = [], set()
    if not isinstance(lists, list):
        raise SnapshotError("manifest.json: lists is not an array")
    for e in lists:
        if not isinstance(e, dict):
            raise SnapshotError("manifest.json: bad list entry")
        name, sha, size = e.get("file"), e.get("sha256"), e.get("size")
        if (not isinstance(name, str) or not FILE_RE.match(name) or name in RESERVED or name in seen
                or not isinstance(sha, str) or not SHA_RE.match(sha)
                or not isinstance(size, int) or isinstance(size, bool) or not 0 <= size <= MAX_LIST):
            raise SnapshotError("manifest.json: invalid list entry")
        seen.add(name)
        out.append((name, sha, size))
    return out


def _source_name(list_file):
    stem = list_file.rsplit(".", 1)[0]
    kind, _, hexa = stem.rpartition("-")
    return "source-%s-%s.tar.gz" % (kind, hexa)


def _expected_licences(doc):
    """{kind: (file, output licence, source asset name or None)} that the signed manifest `doc` implies: the output
    licence follows the licences of each list's sources (publish_lists.output_licence, table of §5)."""
    try:
        rows = publish_lists.list_rows(doc)
    except publish_lists.PublishError as e:
        raise SnapshotError("manifest.json: %s" % e)
    return {kind: (name, licence, source) for kind, name, licence, source in rows}


def _list_licences(path, doc):
    """The source assets [(name, sha256)] a list-licences.json asks for, after checking it against the signed
    manifest `doc`: it names every list of the snapshot and no other, each with the file of the manifest and the
    output licence its sources imply; a copyleft list names its source asset. SnapshotError if anything does not
    match (the file is not signed: what the app shows about licences must follow from what is)."""
    bad = SnapshotError("%s: does not match the signed manifest or is malformed" % LIST_LICENCES)
    expected = _expected_licences(doc)
    try:
        lic = strict_json.loads(path.read_bytes())
    except (OSError, ValueError):
        raise bad
    if not isinstance(lic, dict) or set(lic) != {"format", "lists"} or lic["format"] != 1 \
            or not isinstance(lic["lists"], dict) or set(lic["lists"]) != set(expected):
        raise bad
    out = []
    for kind, row in lic["lists"].items():
        name, licence, source_name = expected[kind]
        if not isinstance(row, dict) or set(row) != {"file", "license", "source"} \
                or row["file"] != name or row["license"] != licence:
            raise bad
        source = row["source"]
        if source_name is None:
            if source is not None:
                raise bad
            continue
        if not isinstance(source, dict) or set(source) != {"name", "sha256"} \
                or source["name"] != source_name or not SOURCE_RE.match(source_name) \
                or source_name != _source_name(name) \
                or not isinstance(source["sha256"], str) or not SHA_RE.match(source["sha256"]):
            raise bad
        out.append((source_name, source["sha256"]))
    return out


def _needs_list_licences(doc):
    """True if a list of the snapshot is copyleft: then list-licences.json and its source asset must exist."""
    return any(source is not None for _, _, source in _expected_licences(doc).values())


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _publish(stage, out):
    """Move the fully verified stage dir to out (stage and out share a parent)."""
    backup = None
    if out.exists() or out.is_symlink():
        backup = Path(tempfile.mkdtemp(prefix=out.name + ".old-", dir=out.parent))
        backup.rmdir()
        os.rename(out, backup)
    try:
        os.rename(stage, out)
    except OSError:
        if backup is not None:
            os.rename(backup, out)
        raise
    if backup is not None:
        shutil.rmtree(backup, ignore_errors=True)


def run(args):
    korin, keys, out = Path(args.korin), [Path(p) for p in args.public], Path(args.out)
    legal_out = Path(args.legal_out) if args.legal_out else None
    _check_keys(keys)
    if args.lock:
        lock = read_lock(args.lock)
    elif args.write_lock and os.path.lexists(args.write_lock):
        lock = read_lock(args.write_lock)  # --write-lock never moves the floor back
    else:
        lock = None
    out.parent.mkdir(parents=True, exist_ok=True)
    if legal_out is not None:
        legal_out.parent.mkdir(parents=True, exist_ok=True)
    src_dir = Path(args.from_dir) if args.from_dir else None
    base = None
    opener = None
    if src_dir is None:
        base = args.base_url or ("https://github.com" + RELEASE_PATH % args.repo)
        if not base.endswith("/"):
            base += "/"
        if not _allowed(base):
            raise SnapshotError("base url must be https")
        opener = urllib.request.build_opener(_Redirects)
        opener.addheaders = [("User-Agent", USER_AGENT)]

    def get(name, dest, limit, exact=None):
        if src_dir is not None:
            _copy_local(src_dir, name, dest, limit, exact)
        else:
            _download(opener, base + urllib.parse.quote(name), dest, limit, exact)

    def get_optional(name, dest, limit):
        """Like get, but False (and nothing fetched) when the release has no such file: absent locally, or a 404."""
        if src_dir is not None:
            if not os.path.lexists(src_dir / name):
                return False
            _copy_local(src_dir, name, dest, limit)
            return True
        try:
            _download(opener, base + urllib.parse.quote(name), dest, limit)
        except NotFound:
            return False
        return True

    with tempfile.TemporaryDirectory(prefix="snapshot-fetch-") as tmp:
        work = Path(tmp)
        manifest, sig = work / "manifest.json", work / "manifest.sig"
        get("manifest.json", manifest, MAX_MANIFEST)
        get("manifest.sig", sig, SIG_SIZE, exact=SIG_SIZE)
        _verify_manifest(korin, keys, sig, manifest)
        doc = _load(manifest)
        manifest_sha = _sha256(manifest)
        _check_pin(manifest_sha, doc, lock, datetime.datetime.now(datetime.timezone.utc))
        entries = _entries(doc)
        for name, sha, size in entries:
            dest = work / name
            get(name, dest, size, exact=size)
            if _sha256(dest) != sha:
                raise SnapshotError("%s: sha256 does not match manifest" % name)
        if args.refuse_copyleft:
            copyleft = sorted(k for k, (_, _, src) in _expected_licences(doc).items() if src is not None)
            if copyleft:
                raise SnapshotError("copyleft list(s) %s: the APK release does not attach their source assets yet "
                                    "(Plan 5c Task 25 Step 4), so the APK cannot bundle them; nothing "
                                    "written" % ", ".join(copyleft))
        legal = []
        if legal_out is not None:
            legal_dir = work / "legal"
            legal_dir.mkdir()
            if not get_optional(LIST_LICENCES, legal_dir / LIST_LICENCES, MAX_LIST_LICENCES):
                if _needs_list_licences(doc):
                    raise SnapshotError("%s: missing, and the snapshot has a copyleft list" % LIST_LICENCES)
            else:
                legal.append(LIST_LICENCES)
                for name, sha in _list_licences(legal_dir / LIST_LICENCES, doc):
                    get(name, legal_dir / name, MAX_LIST)
                    if _sha256(legal_dir / name) != sha:
                        raise SnapshotError("%s: sha256 does not match %s" % (name, LIST_LICENCES))
                    legal.append(name)
        stage = Path(tempfile.mkdtemp(prefix=out.name + ".stage-", dir=out.parent))
        legal_stage = None
        try:
            for name in ["manifest.json", "manifest.sig"] + [e[0] for e in entries]:
                shutil.copyfile(work / name, stage / name)
            stage.chmod(0o755)
            if legal_out is not None:
                legal_stage = Path(tempfile.mkdtemp(prefix=legal_out.name + ".stage-", dir=legal_out.parent))
                for name in legal:
                    shutil.copyfile(work / "legal" / name, legal_stage / name)
                legal_stage.chmod(0o755)
            _publish(stage, out)
            if legal_stage is not None:
                _publish(legal_stage, legal_out)
        except BaseException:
            shutil.rmtree(stage, ignore_errors=True)
            if legal_stage is not None:
                shutil.rmtree(legal_stage, ignore_errors=True)
            raise
        for kind in publish_lists.manifest_withheld(doc, "incomplete"):
            if kind in publish_lists.LIST_KINDS:
                print("warning: the snapshot's %s list was published incomplete: the app shows it as partial until "
                      "its first update" % kind, file=sys.stderr)
        if args.write_lock:
            _write_lock(args.write_lock, manifest_sha, doc["generated_at"])
    return len(entries), manifest_sha, doc["generated_at"]


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--repo", default="Egt17baa/EgtKorin", help="GitHub owner/name of the lists release")
    p.add_argument("--public", required=True, nargs="+", action="extend",
                   help="files with the hex Ed25519 public keys: the manifest must be signed with one of them")
    p.add_argument("--korin", required=True, help="path to the korin CLI")
    p.add_argument("--out", required=True, help="directory to write the verified snapshot to")
    p.add_argument("--from", dest="from_dir", help="verify this local directory instead of downloading")
    pin = p.add_mutually_exclusive_group()
    pin.add_argument("--lock", help="fail if manifest.json is older than this lock file (CRY-004 floor)")
    pin.add_argument("--write-lock", help="after every check passes, record the verified manifest in this lock file")
    p.add_argument("--legal-out", help="also write list-licences.json and the source assets of the snapshot's "
                   "copyleft lists, checked, to this directory (next to the snapshot, never inside it)")
    p.add_argument("--refuse-copyleft", action="store_true",
                   help="fail if a list of the snapshot is copyleft: the APK release does not attach their source "
                        "assets yet (Plan 5c Task 25 Step 4)")
    p.add_argument("--base-url", help=argparse.SUPPRESS)  # tests only: http is accepted for 127.0.0.1
    args = p.parse_args(argv)
    if not REPO_RE.match(args.repo):
        print("error: invalid --repo", file=sys.stderr)
        return 1
    try:
        n, sha, generated_at = run(args)
    except SnapshotError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    print("OK lists=%d manifest_sha256=%s generated_at=%s" % (n, sha, generated_at))
    return 0


if __name__ == "__main__":
    sys.exit(main())
