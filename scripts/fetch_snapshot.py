#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fetch and verify the signed threat-list snapshot that is bundled in the APK.

Downloads manifest.json, manifest.sig and every list named by the manifest from
https://github.com/<repo>/releases/download/lists-current/ (or, with --from, reads them
from a local directory without any network access). The manifest signature is checked
with `korin manifest verify`; every list must then match the sha256 and size the signed
manifest declares. Files are written to --out only after every check passes; on any
failure nothing is written and the exit code is 1. There is no way to skip a check.

CRY-004: a manifest whose generated_at is more than 48 hours in the future is always
rejected. With --lock <android/lists-snapshot.lock> the manifest must also be the pinned
one: same SHA-256 and same generated_at, so a build can only bundle the snapshot that a
normal commit chose. --write-lock <file> verifies the snapshot exactly the same way and
then records it in <file> (how the lock is refreshed; never together with --lock).
Standard library only.
"""
import argparse
import contextlib
import datetime
import hashlib
import http.client
import json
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
MAX_LOCK = 4096
LOCK_KEYS = ("manifest_sha256", "generated_at")


class SnapshotError(Exception):
    """The snapshot cannot be fetched or verified."""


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
                    break
                total += len(chunk)
                if total > limit:
                    raise SnapshotError("%s: larger than allowed" % dest.name)
                f.write(chunk)
    except SnapshotError:
        raise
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


def _verify_manifest(korin, public, sig, manifest):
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
        "# SPDX-License-Identifier: Apache-2.0\n"
        "# Snapshot of the threat lists bundled in the APK (CRY-004). The build fails unless the\n"
        "# downloaded lists-current manifest.json has exactly this SHA-256 and generated_at.\n"
        "# Refresh with a normal commit: scripts/fetch_snapshot.py --write-lock (docs/android.md).\n"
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


def _check_pin(manifest_path, doc, lock, now):
    """CRY-004: never a manifest from the far future; with a lock, only the pinned manifest."""
    generated = _parse_time(doc.get("generated_at"))
    if generated is None:
        raise SnapshotError("manifest.json: invalid generated_at")
    if generated > now + MAX_FUTURE:
        raise SnapshotError("manifest.json: generated_at is more than 48 hours in the future")
    if lock is None:
        return
    sha, generated_at = lock
    if _sha256(manifest_path) != sha:
        raise SnapshotError("manifest.json does not match %s (manifest_sha256); refresh the lock "
                            "with a commit if the new snapshot is wanted" % LOCK_NAME)
    if doc.get("generated_at") != generated_at:
        raise SnapshotError("manifest.json: generated_at does not match %s" % LOCK_NAME)


def _load(manifest_path):
    try:
        doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise SnapshotError("manifest.json: unreadable structure")
    if not isinstance(doc, dict):
        raise SnapshotError("manifest.json: unreadable structure")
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
    korin, public, out = Path(args.korin), Path(args.public), Path(args.out)
    if not public.is_file():
        raise SnapshotError("public key file not found")
    lock = read_lock(args.lock) if args.lock else None
    out.parent.mkdir(parents=True, exist_ok=True)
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

    with tempfile.TemporaryDirectory(prefix="snapshot-fetch-") as tmp:
        work = Path(tmp)
        manifest, sig = work / "manifest.json", work / "manifest.sig"
        get("manifest.json", manifest, MAX_MANIFEST)
        get("manifest.sig", sig, SIG_SIZE, exact=SIG_SIZE)
        _verify_manifest(korin, public, sig, manifest)
        doc = _load(manifest)
        _check_pin(manifest, doc, lock, datetime.datetime.now(datetime.timezone.utc))
        entries = _entries(doc)
        for name, sha, size in entries:
            dest = work / name
            get(name, dest, size, exact=size)
            if _sha256(dest) != sha:
                raise SnapshotError("%s: sha256 does not match manifest" % name)
        stage = Path(tempfile.mkdtemp(prefix=out.name + ".stage-", dir=out.parent))
        try:
            for name in ["manifest.json", "manifest.sig"] + [e[0] for e in entries]:
                shutil.copyfile(work / name, stage / name)
            stage.chmod(0o755)
            _publish(stage, out)
        except BaseException:
            shutil.rmtree(stage, ignore_errors=True)
            raise
        if args.write_lock:
            _write_lock(args.write_lock, _sha256(manifest), doc["generated_at"])
    return len(entries)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--repo", default="Egt17baa/EgtKorin", help="GitHub owner/name of the lists release")
    p.add_argument("--public", required=True, help="file with the hex Ed25519 public key")
    p.add_argument("--korin", required=True, help="path to the korin CLI")
    p.add_argument("--out", required=True, help="directory to write the verified snapshot to")
    p.add_argument("--from", dest="from_dir", help="verify this local directory instead of downloading")
    pin = p.add_mutually_exclusive_group()
    pin.add_argument("--lock", help="fail unless manifest.json is the one pinned by this lock file (CRY-004)")
    pin.add_argument("--write-lock", help="after every check passes, pin the verified manifest in this lock file")
    p.add_argument("--base-url", help=argparse.SUPPRESS)  # tests only: http is accepted for 127.0.0.1
    args = p.parse_args(argv)
    if not REPO_RE.match(args.repo):
        print("error: invalid --repo", file=sys.stderr)
        return 1
    try:
        n = run(args)
    except SnapshotError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    print("OK lists=%d" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
