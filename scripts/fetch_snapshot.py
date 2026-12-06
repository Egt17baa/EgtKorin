#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fetch and verify the signed threat-list snapshot that is bundled in the APK.

Downloads manifest.json, manifest.sig and every list named by the manifest from
https://github.com/<repo>/releases/download/lists-current/ (or, with --from, reads them
from a local directory without any network access). The manifest signature is checked
with `korin manifest verify`; every list must then match the sha256 and size the signed
manifest declares. Files are written to --out only after every check passes; on any
failure nothing is written and the exit code is 1. There is no way to skip a check.
Standard library only.
"""
import argparse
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


def _entries(manifest_path):
    """Lists named by the (already verified) manifest, re-validated defensively."""
    try:
        doc = json.loads(manifest_path.read_text(encoding="utf-8"))
        lists = doc["lists"]
    except (OSError, ValueError, KeyError, TypeError):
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
        entries = _entries(manifest)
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
    return len(entries)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--repo", default="Egt17baa/EgtKorin", help="GitHub owner/name of the lists release")
    p.add_argument("--public", required=True, help="file with the hex Ed25519 public key")
    p.add_argument("--korin", required=True, help="path to the korin CLI")
    p.add_argument("--out", required=True, help="directory to write the verified snapshot to")
    p.add_argument("--from", dest="from_dir", help="verify this local directory instead of downloading")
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
