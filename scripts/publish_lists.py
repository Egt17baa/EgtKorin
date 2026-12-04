#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Publish the built and signed lists to the `lists-current` GitHub release.

Input --dir holds manifest.json, manifest.sig and the list files the manifest references.
Order: (1) create the release if missing, (2) upload new list files, (3) replace the
signature then the manifest, (4) delete assets referenced by neither the new nor the
previous manifest. Reads GITHUB_TOKEN from the environment; the token is never printed.
Exit 0 on success, 1 on any failure. Standard library only.
"""
import argparse
import hashlib
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

TAG = "lists-current"
MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig"
API_BASE = "https://api.github.com"
UPLOAD_BASE = "https://uploads.github.com"
TIMEOUT = 120
ATTEMPTS = 3
USER_AGENT = "EgtKorin-lists"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
# <kind>-<16 hex>.kfl|.khs (docs/formats.md); also the only names step 4 may delete.
FILE_RE = re.compile(r"^(ads|trackers|phishing|malware|hashes)-[0-9a-f]{16}\.(kfl|khs)$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class PublishError(Exception):
    """Publishing failed. The message never holds the token or request headers."""


class ApiError(PublishError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class _Redirects(urllib.request.HTTPRedirectHandler):
    """Drop the Authorization header when a redirect leaves the original host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.headers.pop("Authorization", None)
            new.unredirected_hdrs.pop("Authorization", None)
        return new


class GitHubApi:
    def __init__(self, repo, token, sleep=time.sleep, api_base=API_BASE, upload_base=UPLOAD_BASE):
        self.repo = repo
        self._token = token
        self._sleep = sleep
        self._api = api_base
        self._up = upload_base
        self._opener = urllib.request.build_opener(_Redirects)

    def _request(self, method, url, data=None, content_type=None, accept="application/vnd.github+json"):
        """Return (status, body). Retries network errors and 5xx; other 4xx raise at once."""
        label = "%s %s" % (method, urllib.parse.urlsplit(url).path)
        reason = ""
        for attempt in range(ATTEMPTS):
            req = urllib.request.Request(url, data=data, method=method)
            req.add_header("Authorization", "Bearer " + self._token)
            req.add_header("Accept", accept)
            req.add_header("User-Agent", USER_AGENT)
            req.add_header("X-GitHub-Api-Version", "2022-11-28")
            if content_type:
                req.add_header("Content-Type", content_type)
            try:
                with self._opener.open(req, timeout=TIMEOUT) as resp:
                    return resp.status, resp.read()
            except urllib.error.HTTPError as e:
                if e.code < 500:
                    if e.code == 404 and method == "GET":
                        return 404, b""
                    raise ApiError("%s: HTTP status %d" % (label, e.code), e.code)
                reason = "HTTP status %d" % e.code
            except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as e:
                reason = "network error (%s)" % type(e).__name__
            if attempt + 1 < ATTEMPTS:
                self._sleep(attempt + 1)
        raise ApiError("%s: %s after %d attempts" % (label, reason, ATTEMPTS))

    def _json(self, status, body, label):
        try:
            return json.loads(body)
        except ValueError:
            raise ApiError("%s: invalid JSON in response (status %d)" % (label, status))

    def get_release_by_tag(self, tag):
        url = "%s/repos/%s/releases/tags/%s" % (self._api, self.repo, urllib.parse.quote(tag, safe=""))
        status, body = self._request("GET", url)
        return None if status == 404 else self._json(status, body, "release")

    def create_release(self, tag):
        payload = {"tag_name": tag, "name": tag, "prerelease": True, "draft": False, "make_latest": "false",
                   "body": "Signed EgtKorin lists (automatic). Not an app release."}
        status, body = self._request("POST", "%s/repos/%s/releases" % (self._api, self.repo),
                                     json.dumps(payload).encode(), "application/json")
        return self._json(status, body, "create release")

    def list_assets(self, release_id):
        out, page = [], 1
        while True:
            url = "%s/repos/%s/releases/%d/assets?per_page=100&page=%d" % (self._api, self.repo, release_id, page)
            status, body = self._request("GET", url)
            items = self._json(status, body, "list assets")
            if not isinstance(items, list):
                raise ApiError("list assets: unexpected response")
            out += items
            if len(items) < 100:
                return out
            page += 1

    def upload_asset(self, release_id, name, data):
        url = "%s/repos/%s/releases/%d/assets?name=%s" % (self._up, self.repo, release_id,
                                                          urllib.parse.quote(name, safe=""))
        self._request("POST", url, data, "application/octet-stream")

    def delete_asset(self, asset_id):
        self._request("DELETE", "%s/repos/%s/releases/assets/%d" % (self._api, self.repo, asset_id))

    def download_asset(self, asset_id):
        url = "%s/repos/%s/releases/assets/%d" % (self._api, self.repo, asset_id)
        status, body = self._request("GET", url, accept="application/octet-stream")
        if status == 404:
            raise ApiError("GET asset: HTTP status 404", 404)
        return body


def _manifest_files(doc):
    """Return the set of file names a parsed manifest references, or None if malformed."""
    lists = doc.get("lists") if isinstance(doc, dict) else None
    if not isinstance(lists, list):
        return None
    names = set()
    for item in lists:
        f = item.get("file") if isinstance(item, dict) else None
        if not isinstance(f, str) or not FILE_RE.match(f):
            return None
        names.add(f)
    return names


def load_local(directory):
    """Validate --dir. Returns (manifest_bytes, sig_bytes, {name: bytes}). Raises PublishError."""
    d = Path(directory)
    try:
        manifest = (d / MANIFEST).read_bytes()
        sig = (d / SIGNATURE).read_bytes()
    except OSError:
        raise PublishError("--dir must hold readable %s and %s" % (MANIFEST, SIGNATURE))
    if len(sig) != 64:
        raise PublishError("%s must be exactly 64 bytes" % SIGNATURE)
    try:
        doc = json.loads(manifest)
    except ValueError:
        raise PublishError("%s is not valid JSON" % MANIFEST)
    lists = doc.get("lists") if isinstance(doc, dict) else None
    if not isinstance(lists, list) or not lists:
        raise PublishError("%s has no lists" % MANIFEST)
    files = {}
    for item in lists:
        name = item.get("file") if isinstance(item, dict) else None
        if not isinstance(name, str) or not FILE_RE.match(name) or name in (MANIFEST, SIGNATURE):
            raise PublishError("manifest file name is not a plain basename")
        size, digest = item.get("size"), item.get("sha256")
        if not isinstance(size, int) or isinstance(size, bool) or not isinstance(digest, str) or not SHA_RE.match(digest):
            raise PublishError("%s: bad size or sha256 in manifest" % name)
        try:
            data = (d / name).read_bytes()
        except OSError:
            raise PublishError("%s: referenced file is missing or unreadable" % name)
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise PublishError("%s: size or sha256 does not match the manifest" % name)
        files[name] = data
    return manifest, sig, files


def previous_files(api, assets, warn):
    """File names the currently published manifest references; None = unknown (delete nothing)."""
    prev = next((a for a in assets if a.get("name") == MANIFEST), None)
    if prev is None:
        return set()
    try:
        names = _manifest_files(json.loads(api.download_asset(prev["id"])))
    except (PublishError, ValueError, KeyError):
        names = None
    if names is None:
        warn("warning: previous manifest unreadable; no assets will be deleted")
    return names


def publish(api, directory, dry_run, out=print):
    manifest, sig, files = load_local(directory)
    new_names = set(files)
    verb = "would " if dry_run else ""
    release = api.get_release_by_tag(TAG) if api else None
    if release is None:
        out("%screate release %s (prerelease)" % (verb, TAG))
        if dry_run:
            release = {"id": None}
        else:
            release = api.create_release(TAG)
    rid = release.get("id")
    assets = api.list_assets(rid) if api and rid is not None else []
    by_name = {}
    for a in assets:
        by_name.setdefault(a["name"], []).append(a)
    prev = previous_files(api, assets, lambda m: print(m, file=sys.stderr)) if api else set()

    def intact(a, size):
        return a.get("state") == "uploaded" and a.get("size") == size

    def upload(name, data):
        out("%supload %s" % (verb, name))
        if dry_run:
            return
        try:
            api.upload_asset(rid, name, data)
        except ApiError as e:
            # A retried upload whose first attempt really landed answers 422 already_exists.
            if e.status != 422 or not any(intact(a, len(data)) for a in api.list_assets(rid) if a["name"] == name):
                raise

    def delete(name):
        for a in by_name.get(name, []):
            out("%sdelete %s" % (verb, name))
            if not dry_run:
                api.delete_asset(a["id"])

    for name in sorted(new_names):  # step 2: list files carry their hash, never overwritten
        if any(intact(a, len(files[name])) for a in by_name.get(name, [])):
            out("keep %s (already published)" % name)
        else:
            delete(name)  # a partial or wrong-size leftover with the same name
            upload(name, files[name])
    for name, data in ((SIGNATURE, sig), (MANIFEST, manifest)):  # step 3: signature first
        delete(name)
        upload(name, data)
    if prev is not None:  # step 4: only list files nobody references; anything else is left alone
        keep = new_names | prev
        for name in sorted(n for n in by_name if FILE_RE.match(n) and n not in keep):
            delete(name)
    return 0


def main(argv=None, sleep=time.sleep, environ=None, api=None, api_base=API_BASE, upload_base=UPLOAD_BASE):
    environ = os.environ if environ is None else environ
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    try:
        if not REPO_RE.match(args.repo):
            raise PublishError("--repo must look like owner/name")
        if api is None:
            token = environ.get("GITHUB_TOKEN")
            if token:
                api = GitHubApi(args.repo, token, sleep, api_base, upload_base)
            elif not args.dry_run:
                raise PublishError("GITHUB_TOKEN is not set")
        return publish(api, args.dir, args.dry_run)
    except PublishError as e:
        print("error: %s" % e, file=sys.stderr)
    except Exception as e:  # any other failure must still end cleanly with exit 1
        print("error: unexpected %s" % type(e).__name__, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
