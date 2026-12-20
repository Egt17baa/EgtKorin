#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Publish the built and signed lists to the `lists-current` GitHub release.

Input --dir holds manifest.json, manifest.sig, build.out (the build's per-source report, stamped with
the manifest's sha256 by plan_publish.py stamp, read by the next run for --previous-sources) and the list
files the manifest references; --notice (default: the repository's NOTICE) is attached as NOTICE.txt.
Before any write, --expect-live (the sha256 of the live manifest.json the build saw, or none) must still
match the release, or this run's own manifest must be live; otherwise «stale run» (decisions-7 §21).
Order: (1) create the release if missing (or refresh its notes), (2) upload new list files,
then NOTICE.txt if it changed, (3) replace build.out, then the signature, then the manifest, each
upload right after its delete, (4) delete list files referenced by neither the new manifest nor the
previous one given as --previous-manifest (the manifest korin verified in this run); without it, nothing
is deleted. Reads GITHUB_TOKEN from the environment; the token is never printed.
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

import plan_publish
import strict_json

TAG = "lists-current"
BUILD_OUT = plan_publish.BUILD_OUT
MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig"
NOTICE_ASSET = "NOTICE.txt"
DEFAULT_NOTICE = Path(__file__).resolve().parent.parent / "NOTICE"
API_BASE = "https://api.github.com"
UPLOAD_BASE = "https://uploads.github.com"
TIMEOUT = 120
ATTEMPTS = 3
USER_AGENT = "EgtKorin-lists"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
# <kind>-<16 hex>.kfl|.khs (docs/formats.md); also the only names step 4 may delete.
FILE_RE = re.compile(r"^(ads|trackers|phishing|malware|hashes)-[0-9a-f]{16}\.(kfl|khs)$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


CC_BY_SENTENCE = ("Lists are modified versions of the listed sources (normalised, deduplicated, filtered and "
                  "merged); see NOTICE.")
CC_BY_LICENCE = "CC-BY-4.0"


def manifest_licences(manifest):
    """The `license` of every lists[].sources[] entry of a parsed manifest (anything malformed adds nothing)."""
    found = set()
    lists = manifest.get("lists") if isinstance(manifest, dict) else None
    for item in lists if isinstance(lists, list) else ():
        sources = item.get("sources") if isinstance(item, dict) else None
        for source in sources if isinstance(sources, list) else ():
            licence = source.get("license") if isinstance(source, dict) else None
            if isinstance(licence, str):
                found.add(licence)
    return frozenset(found)


# The lawyer's note of 2026-12-20 (opinion docs/legal/dictamenes/2026-12-20-c02-ronda3.md, §6.4), literal: both
# paragraphs, ES and EN, each on one line. Not one character may change; test_publish_lists.py compares it with the
# opinion's text. It goes in the notes of every publication whose manifest has no malware list, and of no other.
MALWARE_WITHDRAWAL_NOTE = (
    "**Retirada de la lista `malware` (2026-12-20).** Esta publicación ya no incluye la lista de la "
    "categoría `malware`, que procedía solo de ShadowWhisperer BlockLists (Malware). Una medición del "
    "proyecto encontró en ella dominios de webs conocidas que el proyecto considera legítimas, y "
    "EgtKorin prioriza no marcar webs por error. La retirada no supone ninguna valoración de ningún "
    "dominio concreto. Se mantiene la lista de `phishing` (CERT Polska Warning List), en la que la "
    "misma medición no encontró webs legítimas. Mientras no haya una fuente medida para esa categoría, "
    "la app indica que no tiene lista de dominios de malware."
    "\n\n"
    "**Withdrawal of the `malware` list (2026-12-20).** This publication no longer includes the "
    "`malware` category list, which came only from ShadowWhisperer BlockLists (Malware). A measurement "
    "by the project found in it domains of well-known websites that the project considers legitimate, "
    "and EgtKorin gives priority to not flagging websites by mistake. The withdrawal is not an "
    "assessment of any particular domain. The `phishing` list (CERT Polska Warning List) remains; the "
    "same measurement found no legitimate websites in it. Until there is a measured source for that "
    "category, the app shows that it has no malware domain list."
)
# Its phishing sentence names CERT Polska alone: a manifest without malware whose phishing list is not exactly
# these sources (for example with et-open-phishing active) fails the publication until the text is adjusted and the
# lawyer has read it again (§6.4, the lawyer's note under it; decisions-7 §72).
WITHDRAWAL_PHISHING_URLS = frozenset({"https://hole.cert.pl/domains/v2/domains.txt"})


def manifest_list_sources(manifest):
    """{list id: [source url, ...]} of a parsed manifest (anything malformed adds nothing)."""
    found = {}
    lists = manifest.get("lists") if isinstance(manifest, dict) else None
    for item in lists if isinstance(lists, list) else ():
        lid = item.get("id") if isinstance(item, dict) else None
        if not isinstance(lid, str):
            continue
        sources = item.get("sources")
        found.setdefault(lid, []).extend(
            s.get("url") for s in (sources if isinstance(sources, list) else ()) if isinstance(s, dict))
    return found


def release_body(repo, licences=frozenset(), withdrawal=False):
    """Release notes: attribution pointers for people who download only the release assets.

    With a CC-BY-4.0 source among `licences` the notes also say that the lists are modified versions (CC-BY-4.0
    asks to indicate changes); with `withdrawal` they end with MALWARE_WITHDRAWAL_NOTE. Without either, the text is
    exactly the one this release has always had.
    """
    base = "https://github.com/%s/blob/main" % repo
    body = ("Signed EgtKorin lists (automatic). Not an app release.\n\n"
            "The lists derive from third-party sources, each under its own licence. "
            "Attribution and licence notices: %s/NOTICE (also attached here as %s). "
            "Source-by-source licence review: %s/docs/legal/fuentes-de-datos.md" % (base, NOTICE_ASSET, base))
    if CC_BY_LICENCE in licences:
        body += "\n\n" + CC_BY_SENTENCE
    if withdrawal:
        body += "\n\n" + MALWARE_WITHDRAWAL_NOTE
    return body


class PublishError(Exception):
    """Publishing failed. The message never holds the token or request headers."""


def release_notes(repo, manifest):
    """The release notes for a parsed manifest: release_body with its licences, and with the withdrawal note when
    the manifest has no malware list. PublishError if the note's phishing sentence would not match the manifest."""
    lists = manifest_list_sources(manifest)
    withdrawal = "malware" not in lists
    phishing = lists.get("phishing", [])
    exact = len(phishing) == len(WITHDRAWAL_PHISHING_URLS) and set(phishing) == WITHDRAWAL_PHISHING_URLS
    if withdrawal and not exact:
        raise PublishError("the malware withdrawal note names CERT Polska as the only phishing source, but the "
                           "phishing list of %s does not match it: adjust the note and have the lawyer read it "
                           "again; nothing published" % MANIFEST)
    return release_body(repo, manifest_licences(manifest), withdrawal)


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

    def create_release(self, tag, body):
        payload = {"tag_name": tag, "name": tag, "prerelease": True, "draft": False, "make_latest": "false",
                   "body": body}
        status, resp = self._request("POST", "%s/repos/%s/releases" % (self._api, self.repo),
                                     json.dumps(payload).encode(), "application/json")
        return self._json(status, resp, "create release")

    def update_release_body(self, release_id, body):
        self._request("PATCH", "%s/repos/%s/releases/%d" % (self._api, self.repo, release_id),
                      json.dumps({"body": body}).encode(), "application/json")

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


def release_state(names):
    """State of the published release, from its asset names (used by lists.yml).

    "complete": manifest.json and manifest.sig are both present (they must then verify).
    "first": neither is present and no list file either.
    "incomplete": anything else, i.e. what an interrupted publish leaves behind.
    """
    names = set(names)
    has_manifest, has_sig = MANIFEST in names, SIGNATURE in names
    if has_manifest and has_sig:
        return "complete"
    if not has_manifest and not has_sig and not any(FILE_RE.match(n) for n in names):
        return "first"
    return "incomplete"


def load_local(directory):
    """Validate --dir. Returns (manifest_bytes, sig_bytes, {name: bytes}, build_out_bytes). Raises PublishError.

    build.out must be the report of this very build: stamped with the manifest's sha256 and with valid `source`
    lines (plan_publish.check_sources), or nothing is published (the next run needs it for --previous-sources)."""
    d = Path(directory)
    try:
        manifest = (d / MANIFEST).read_bytes()
        sig = (d / SIGNATURE).read_bytes()
    except OSError:
        raise PublishError("--dir must hold readable %s and %s" % (MANIFEST, SIGNATURE))
    if len(sig) != 64:
        raise PublishError("%s must be exactly 64 bytes" % SIGNATURE)
    doc = read_manifest(manifest)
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
    try:
        build_out = (d / BUILD_OUT).read_bytes()
        text = build_out.decode("utf-8")
    except FileNotFoundError:
        build_out, text = None, None
    except (OSError, UnicodeDecodeError):
        raise PublishError("%s is unreadable or not UTF-8" % BUILD_OUT)
    if plan_publish.check_sources(text, manifest)[0] is None:
        raise PublishError("%s: %s" % (BUILD_OUT, plan_publish.check_sources(text, manifest)[1]))
    return manifest, sig, files, build_out


def read_manifest(raw):
    """A manifest's bytes as JSON, read as korin reads it (strict_json.load_manifest), or PublishError. The field
    rules are korin's (`korin manifest verify`); this is the JSON level only."""
    try:
        return strict_json.load_manifest(raw)
    except ValueError:
        raise PublishError("%s is not valid JSON" % MANIFEST)


KEPT_NO_PREVIOUS = "old list files kept: no previous manifest verified in this run"


def previous_files(path, warn):
    """File names of the previous manifest korin verified in this run (`--previous-manifest`: lists.yml passes
    the very bytes it verified, never a second download); None = unknown, and then nothing is deleted
    (decisions-7 §20)."""
    if path is None:
        return None
    try:
        names = _manifest_files(read_manifest(Path(path).read_bytes()))
    except (OSError, PublishError):
        names = None
    if names is None:
        warn("warning: previous manifest unreadable; no assets will be deleted")
    return names


def stale_files(asset_names, new_names, prev):
    """Step 4's deletion set: list files neither the new manifest nor the verified previous one names. With no
    verified previous manifest (prev None) it is empty; a file the new manifest names is never in it."""
    if prev is None:
        return []
    return sorted(n for n in set(asset_names) if FILE_RE.match(n) and n not in new_names and n not in prev)


def load_notice(path):
    try:
        data = Path(path).read_bytes()
    except OSError:
        raise PublishError("NOTICE file is missing or unreadable")
    if not data:
        raise PublishError("NOTICE file is empty")
    return data


EXPECT_RE = re.compile(r"^([0-9a-f]{64}|none)$")


def check_live(api, assets, expected, own_manifest):
    """decisions-7 §21: before any upload or delete, the release's live manifest.json (the uploaded assets of that
    name; bytes only, never parsed) must be the one this run's build saw (`expected`: its sha256, verified or
    not, or "none"), or this run's own new manifest (a cut publish being finished), or absent with "none"
    expected. Anything else is a stale run (a re-run after a newer publish would roll the release back and
    delete the files of the live manifest): PublishError, nothing uploaded, nothing deleted."""
    live = set()
    for a in assets:
        if a.get("name") == MANIFEST and a.get("state") == "uploaded":
            try:
                live.add(hashlib.sha256(api.download_asset(a["id"])).hexdigest())
            except (PublishError, KeyError):
                raise PublishError("cannot read the live %s; nothing uploaded or deleted" % MANIFEST)
    own = hashlib.sha256(own_manifest).hexdigest()
    if not live:
        ok = expected == "none"
    else:
        ok = len(live) == 1 and live <= {expected, own}
    if not ok:
        raise PublishError("stale run: the release's live %s is not the one this run's build saw (expected %s); "
                           "nothing uploaded or deleted" % (MANIFEST, expected))


def publish(api, directory, dry_run, repo, notice_path=DEFAULT_NOTICE, out=print, previous=None,
            expect_live=None):
    manifest, sig, files, build_out = load_local(directory)
    notice = load_notice(notice_path)
    body = release_notes(repo, read_manifest(manifest))
    new_names = set(files)
    verb = "would " if dry_run else ""
    if api is not None and (expect_live is None or not EXPECT_RE.match(expect_live)):
        raise PublishError("--expect-live must be the sha256 of the live manifest.json the build saw, or none")
    release = api.get_release_by_tag(TAG) if api else None
    if api is not None:  # no API: a dry run without a token, which reads and writes nothing
        live_assets = api.list_assets(release.get("id")) if release and release.get("id") is not None else []
        check_live(api, live_assets, expect_live, manifest)
    if release is None:
        out("%screate release %s (prerelease)" % (verb, TAG))
        if dry_run:
            release = {"id": None}
        else:
            release = api.create_release(TAG, body)
    elif release.get("body") != body:
        out("%supdate release notes" % verb)
        if not dry_run:
            api.update_release_body(release.get("id"), body)
    rid = release.get("id")
    assets = api.list_assets(rid) if api and rid is not None else []
    by_name = {}
    for a in assets:
        by_name.setdefault(a["name"], []).append(a)
    prev = previous_files(previous, lambda m: print(m, file=sys.stderr))

    def intact(a, data):
        """An uploaded asset of the right size whose bytes hash to `data`'s sha256 (audit M2: never name and size
        alone). An uploaded asset of the right size that cannot be downloaded fails the run (rereview-trk-2 m-2):
        the live manifest may name it, so it is never deleted on a transient error."""
        if a.get("state") != "uploaded" or a.get("size") != len(data):
            return False
        try:
            return hashlib.sha256(api.download_asset(a["id"])).digest() == hashlib.sha256(data).digest()
        except PublishError:
            raise PublishError("%s: cannot check the published asset; nothing of it deleted" % a.get("name"))

    def upload(name, data):
        out("%supload %s" % (verb, name))
        if dry_run:
            return
        try:
            api.upload_asset(rid, name, data)
        except ApiError as e:
            # A retried upload whose first attempt really landed answers 422 already_exists.
            if e.status != 422 or not any(intact(a, data) for a in api.list_assets(rid) if a["name"] == name):
                raise

    def delete(name):
        for a in by_name.get(name, []):
            out("%sdelete %s" % (verb, name))
            if not dry_run:
                api.delete_asset(a["id"])

    for name in sorted(new_names):  # step 2: list files carry their hash, never overwritten
        if any(intact(a, files[name]) for a in by_name.get(name, [])):
            out("keep %s (already published)" % name)
        else:
            delete(name)  # a partial or wrong-size leftover with the same name
            upload(name, files[name])
    # NOTICE.txt: replaced only when its bytes differ (attribution for release-only downloaders).
    old_notice = by_name.get(NOTICE_ASSET, [])
    if len(old_notice) == 1 and intact(old_notice[0], notice):
        out("keep %s (unchanged)" % NOTICE_ASSET)
    else:
        delete(NOTICE_ASSET)
        upload(NOTICE_ASSET, notice)
    # Step 3, signature first. Each upload follows its delete with no other call in between, so
    # the window in which an interruption leaves the release without a matching pair stays as
    # short as possible; lists.yml refuses to publish from such a state unless run by hand
    # with bootstrap (scripts/plan_publish.py).
    # build.out first: it carries the new manifest's sha256, so an interruption anywhere in this step leaves a
    # build.out the next run refuses (state "nosources") instead of counts of one build beside another's manifest.
    for name, data in ((BUILD_OUT, build_out), (SIGNATURE, sig), (MANIFEST, manifest)):
        delete(name)
        upload(name, data)
    # Step 4: only list files neither manifest references; anything else is left alone.
    for name in stale_files(by_name, new_names, prev):
        delete(name)
    if prev is None:
        out(KEPT_NO_PREVIOUS)
    return 0


def main(argv=None, sleep=time.sleep, environ=None, api=None, api_base=API_BASE, upload_base=UPLOAD_BASE):
    environ = os.environ if environ is None else environ
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--notice", default=str(DEFAULT_NOTICE), help="attached as NOTICE.txt (default: repo NOTICE)")
    ap.add_argument("--expect-live", help="sha256 of the live manifest.json this run's build saw, verified or "
                    "not, or none (decisions-7 §21); required with an API")
    ap.add_argument("--previous-manifest",
                    help="the previous manifest.json korin verified in this run (the same bytes); "
                    "without it no old list file is deleted")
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
        return publish(api, args.dir, args.dry_run, args.repo, notice_path=args.notice, previous=args.previous_manifest,
                       expect_live=args.expect_live)
    except PublishError as e:
        print("error: %s" % e, file=sys.stderr)
    except Exception as e:  # any other failure must still end cleanly with exit 1
        print("error: unexpected %s" % type(e).__name__, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
