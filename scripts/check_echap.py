#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The «Echap source» step of lists.yml and lists-dry-run.yml: what is published of Echap stalkerware-indicators
(CC-BY-4.0), as its card says (docs/legal/fuentes-de-datos.md, condition (c)).

It is found by the repository in its download URL, at any commit and however GitHub lets it be written, never by its name
(its credit may be removed on request, §4.3).
- No Echap source in data/sources.json: the manifest names none and has no list `stalkerware`. The rest is published.
- One, of kind `stalkerware` (any other kind, or two sources, is an error), that the build did not hold: it is the only
  source of the list `stalkerware`, under CC-BY-4.0, and is in no other list; the build's line for it says entries > 0;
  the build says how many of its files are in the malware hashes too (`stalkerware_in_hashes`); the release notes
  publish_lists.py would write carry CC_BY_SENTENCE; NOTICE names its page; and no value of a row that is left out is in
  the built list. This last check is a second reading of the download and of its filter (<id>.apps, <id>.packages), line
  by line and with the limits of korin's, but in another code: the rows of an excluded app or package, or with the package
  of a row of an excluded app, by file hash and by pair; the rows of an app whose name nobody has reviewed, unless a row of
  a reviewed one gives the same value; and the pairs of the rows signed with a public test certificate.
  Its download is the copy whose SHA-256 the card says.
- One that the build held (`held <id>`, never why): the manifest names it nowhere and says that the list `stalkerware` is
  withheld. The rest is published.

With `--publish true`, with the source or without it, it is an error that the legal notice or the privacy policy is a draft
(that word anywhere, in any case) or has not the same real date in both languages, or that the card has a date not filled in: nothing is published before
the texts that go with it. In a run that does not publish it is a warning.

Skipped rows of its CSV, and files that are in the malware hashes too, are only a warning, with their number: another
source may add one of those files any day. That number must be 0 only in the dry run done before the source comes in, and
whoever does it looks at it there. Prints ids, kinds and counts, never a value of a list, a package, a
certificate nor the name of an app. Exit 0 if every check passes, 1 otherwise. Standard library only.
"""
import argparse
import hashlib
import re
import struct
import sys
import urllib.parse
from pathlib import Path

# Run with `python3 -I`, which leaves the script's own folder off sys.path: put it back for the modules below.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_closing_change  # noqa: E402
import package_certificate  # noqa: E402
import publish_lists  # noqa: E402
import strict_json  # noqa: E402

# Without a commit nor a branch: samples.csv is downloaded from a fixed commit, which changes with each review.
PREFIX = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/"
# The same repository in any address: GitHub takes its name in any case, and gives its files from several hosts.
HOSTS = re.compile(r"(?:.+\.)?(?:github|githubusercontent)\.com")
REPOSITORY = re.compile(r"/assoechap/stalkerware-indicators(?:\.git)?(?:/|\Z)")
# The card, and where it says the SHA-256 of the copy of samples.csv that the project has reviewed.
CARD = Path(__file__).resolve().parent.parent / "docs" / "legal" / "fuentes-de-datos.md"
CARD_SHA256 = re.compile(r"\(SHA-256\s+(del\s+archivo|of\s+the\s+file):\s+`([0-9a-f]{64})`\)")
# What is published before the lists, each with its date in both languages; and a date not filled in, which is neither the
# form of a line (<AAAA-MM-DD>, `AAAA-MM-DD`) nor the text that the build dates («published on AAAA-MM-DD»).
TEXTS = ("aviso-legal.md", "privacidad.md")
DATED_LINES = (r"^\*Versión de (\d{4}-\d\d-\d\d)\. ", r"^\*Version of (\d{4}-\d\d-\d\d)\. ")
DRAFT = re.compile(r"\b(?:Borrador|Draft)\b|[AY]{4}-MM-DD", re.I)
GAP = re.compile(r"(?<![<`])(?<!\bon )AAAA-MM-DD(?![>`])")
PAGE = re.compile(r"https://github\.com/AssoEchap/stalkerware-indicators(?![A-Za-z0-9._-])")
KIND = "stalkerware"
# ` filtered=<k>` only follows an adblock or suricata-et source (Plan 5c Task 12), and ` not_reviewed=<k>` one of kind
# `stalkerware`, which always has it.
SOURCE_LINE = re.compile(r"source (\S+) entries=(\d+) skipped=(\d+)(?: filtered=\d+| not_reviewed=(\d+))?")
HELD_LINE = re.compile(r"held ([a-z0-9-]{1,32})")
IN_HASHES = re.compile(r"stalkerware_in_hashes (\d+)")
# The CSV reader of korin (korin-core's hashset.rs): what it takes for a space, its limits, and a field, quoted or not.
SPACES = "\t\n\x0b\x0c\r \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000"
MAX_LINE = 64 * 1024
MAX_FIELDS = 256
FIELD = re.compile(r'[%s]*+(?:"((?:[^"]|"")*)"[%s]*|([^",][^,]*)?)(?:,|\Z)' % (SPACES, SPACES))
BLANKS = re.compile(r"\A[%s]+|[%s]+\Z" % (SPACES, SPACES))


def is_echap_url(url):
    """Whether `url` is of a file of the Echap repository."""
    if not isinstance(url, str):
        return False
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        return False
    path = re.sub("/+", "/", urllib.parse.unquote(parts.path)).lower()
    return bool(HOSTS.fullmatch(host.rstrip(".")) and REPOSITORY.search(path))


def echap_sources(sources):
    return [s for s in sources if isinstance(s, dict) and is_echap_url(s.get("url"))]


def card_sha256(text):
    """The SHA-256 of the reviewed copy, which the card says once in Spanish and once in English; ValueError otherwise."""
    found = CARD_SHA256.findall(text)
    if [language.split()[0] for language, _ in found] != ["del", "of"] or found[0][1] != found[1][1]:
        raise ValueError("no one SHA-256 in the card")
    return found[0][1]


def has_id(s):
    return isinstance(s.get("id"), str) and s["id"] != ""


def source_lines(build_out, sid):
    """The `source <sid> entries=N skipped=M` lines of the build report, as match objects."""
    return [m for m in map(SOURCE_LINE.fullmatch, build_out.splitlines()) if m and m.group(1) == sid]


def data_lines(path):
    """The lines of a filter file, without blank ones and comments; ValueError if there is none."""
    lines = [x.strip() for x in Path(path).read_text(encoding="utf-8").splitlines()]
    lines = [x for x in lines if x and not x.startswith("#")]
    if not lines:
        raise ValueError("empty filter")
    return lines


def list_values(path):
    """The values of a KHS1 file, in hex; ValueError if it is not one."""
    data = Path(path).read_bytes()
    if len(data) < 12 or data[:4] != b"KHS1" or len(data) != 12 + 32 * struct.unpack("<I", data[8:12])[0]:
        raise ValueError("not a KHS1 file")
    return {data[i:i + 32].hex() for i in range(12, len(data), 32)}


def in_hashes(build_out):
    """How many files of the list `stalkerware` are in the malware hashes too, by the build report; None if it does not
    say it once."""
    lines = [x for x in build_out.splitlines() if x.split(" ")[0] == "stalkerware_in_hashes"]
    m = IN_HASHES.fullmatch(lines[0]) if len(lines) == 1 else None
    return int(m.group(1)) if m else None


def trim(text):
    return BLANKS.sub("", text)


def csv_fields(line):
    """The fields of a CSV line, trimmed; None if it is too long, has too many or a quote is not closed as it should."""
    if len(line.encode("utf-8")) > MAX_LINE:
        return None
    fields, at = [], 0
    while len(fields) < MAX_FIELDS:
        m = FIELD.match(line, at)
        if not m:
            return None
        quoted, plain = m.groups()
        fields.append(trim(plain or "" if quoted is None else quoted.replace('""', '"')))
        at = m.end()
        if not m.group(0).endswith(","):
            return fields
    return None


def name_hash(app):
    """What stands for an app's name in data/sources.json."""
    return hashlib.sha256(app.encode("utf-8")).hexdigest()


def csv_rows(text, columns):
    """The values of `columns` in each row that korin can read, in order; ValueError for a header it cannot. A quote never
    goes past its line, so one that is left open hides its own row and no other."""
    lines = [x[:-1] if x.endswith("\r") else x for x in text.split("\n")]
    lines = [x for x in lines if trim(x)]
    start = next((i for i, x in enumerate(lines) if not trim(x).startswith("#")), None)
    header = None if start is None else csv_fields(lines[start])
    if header is None or any(header.count(c) != 1 for c in columns):
        raise ValueError("a header that cannot be read")
    at = [header.index(c) for c in columns]
    for line in lines[start + 1:]:
        row = None if trim(line).startswith("#") else csv_fields(line)
        if row is not None and len(row) == len(header):
            yield [row[i] for i in at]


def left_out_values(source, downloads, certificates):
    """The values of the download of `source` that its list may not have. OSError or ValueError if they cannot be
    known."""
    downloads = Path(downloads)
    apps = {x.lower() for x in data_lines(downloads / (source["id"] + ".apps"))}
    by_hash, reviewed = set(source["exclude_apps"]["names_also"]), set(source["reviewed_names"])
    packages = set(data_lines(downloads / (source["id"] + ".packages")))
    public = {x.lower() for x in data_lines(certificates)}
    columns = (source["column"], source["pair_columns"]["package"], source["pair_columns"]["certificate"],
               source["exclude_apps"]["column"])
    # As korin reads it: a byte that is no text spoils its own row at most.
    text = (downloads / source["id"]).read_bytes().decode("utf-8-sig", "replace")
    rows = list(csv_rows(text, columns))

    def excluded(app):
        return app.lower() in apps or name_hash(app) in by_hash

    # Another row with the package of an excluded app is that app under another name.
    packages |= {package for _, package, _, app in rows if excluded(app) and package_certificate.is_package(package)}
    # The values that are out whatever other row has them, those of the reviewed names, and those of the others.
    out, used, unused = set(), set(), set()
    for sha256, package, certificate, app in rows:
        file, pair = sha256.lower(), package_certificate.value(package, certificate)
        if excluded(app) or package in packages:
            out |= {file, pair}
            continue
        if certificate.lower() in public:
            out.add(pair)
        (used if name_hash(app) in reviewed else unused).update((file, pair))
    return (out | unused - used) - {None}


def check_echap(sources, manifest, build_out, notes, notice, count_left_out, is_copy_of_card):
    """The errors (an empty list if none) for `sources` (the entries of data/sources.json), the parsed `manifest`, the
    text of the build report `build_out`, the release notes `notes` and the text of NOTICE. `count_left_out(source,
    item)` says how many values that must be left out are in the list `item` of the manifest, and `is_copy_of_card(source)`
    whether its download is the copy that the card says."""
    errors = []
    lists = [item for item in manifest["lists"] if isinstance(item, dict)]
    own = [item for item in lists if item.get("kind") == KIND]
    # (kind of the list, source) of every Echap source the manifest names.
    named = [(item.get("kind"), s) for item in lists for s in echap_sources(item.get("sources") or [])]
    echap = echap_sources(sources)
    if not echap:
        if named or own:
            errors.append("manifest: it names an Echap source or a list stalkerware, and data/sources.json has no Echap "
                          "source")
        return errors
    if not all(map(has_id, echap)):
        errors.append("data/sources.json: an Echap source without an id (found by its URL prefix)")
        return errors
    for s in echap:
        if s.get("kind") != KIND:
            errors.append("data/sources.json: the Echap source %s is of kind %s; Echap goes only in the list %s"
                          % (s["id"], s.get("kind"), KIND))
    if len(echap) != 1:
        errors.append("data/sources.json: expected at most one Echap source, got %d" % len(echap))
    if errors:
        return errors
    source = echap[0]
    sid = source["id"]
    if sid in (m.group(1) for m in map(HELD_LINE.fullmatch, build_out.splitlines()) if m):
        if named or own:
            errors.append("manifest: the Echap source %s was held by the build but the manifest names it" % sid)
        elif KIND not in (manifest.get("withheld") or []):
            errors.append("manifest: the Echap source %s was held by the build but the list %s is not said to be withheld"
                          % (sid, KIND))
        return errors
    if (len(own) != 1 or [k for k, _ in named] != [KIND] or len(own[0].get("sources") or []) != 1
            or named[0][1]["url"] != source["url"] or named[0][1].get("license") != publish_lists.CC_BY_LICENCE):
        errors.append("manifest: the Echap source %s must be the only source of the list %s, under %s, and be in no other "
                      "list" % (sid, KIND, publish_lists.CC_BY_LICENCE))
    else:
        try:
            left = count_left_out(source, own[0])
        except (OSError, ValueError, KeyError, TypeError) as e:
            errors.append("cannot check that the list %s has no excluded app (%s)" % (KIND, type(e).__name__))
        else:
            if left:
                errors.append("the list %s has excluded data: %d value(s)" % (KIND, left))
    try:
        same = is_copy_of_card(source)
    except (OSError, ValueError, KeyError, TypeError) as e:
        errors.append("cannot check that the download of %s is the copy that its card says (%s)" % (sid, type(e).__name__))
    else:
        if not same:
            errors.append("the download of %s is not the copy that its card says: another SHA-256" % sid)
    line = source_lines(build_out, sid)
    if len(line) != 1 or int(line[0].group(2)) == 0:
        errors.append("korin lists build: no entries from %s" % sid)
    elif line[0].group(4) is None:
        errors.append("korin lists build: it does not say how many rows of %s are of a name nobody has reviewed" % sid)
    if in_hashes(build_out) is None:
        errors.append("korin lists build: it does not say once how many files are in the malware hashes too "
                      "(stalkerware_in_hashes)")
    if publish_lists.CC_BY_SENTENCE not in notes:
        errors.append("the release notes lack CC_BY_SENTENCE although the Echap source is CC-BY-4.0")
    if not PAGE.search(notice):
        errors.append("NOTICE does not name the page of the Echap source")
    return errors


def echap_warnings(sources, build_out):
    """Warnings that never stop the build: CSV rows of the Echap source that korin skipped, and how many of its files are
    in the malware hashes too."""
    out = []
    for s in filter(has_id, echap_sources(sources)):
        line = source_lines(build_out, s["id"])
        if len(line) == 1 and int(line[0].group(3)) > 0:
            out.append("%s: %s CSV rows skipped (shape drift upstream?)" % (s["id"], line[0].group(3)))
        if len(line) == 1 and in_hashes(build_out):
            out.append("stalkerware_in_hashes: %d file(s) of the list are in the malware hashes too" % in_hashes(build_out))
    return out


def text_problems(folder, card):
    """Why the legal texts of `folder` and the `card` are not ready to be published, one line for each file."""
    def ready(file):
        text = (Path(folder) / file).read_text(encoding="utf-8")
        dates = [re.findall(line, text, re.M) for line in DATED_LINES]
        # The same dates as the change that closes a version: real, not to come, and none from before there was a text.
        good = check_closing_change.is_date_of_a_text(dates[0][0], check_closing_change.today_utc())
        return good and dates[0] == dates[1] and len(dates[0]) == 1 and not DRAFT.search(text)

    def whole(file):
        return not GAP.search(Path(file).read_text(encoding="utf-8"))

    out = []
    for file, check in [(f, ready) for f in TEXTS] + [(card, whole)]:
        try:
            good = check(file)
        except (OSError, ValueError, IndexError):
            good = False
        if not good:
            out.append("%s: a draft, or without its date; nothing is published" % Path(file).name)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--sources", required=True, help="data/sources.json")
    ap.add_argument("--manifest", required=True, help="the built manifest.json, beside its lists")
    ap.add_argument("--build-out", required=True, help="the output of korin lists build")
    ap.add_argument("--downloads", required=True, help="the folder fetch_sources.py wrote")
    ap.add_argument("--notice", required=True, help="the NOTICE of the release")
    ap.add_argument("--public-test-certificates", required=True, help="the file given to korin lists build")
    ap.add_argument("--card", default=str(CARD), help="the document with the card of the source")
    ap.add_argument("--texts", default=str(CARD.parent), help="the folder of the legal texts")
    ap.add_argument("--publish", required=True, choices=("true", "false"), help="whether this run publishes")
    args = ap.parse_args(argv)
    try:
        sources = strict_json.loads(Path(args.sources).read_bytes())["sources"]
        manifest = strict_json.load_manifest(Path(args.manifest).read_bytes())
        build_out = Path(args.build_out).read_text(encoding="utf-8")
        if not isinstance(sources, list) or not isinstance(manifest, dict) or not isinstance(manifest.get("lists"),
                                                                                              list):
            raise ValueError("unexpected shape")
    except (OSError, ValueError, KeyError, TypeError) as e:
        print("::error::cannot read the inputs (%s); no Echap data is published" % type(e).__name__)
        return 1
    errors = []
    try:
        notice = Path(args.notice).read_text(encoding="utf-8")
    except (OSError, ValueError):
        notice = ""
    try:
        notes = publish_lists.release_notes("o/r", manifest)
    except publish_lists.PublishError as e:
        errors.append("release notes: %s" % e)
        notes = ""

    def count_left_out(source, item):
        if not publish_lists.FILE_RE.match(item["file"]):
            raise ValueError("not a list file name")
        return len(left_out_values(source, args.downloads, args.public_test_certificates)
                   & list_values(Path(args.manifest).parent / item["file"]))

    def is_copy_of_card(source):
        want = card_sha256(Path(args.card).read_text(encoding="utf-8"))
        return hashlib.sha256((Path(args.downloads) / source["id"]).read_bytes()).hexdigest() == want

    for s in echap_sources(sources):
        for m in source_lines(build_out, s.get("id")):
            print(m.group(0))
    for w in echap_warnings(sources, build_out):
        print("::warning::" + w)
    errors += check_echap(sources, manifest, build_out, notes, notice, count_left_out, is_copy_of_card)
    texts = text_problems(args.texts, args.card)
    if args.publish == "true":
        errors += texts
    else:
        for t in texts:
            print("::warning::" + t)
    for e in errors:
        print("::error::" + e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
