#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Sanity checks for data/sources.json, the own lists and never-block.txt."""
import datetime
import json
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_echap  # noqa: E402
import fetch_sources  # noqa: E402
import strict_json as _strict_json  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
LEGAL = ROOT / "docs" / "legal" / "fuentes-de-datos.md"
FIELDS = {"id", "kind", "format", "url", "archive", "auth", "max_bytes", "name", "license", "legal"}
OPTIONAL = {"members", "exclude", "column", "max_skipped_ratio", "min_entries", "attribution_url",
            "confidence", "copies", "c02b_basis", "max_entry_age_days",
            "growth_alarm", "fp_alarm", "exclude_apps", "pair_columns", "reviewed_names"}
GITHUB_HOSTS = {"github.com", "raw.githubusercontent.com"}
PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
MAX_SKIPPED_CAP = 0.95  # korin-cli build.rs SOURCE_MAX_SKIPPED_RATIO_CAP
DEFAULT_MAX_SKIPPED = 0.5  # korin lists build --max-skipped-ratio default
# korin-cli build.rs: the list kinds a source may publish (Task 11 added the caution kinds and psl).
KINDS = {"ads", "trackers", "phishing", "malware", "hashes", "shorteners", "hosting", "psl", "stalkerware"}
HASH_FORMATS = {"hashes", "hashes-csv", "hashes-text"}
# The domain formats a source can be subtracted in (kind "exclude", a name in `exclude`); echap-websites and
# suricata-et (Plan 5c Task 12) are domain formats that are never subtracted.
SUBTRACTED_FORMATS = {"hosts", "domains", "adblock"}
DOMAIN_FORMATS = SUBTRACTED_FORMATS | {"echap-websites", "suricata-et"}
FORMATS = DOMAIN_FORMATS | HASH_FORMATS | {"psl", "crux-csv"}
# Rule 5's list (Plan 5c Task FP-2 Step 6; fuentes-de-datos.md §10.2): kind "popularity" <-> format "crux-csv", one
# source at most, never a list kind (never built, published, attributed in a manifest nor sent to a phone).
POPULARITY_KIND = "popularity"
POPULARITY_SOURCES = {"crux-top-1m"}
APPROVED = {
    "eset-malware-ioc",
    "shadowwhisperer-ads", "anudeep-adservers", "shadowwhisperer-tracking",
    "perflyst-android-tracking", "perflyst-session-replay", "cert-polska",
    # Plan 4 (docs/legal/fuentes-de-datos.md §7)
    "talos-iocs", "adguard-cname-trackers",
    # Its own list, never `hashes` (condition (c) of its card).
    "echap-stalkerware-hashes",
    # Plan 5c Task FP-1 (from Task 15): the PSL of the false-positive control and of the checker.
    "publicsuffix-list",
    # Plan 5c Task FP-2 Step 6 (second opinion of 2026-12-20 §2.4; owner's Q1 «Sí»): rule 5's popularity list.
    "crux-top-1m",
    # Plan 5c Task 15: the caution sources of the link checker (fuentes-de-datos.md §11; §10.5, §10.9).
    "shadowwhisperer-urlshortener", "shadowwhisperer-dynamic", "shadowwhisperer-free", "peterdavehello-shorteners",
    # Plan 5c Task 17 (§11; amendment 70, D2: the five AdGuard server sections only).
    "easylist", "easyprivacy", "adguard-base-adservers", "adguard-mobile-adservers", "adguard-spanish-adservers",
    "adguard-tracking-servers", "adguard-mobile-tracking", "notrack-trackers",
}
# Plan 5c Task 15: the sources of the link checker's caution kinds and of its public suffix list, by kind. Nothing
# else is in these kinds (a danger source is never a caution one, and the reverse).
CHECKER_SOURCES = {
    "shorteners": {"shadowwhisperer-urlshortener", "peterdavehello-shorteners"},
    "hosting": {"shadowwhisperer-dynamic", "shadowwhisperer-free"},
    "psl": {"publicsuffix-list"},
}
# Measured on 2026-12-20 with `korin lists build` over the real downloads (Task 15 Step 2; totals only): the
# `source <id> entries=<n> skipped=0` lines. growth_alarm: own group, max_entries = 2 × measured, max_growth 0.5
# (FP-3's rule for group (c), the rule used for the other sources); min_entries =
# half of the measured entries rounded down to a hundred (the rule for talos-iocs).
CHECKER_MEASURED = {
    "shadowwhisperer-urlshortener": 5988, "peterdavehello-shorteners": 1455,
    "shadowwhisperer-dynamic": 1463, "shadowwhisperer-free": 1875,
}
# Sources out of V1 (Plan 5c Task FP-R): no entry in data/sources.json, no attribution
# in NOTICE or README.md. Task 15 adds the three adguard-*-firstparty ids.
OUT_OF_V1_SOURCES = {
    "netapi-compromised", "scamsniffer-domains",
    "shadowwhisperer-malware", "shadowwhisperer-scam", "infinitytec-scams", "durablenapkin-scam", "nocoin",
    "ublock-badware",
    # Amendment 70, D2: the three AdGuard first-party sections (Plan 5c Task 15).
    "adguard-base-adservers-firstparty", "adguard-spanish-adservers-firstparty",
    "adguard-tracking-servers-firstparty",
    # Plan 5c Task 17: they keep their card; not measured in the V1 / not in the V1.
    "jcoscia-evasive-ads", "perflyst-smarttv",
    # Not in the V1; each keeps its card.
    "zscaler-iocs", "et-open-phishing",
}
# Plan 5c Task 17: the ads and trackers sources of §11: id -> (kind, format, manifest name, licence, attribution_url,
# valid entries the build counted on 2026-12-20, or None for the AdGuard sections, whose cap is the group's).
TASK17_SOURCES = {
    "easylist": ("ads", "adblock", "EasyList", "GPL-3.0-or-later", "https://easylist.to/", 49623),
    "easyprivacy": ("trackers", "adblock", "EasyPrivacy", "GPL-3.0-or-later", "https://easylist.to/", 43700),
    "adguard-base-adservers": ("ads", "adblock", "AdGuard Filters (Base, adservers)", "GPL-3.0-only", None, None),
    "adguard-mobile-adservers": ("ads", "adblock", "AdGuard Filters (Mobile, adservers)", "GPL-3.0-only", None, None),
    "adguard-spanish-adservers": ("ads", "adblock", "AdGuard Filters (Spanish/Portuguese, adservers)", "GPL-3.0-only",
                                  None, None),
    "adguard-tracking-servers": ("trackers", "adblock", "AdGuard Filters (Tracking Protection, tracking servers)",
                                 "GPL-3.0-only", None, None),
    "adguard-mobile-tracking": ("trackers", "adblock", "AdGuard Filters (Tracking Protection, mobile)", "GPL-3.0-only",
                                None, None),
    "notrack-trackers": ("trackers", "domains", "NoTrack Tracker Blocklist (QuidsUp)", "GPL-3.0-only",
                         "https://gitlab.com/quidsup/notrack-blocklists", 15209),
}
# Amendment 70, D2: the five AdGuard server sections and their kinds.
ADGUARD_SERVER_SECTIONS = {
    "adguard-base-adservers": "ads", "adguard-mobile-adservers": "ads", "adguard-spanish-adservers": "ads",
    "adguard-tracking-servers": "trackers", "adguard-mobile-tracking": "trackers",
}
# The project's cap: (valid entries, skipped lines, filtered rules) of each section as `korin lists
# build` counts them (`source <id> entries=<n> skipped=<m> filtered=<k>`; only a malformed line is
# skipped), 2026-12-20; and the group's max_entries the project set, 2 × their sum.
ADGUARD_SECTION_COUNTS = {
    "adguard-base-adservers": (708, 0, 619), "adguard-mobile-adservers": (893, 0, 87),
    "adguard-spanish-adservers": (50, 0, 91), "adguard-tracking-servers": (1547, 0, 2798),
    "adguard-mobile-tracking": (1126, 0, 211),
}
ADGUARD_MAX_ENTRIES = 8648
# Sources that list servers or websites of monitoring apps: never in a danger kind (fuentes-de-datos.md §10.3).
MONITORING_SOURCES = {"echap-stalkerware-domains", "echap-stalkerware-websites"}
DANGER_KINDS = {"phishing", "malware"}
# What NOTICE and README.md must no longer attribute (amendment 70, lawyer's literal, M-6/I-1/I-3): the out-of-V1
# sources, with their copyrights in the list of the MIT notice.
OUT_OF_V1_ATTRIBUTIONS = (
    "ShadowWhisperer BlockLists: Ads, Tracking, Scam", "BlockLists (Malware)", "BlockLists (Scam)",
    "durablenapkin", "Copyright (c) 2019 durablenapkin",
    "infinitytec", "Copyright (c) 2025 infinitytec",
    "Snota418", "Copyright (c) 2022 Snota418",
    "NoCoin", "adblock-nocoin-list", "Copyright (c) 2017 Hosh",
    "uBlock", "uAssets",
    # Plan 5c Task 17: not in the V1.
    "evasive-ads-blocklist", "jcoscia", "SmartTV",
    # Not in the V1.
    "Zscaler", "ThreatLabz", "threatlabz/iocs", "Copyright (c) 2022 Zscaler ThreatLabz",
    "Emerging Threats", "emerging-phishing.rules", "Copyright (c) 2003-2026, Emerging Threats", "Proofpoint",
)
# NOTICE attributes only the sources of data/sources.json. Each id -> the text that is its attribution
# in NOTICE (several ids may share one line); every data bullet of NOTICE holds the text of at least one id, but for
# the project's own lists and the engine's Unicode file, which are not sources of the channel.
NOTICE_SOURCE_ATTRIBUTIONS = {
    "shadowwhisperer-ads": "ShadowWhisperer BlockLists: Ads, Tracking (Unlicense",
    "shadowwhisperer-tracking": "ShadowWhisperer BlockLists: Ads, Tracking (Unlicense",
    "anudeep-adservers": "Anudeep's Blacklist, adservers.txt (MIT)",
    "perflyst-android-tracking": "Perflyst PiHoleBlocklist: android-tracking.txt",
    "perflyst-session-replay": "android-tracking.txt, SessionReplay.txt (MIT)",
    "adguard-cname-trackers": "AdGuard CNAME disguised trackers list",
    "echap-stalkerware-hashes": "Stalkerware Indicators of Compromise, by Echap",
    "easylist": "EasyList and EasyPrivacy, by The EasyList authors",
    "easyprivacy": "EasyList and EasyPrivacy, by The EasyList authors",
    "adguard-base-adservers": "AdGuard Filters (ad server and tracking server sections)",
    "adguard-mobile-adservers": "AdGuard Filters (ad server and tracking server sections)",
    "adguard-spanish-adservers": "AdGuard Filters (ad server and tracking server sections)",
    "adguard-tracking-servers": "AdGuard Filters (ad server and tracking server sections)",
    "adguard-mobile-tracking": "AdGuard Filters (ad server and tracking server sections)",
    "notrack-trackers": "NoTrack Tracker Blocklist, by QuidsUp",
    "cert-polska": "CERT Polska Warning List (NASK-PIB)",
    "eset-malware-ioc": "ESET malware-ioc (BSD-2-Clause)",
    "talos-iocs": "Cisco Talos IOCs, SHA-256 hashes",
    "shadowwhisperer-urlshortener": "ShadowWhisperer BlockLists: UrlShortener, Dynamic, Free (Unlicense",
    "shadowwhisperer-dynamic": "ShadowWhisperer BlockLists: UrlShortener, Dynamic, Free (Unlicense",
    "shadowwhisperer-free": "ShadowWhisperer BlockLists: UrlShortener, Dynamic, Free (Unlicense",
    "peterdavehello-shorteners": "URL Shorteners, by Peter Dave Hello",
    "publicsuffix-list": "Public Suffix List, Mozilla Foundation and contributors",
    "crux-top-1m": "Chrome UX Report (CrUX) by Google",
}
# The data bullets of NOTICE that are no source of data/sources.json.
NOTICE_NON_SOURCE_DATA = ("EgtKorin own lists (data/lists/ads.txt, data/lists/trackers.txt)",
                          "Unicode confusables.txt (Unicode Technical Standard #39)")
# The copyright each MIT source of data/sources.json keeps in NOTICE's MIT notice.
MIT_COPYRIGHTS = {
    "anudeep-adservers": "Copyright (c) 2018 Anudeep ND",
    "perflyst-android-tracking": "Copyright (c) 2018 Perflyst",
    "perflyst-session-replay": "Copyright (c) 2018 Perflyst",
    "adguard-cname-trackers": "Copyright 2021 Adguard Software Ltd",
}
MIT_NOTICE_HEAD = "MIT permission notice, applicable to the MIT-licensed"
# Every CI check identifies Echap by this URL prefix, never by its name (credit removal).
ECHAP_PREFIX = check_echap.PREFIX
ECHAP_REPO = "https://github.com/AssoEchap/stalkerware-indicators"
# The NOTICE block of the Echap card (counsel's literal), one string. NOTICE has it only while Echap is a source.
ECHAP_NOTICE = (
    "- Stalkerware Indicators of Compromise, by Echap (maintained by Julien Voisin and Tek) -\n"
    "  https://github.com/AssoEchap/stalkerware-indicators - file samples.csv (columns SHA256,\n"
    "  Package Name and Certificate; column App and file watchware.yaml used only to exclude apps) -\n"
    "  licensed under CC BY 4.0\n"
    "  (https://creativecommons.org/licenses/by/4.0/). Provided \"as is\", without warranties; see\n"
    "  the licence, section 5. The source states: \"there is no guarantee that it is accurate\".\n"
    "  Modified by EgtKorin: entries normalised, deduplicated and filtered; each package name and\n"
    "  certificate pair converted to a SHA-256 value; compiled to the EgtKorin binary list format as\n"
    "  a separate list. No cooperation, partnership or endorsement by Echap is implied.\n"
)
# The line of README.md for it, under the same rule.
README_ECHAP = "Echap stalkerware-indicators (CC BY 4.0), modificada; ver `NOTICE`"
# Downloaded only to be subtracted (kind "exclude"); never published nor in NOTICE. Empty since FP-R: norwegianlist
# left with durablenapkin-scam, the one source it was subtracted from (amendment 70, M-6).
EXCLUDE_ONLY = set()
DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


def skip_bound_error(s):
    """None if a source's optional skip bound is valid, else the reason."""
    ratio, floor = s.get("max_skipped_ratio"), s.get("min_entries")
    if "min_entries" in s and (type(floor) is not int or floor < 1):
        return "min_entries must be a positive integer"
    if "max_skipped_ratio" in s:
        if type(ratio) not in (int, float) or not 0 <= ratio <= MAX_SKIPPED_CAP:
            return "max_skipped_ratio must be a number from 0 to %s" % MAX_SKIPPED_CAP
        if ratio > DEFAULT_MAX_SKIPPED and floor is None:
            return "a max_skipped_ratio above %s needs min_entries" % DEFAULT_MAX_SKIPPED
    return None


def attribution_url_error(s):
    """None if a source names its attribution page as Plan 5c Task 13 asks, else the reason: `attribution_url` is an
    https URL, and it is required when the download host is not GitHub (check_notice_covers.py never derives a page
    for another host, docs/legal/fuentes-de-datos.md §11, common element (3))."""
    import urllib.parse
    host = urllib.parse.urlsplit(s.get("url", "")).hostname
    if "attribution_url" not in s:
        return None if host in GITHUB_HOSTS else "a source downloaded from %s needs attribution_url" % host
    a = s["attribution_url"]
    if not isinstance(a, str) or not a.startswith("https://") or len(a) <= 8 or any(c.isspace() for c in a):
        return "attribution_url must be an https URL"
    return None


def source_rule_error(s):
    """None if a source's licence and kind follow the table of §5 (publish_lists.output_licence): a licence the
    pipeline knows (never CC BY-SA 3.0 or earlier, NC or ND), MPL-2.0 only in `psl`, and a `psl` source only from
    publicsuffix.org."""
    import publish_lists
    if s.get("kind") == "psl" and s.get("url") != PSL_URL:
        return "a psl source is downloaded only from %s" % PSL_URL
    try:
        publish_lists.output_licence({s.get("license")}, s.get("kind"))
    except ValueError as e:
        return str(e)
    return None


def sources_shape_error(sources):
    """None if the kinds and formats of `sources` follow korin-cli build.rs, else the first rule broken: a known kind
    (or "exclude") and format; kind "psl" <-> format "psl"; kinds "hashes" and "stalkerware" <-> a hash format (the
    second, "hashes-csv" with `pair_columns` and `exclude_apps`, and nobody else `pair_columns`); `exclude` only on a
    domain source, naming only hosts, domains or adblock sources; kind "exclude" only in those; at most one psl
    source."""
    formats = {o.get("id"): o.get("format") for o in sources}
    for s in sources:
        sid, kind, fmt = s.get("id"), s.get("kind"), s.get("format")
        if kind not in KINDS | {"exclude", POPULARITY_KIND} or fmt not in FORMATS:
            return "source %s: unknown kind or format" % sid
        if (kind == "psl") != (fmt == "psl"):
            return "source %s: kind \"psl\" requires format \"psl\" and vice versa" % sid
        if (kind == POPULARITY_KIND) != (fmt == "crux-csv"):
            return "source %s: kind \"popularity\" requires format \"crux-csv\" and vice versa" % sid
        if (kind in ("hashes", "stalkerware")) != (fmt in HASH_FORMATS):
            return "source %s: kind \"hashes\" requires a hash format and vice versa" % sid
        if (kind == "stalkerware") != ("pair_columns" in s) or kind == "stalkerware" and not (
                fmt == "hashes-csv" and "exclude_apps" in s):
            return "source %s: kind \"stalkerware\" needs hashes-csv, pair_columns and exclude_apps" % sid
        if kind == "exclude" and fmt not in SUBTRACTED_FORMATS:
            return "source %s: kind \"exclude\" needs format hosts, domains or adblock" % sid
        if s.get("exclude") and fmt not in DOMAIN_FORMATS:
            return "source %s: exclude only applies to domain sources" % sid
        for ex in s.get("exclude") or []:
            if ex not in formats:
                return "source %s: exclude names unknown source %s" % (sid, ex)
            if formats[ex] not in SUBTRACTED_FORMATS:
                return "source %s: exclude names a source that is not hosts, domains or adblock" % sid
    if sum(s.get("kind") == "psl" for s in sources) > 1:
        return "only one source may have kind \"psl\""
    if sum(s.get("kind") == POPULARITY_KIND for s in sources) > 1:
        return "only one source may have kind \"popularity\""
    return None


def domains(path):
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if line:
            out.append((n, line))
    return out


def legal_tables():
    """Rows of the approved-sources table (section 5) and the names of table 2, by id."""
    rows, names = {}, {}
    for line in LEGAL.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        m = re.match(r"^`([a-z0-9-]+)`$", cells[0]) if len(cells) == 7 else None
        if m:
            archive = re.match(r"^(null|zip)(?: \(`members: \"(.*)\"`\))?$", cells[3])
            if archive is None:  # table header
                continue
            fmt = re.match(r"^([a-z-]+)(?: \(`column: \"(.*)\"`\))?$", cells[2])
            rows[m.group(1)] = {
                "kind": cells[1], "format": fmt.group(1), "column": fmt.group(2),
                "archive": None if archive.group(1) == "null" else "zip",
                "members": archive.group(2), "license": cells[5],
                "url": cells[6].strip("`"),
            }
        m = re.match(r"^\[`([a-z0-9-]+)`\]\(#", cells[0]) if len(cells) >= 8 else None
        if m:
            names[m.group(1)] = cells[1]
    return rows, names


def legal_section(heading_prefix):
    """The text of the `## ` or `### ` section of fuentes-de-datos.md whose heading starts with `heading_prefix`."""
    text = LEGAL.read_text(encoding="utf-8")
    level = heading_prefix.split(" ", 1)[0]
    start = text.index("\n" + heading_prefix) + 1
    end = re.compile(r"^#{1,%d} " % len(level), re.M).search(text, start + len(heading_prefix))
    return text[start:end.start() if end else len(text)]


def flat(text):
    """Text with every run of whitespace (line breaks and list indentation included) as one space."""
    return re.sub(r"\s+", " ", text)


def legal_anchors():
    anchors = set()
    for line in LEGAL.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^#{1,6}\s+(.*?)\s*$", line)
        if m:
            anchors.add(re.sub(r"[^a-z0-9 _-]", "", m.group(1).lower()).replace(" ", "-"))
    return anchors


TRACKER_CATEGORIES = {"ads", "analytics", "crash", "marketing"}


def strict_json(raw):
    """`raw` (bytes) read as the engine reads JSON (scripts/strict_json.py): UTF-8 without BOM, no duplicate key, no
    NaN or Infinity, no number out of a double's range, no lone surrogate. ValueError otherwise."""
    return _strict_json.loads(raw)


def _int(value):
    return type(value) is int  # not bool, not float


def check_trackers_format(doc):
    """The rules of trackers.json (docs/formats.md, «trackers.json»), exactly as TrackerDb::from_json applies them.
    ValueError on the first one broken. Data-quality checks of the repository's own file are not here."""
    if not isinstance(doc, dict) or set(doc) != {"format", "license", "trackers"}:
        raise ValueError("root: an object with exactly format, license, trackers")
    if not _int(doc["format"]) or doc["format"] != 1:
        raise ValueError("format: the integer 1")
    if doc["license"] != "Apache-2.0":
        raise ValueError("license: exactly Apache-2.0")
    trackers = doc["trackers"]
    if not isinstance(trackers, list) or len(trackers) > 256:
        raise ValueError("trackers: an array of at most 256")
    ids = set()
    for t in trackers:
        if not isinstance(t, dict) or set(t) != {"id", "name", "category", "prefixes"}:
            raise ValueError("tracker: an object with exactly id, name, category, prefixes")
        tid, name, category, prefixes = t["id"], t["name"], t["category"], t["prefixes"]
        if not isinstance(tid, str) or not re.fullmatch(r"[a-z0-9-]{1,64}", tid) or tid in ids:
            raise ValueError("id: [a-z0-9-]{1,64}, unique")
        ids.add(tid)
        if not isinstance(name, str) or not name:
            raise ValueError("%s: name" % tid)
        if not isinstance(category, str) or category not in TRACKER_CATEGORIES:
            raise ValueError("%s: category" % tid)
        if not isinstance(prefixes, list) or not prefixes:
            raise ValueError("%s: prefixes" % tid)
        for p in prefixes:
            if (not isinstance(p, str) or not p.isascii() or len(p) < 3 or not p.startswith("L")
                    or not p.endswith("/")):
                raise ValueError("%s: prefix %r" % (tid, p))


def read_trackers(raw):
    """A trackers.json document from its bytes, or ValueError (strict_json, then check_trackers_format)."""
    doc = strict_json(raw)
    check_trackers_format(doc)
    return doc


class SourcesJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = strict_json((ROOT / "data" / "sources.json").read_bytes())

    def test_top_level(self):
        self.assertEqual(set(self.doc), {"version", "sources"})
        self.assertEqual(self.doc["version"], 1)
        self.assertIsInstance(self.doc["sources"], list)

    def test_each_source(self):
        anchors = legal_anchors()
        for s in self.doc["sources"]:
            sid = s.get("id")
            self.assertTrue(FIELDS <= set(s) <= FIELDS | OPTIONAL, sid)
            if "members" in s:
                self.assertEqual(s["archive"], "zip", sid)
                self.assertTrue(isinstance(s["members"], str) and s["members"], sid)
            self.assertRegex(sid, r"^[a-z0-9-]{1,32}$")
            if sid in EXCLUDE_ONLY:
                self.assertEqual(s["kind"], "exclude", sid)
                self.assertNotIn(s["format"], HASH_FORMATS, sid)
            elif sid in POPULARITY_SOURCES:
                self.assertEqual((s["kind"], s["format"]), (POPULARITY_KIND, "crux-csv"), sid)
            else:
                self.assertIn(s["kind"], KINDS, sid)
            self.assertIn(s["format"], FORMATS, sid)
            # kinds "hashes" and "stalkerware" <-> a hash format; `column` exactly with "hashes-csv" (Task 7c, N4/N5).
            self.assertEqual(s["kind"] in ("hashes", "stalkerware"), s["format"] in HASH_FORMATS, sid)
            self.assertEqual("column" in s, s["format"] == "hashes-csv", sid)
            if "column" in s:
                c = s["column"]
                self.assertTrue(isinstance(c, str) and 0 < len(c.encode("utf-8")) <= 64, sid)
                self.assertFalse(any(ord(ch) < 32 or 0x7f <= ord(ch) <= 0x9f for ch in c), sid)
            self.assertTrue(s["url"].startswith("https://") and len(s["url"]) > 8, sid)
            self.assertIn(s["archive"], (None, "zip"), sid)
            self.assertIsNone(s["auth"], sid)
            self.assertIs(type(s["max_bytes"]), int, sid)
            self.assertGreater(s["max_bytes"], 0, sid)
            for k in ("name", "license"):
                self.assertTrue(isinstance(s[k], str) and s[k], f"{sid}.{k}")
            prefix = "docs/legal/fuentes-de-datos.md#"
            self.assertTrue(s["legal"].startswith(prefix), sid)
            self.assertIn(s["legal"][len(prefix):], anchors, sid)

    def test_attribution_url_and_licence_rules(self):
        for s in self.doc["sources"]:
            self.assertIsNone(attribution_url_error(s), s["id"])
            self.assertIsNone(source_rule_error(s), s["id"])
        cert = next(s for s in self.doc["sources"] if s["id"] == "cert-polska")
        self.assertEqual(cert["attribution_url"], "https://cert.pl/en/warning-list/")

    def test_non_github_source_without_attribution_url_fails(self):
        base = {"id": "x", "kind": "psl", "license": "MPL-2.0", "url": PSL_URL}
        self.assertIsNotNone(attribution_url_error(base))
        self.assertIsNone(attribution_url_error(dict(base, attribution_url="https://publicsuffix.org/")))
        for bad in ("http://publicsuffix.org/", "", None, "https://", "https://x y/"):
            self.assertIsNotNone(attribution_url_error(dict(base, attribution_url=bad)), bad)
        for url in ("https://raw.githubusercontent.com/o/r/main/x", "https://github.com/o/r/archive/x.zip"):
            self.assertIsNone(attribution_url_error({"url": url}), url)
        for url in ("https://easylist.to/easylist/easylist.txt", "https://gitlab.com/o/r/-/raw/x",
                    "https://codeberg.org/o/r/raw/x", "https://raw.githubusercontent.com.evil.example/o/r/x"):
            self.assertIsNotNone(attribution_url_error({"url": url}), url)

    def test_cc_by_sa_3_is_rejected(self):
        for lic in ("CC-BY-SA-3.0", "CC-BY-SA-2.5", "CC-BY-SA-2.0", "CC-BY-3.0"):
            self.assertIsNotNone(source_rule_error({"kind": "ads", "license": lic, "url": "https://github.com/o/r"}),
                                 lic)
        self.assertIsNone(source_rule_error({"kind": "ads", "license": "CC-BY-SA-4.0",
                                             "url": "https://github.com/o/r"}))

    def test_nc_and_nd_are_rejected(self):
        for lic in ("CC-BY-NC-4.0", "CC-BY-ND-4.0", "CC-BY-NC-SA-4.0", "CC-BY-NC-ND-4.0"):
            self.assertIsNotNone(source_rule_error({"kind": "trackers", "license": lic,
                                                    "url": "https://github.com/o/r"}), lic)

    def test_psl_source_url_is_exactly_publicsuffix_org(self):
        self.assertIsNone(source_rule_error({"kind": "psl", "license": "MPL-2.0", "url": PSL_URL}))
        for url in (PSL_URL + "?", "https://publicsuffix.org/list/effective_tld_names.dat",
                    "https://raw.githubusercontent.com/publicsuffix/list/main/public_suffix_list.dat"):
            self.assertIsNotNone(source_rule_error({"kind": "psl", "license": "MPL-2.0", "url": url}), url)
        # MPL-2.0 only in psl, and psl only MPL-2.0 (§5: a separate file, never merged).
        self.assertIsNotNone(source_rule_error({"kind": "ads", "license": "MPL-2.0", "url": "https://github.com/o/r"}))
        self.assertIsNotNone(source_rule_error({"kind": "psl", "license": "MIT", "url": PSL_URL}))

    def test_source_kind_and_format_follow_the_build(self):
        # korin-cli build.rs: the caution kinds and psl are list kinds; kind "psl" <-> format "psl"; exclude only on
        # a domain source; one psl source at most (review-11 M3).
        def src(sid, kind, fmt, **extra):
            return dict({"id": sid, "kind": kind, "format": fmt}, **extra)
        ok = [src("a", "shorteners", "domains"), src("b", "hosting", "hosts"), src("c", "psl", "psl"),
              src("d", "ads", "adblock", exclude=["b"]), src("e", "phishing", "domains"),
              # Plan 5c Task 12: the new formats, in their kinds; a new domain format may subtract others.
              src("f", "trackers", "echap-websites", exclude=["b"]), src("g", "phishing", "suricata-et"),
              src("h", "hashes", "hashes-text")]
        self.assertIsNone(sources_shape_error(ok))
        self.assertIsNone(sources_shape_error(self.doc["sources"]))
        self.assertIsNone(sources_shape_error(ok + [src("i", "popularity", "crux-csv")]))
        for bad in ([src("a", "popularity", "domains")], [src("a", "ads", "crux-csv")],
                    [src("a", "popularity", "crux-csv"), src("b", "popularity", "crux-csv")],
                    [src("a", "exclude", "crux-csv")]):
            self.assertIsNotNone(sources_shape_error(bad), bad)
        for bad in ([src("a", "psl", "domains")], [src("a", "ads", "psl")], [src("a", "shorteners", "hashes")],
                    [src("a", "psl", "psl", exclude=["b"]), src("b", "ads", "domains")],
                    [src("a", "psl", "psl"), src("b", "psl", "psl")], [src("a", "short", "domains")],
                    [src("a", "ads", "hashes-text")], [src("a", "hashes", "suricata-et")],
                    [src("a", "exclude", "echap-websites")], [src("a", "ads", "json-array")],
                    [src("a", "ads", "domains", exclude=["b"]), src("b", "phishing", "suricata-et")]):
            self.assertIsNotNone(sources_shape_error(bad), bad)
        # Review of Task 12, m-6: an unknown id is named as such.
        self.assertIn("unknown source z", sources_shape_error([src("a", "ads", "domains", exclude=["z"])]))
        self.assertIn("not hosts, domains or adblock",
                      sources_shape_error([src("a", "ads", "domains", exclude=["b"]), src("b", "ads", "suricata-et")]))

    def test_skip_bounds(self):
        # A per-source max_skipped_ratio is at most 0.95 (never 1) and above 0.5 needs min_entries.
        for s in self.doc["sources"]:
            self.assertIsNone(skip_bound_error(s), s.get("id"))
        talos = next(s for s in self.doc["sources"] if s["id"] == "talos-iocs")
        self.assertEqual((talos["max_skipped_ratio"], talos["min_entries"]), (0.9, 4500))

    def test_skip_bound_checker(self):
        ok = [{}, {"max_skipped_ratio": 0.5}, {"max_skipped_ratio": 0.9, "min_entries": 1},
              {"max_skipped_ratio": 0.95, "min_entries": 10}, {"min_entries": 3}, {"max_skipped_ratio": 0}]
        bad = [{"max_skipped_ratio": 0.9}, {"max_skipped_ratio": 0.96, "min_entries": 5},
               {"max_skipped_ratio": 1, "min_entries": 5}, {"max_skipped_ratio": -0.1},
               {"max_skipped_ratio": True}, {"max_skipped_ratio": "0.9", "min_entries": 5},
               {"min_entries": 0}, {"min_entries": 1.5}, {"min_entries": True},
               {"max_skipped_ratio": 0.9, "min_entries": 0}]
        for s in ok:
            self.assertIsNone(skip_bound_error(s), s)
        for s in bad:
            self.assertIsNotNone(skip_bound_error(s), s)

    def test_cc_by_licences_use_the_canonical_key(self):
        # 7c review m4: every CC BY-like licence is written exactly as the attribution checks expect it.
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import check_notice_covers as cnc
        for s in self.doc["sources"]:
            if cnc.looks_like_cc_by(s["license"]):
                self.assertIn(s["license"], cnc.ATTRIBUTION_LICENCES, s["id"])

    def test_matches_legal_document(self):
        rows, names = legal_tables()
        self.assertEqual(set(rows), APPROVED | EXCLUDE_ONLY)
        for s in self.doc["sources"]:
            sid = s["id"]
            want = rows[sid]
            for k in ("kind", "format", "url", "archive", "license"):
                self.assertEqual(s[k], want[k], f"{sid}.{k}")
            self.assertEqual(s.get("members"), want["members"], f"{sid}.members")
            self.assertEqual(s.get("column"), want["column"], f"{sid}.column")
            self.assertEqual(s["name"], names[sid], f"{sid}.name")
            self.assertEqual(s["legal"], f"docs/legal/fuentes-de-datos.md#{sid}", sid)

    def test_ids_unique_and_approved(self):
        ids = [s["id"] for s in self.doc["sources"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(ids), APPROVED | EXCLUDE_ONLY)
        urls = [s["url"] for s in self.doc["sources"]]
        self.assertEqual(len(urls), len(set(urls)))

    def test_exclusions(self):
        by_id = {s["id"]: s for s in self.doc["sources"]}
        used = set()
        for s in self.doc["sources"]:
            for e in s.get("exclude", []):
                self.assertIn(e, by_id, s["id"])
                self.assertNotEqual(e, s["id"])
                used.add(e)
        self.assertEqual(used, EXCLUDE_ONLY)
        # AdGuard: only the combined disguised-trackers file, never the aggressive ones.
        url = by_id["adguard-cname-trackers"]["url"]
        self.assertTrue(url.endswith("/combined_disguised_trackers_justdomains.txt"), url)
        for bad in ("clickthroughs", "microsites", "mail_trackers"):
            self.assertNotIn(bad, url)

    def test_echap_only_approved_files(self):
        # Condition (c) of the Echap card: only samples.csv, in a list of its own, with the apps it leaves out;
        # generated/hosts is out of every list (§10.3). Not one source of it is also right: nothing is published.
        commit = echap_card_copy(LEGAL.read_text(encoding="utf-8"))[0]
        self.assertIsNone(echap_source_error(self.doc["sources"], commit))
        for s in self.doc["sources"]:
            self.assertNotIn("generated/hosts", s["url"], s["id"])
            for bad in ("hosts_full", "watchware"):
                self.assertNotIn(bad, s["url"], s["id"])

    def test_echap_source_rule_self_test(self):
        def error(**kw):
            return echap_source_error([{k: v for k, v in {**ECHAP_FIXTURE, **kw}.items() if v is not None}],
                                      ECHAP_FIXTURE_COMMIT)

        self.assertIsNone(echap_source_error([], ECHAP_FIXTURE_COMMIT))
        other = {"id": "x", "kind": "hashes", "url": "https://listas.example/x"}
        self.assertIsNone(echap_source_error([other], ECHAP_FIXTURE_COMMIT))
        self.assertIsNone(error())
        self.assertIsNone(sources_shape_error([ECHAP_FIXTURE]))
        # More names may be taken out than those of the condition.
        more = sorted([*ECHAP_FIXTURE["exclude_apps"]["names_also"], "0" * 64])
        self.assertIsNone(error(exclude_apps=dict(ECHAP_FIXTURE["exclude_apps"], names_also=more)))
        self.assertIsNotNone(echap_source_error([ECHAP_FIXTURE, dict(ECHAP_FIXTURE, id="otra")], ECHAP_FIXTURE_COMMIT))
        exclude = ECHAP_FIXTURE["exclude_apps"]
        for kw in ({"kind": "hashes"}, {"kind": "malware"}, {"url": ECHAP_COPY + "generated/hosts"},
                   {"format": "hashes"}, {"column": "Certificate"}, {"pair_columns": None}, {"growth_alarm": None},
                   {"pair_columns": {"package": "Certificate", "certificate": "Package Name"}}, {"exclude_apps": None},
                   {"exclude_apps": dict(exclude, names_also=exclude["names_also"][1:])},
                   {"exclude_apps": dict(exclude, names_also=["Una app", "Otra app", "Otra más"])},
                   {"reviewed_names": None}, {"reviewed_names": []},
                   {"exclude_apps": dict(exclude, names_also=[])}, {"exclude_apps": dict(exclude, column="Version")},
                   {"exclude_apps": dict(exclude, names_from=ECHAP_PREFIX + "master/otro.yaml")}):
            self.assertIsNotNone(error(**kw), kw)

    def test_echap_copy_is_fixed_and_is_the_one_of_the_card(self):
        def error(commit=ECHAP_FIXTURE_COMMIT, **kw):
            return echap_source_error([{**ECHAP_FIXTURE, **kw}], commit)

        self.assertIsNone(error())
        for ref in ("master", "main", "research", "refs/heads/master", ECHAP_FIXTURE_COMMIT[:7], ECHAP_FIXTURE_COMMIT[:39],
                    ECHAP_FIXTURE_COMMIT + "0", ECHAP_FIXTURE_COMMIT.upper(), "0" * 40):
            url = ECHAP_PREFIX + ref + "/samples.csv"
            self.assertEqual(error(url=url), "the Echap source has another url", ref)
            # Nor if the card said that too: what is fixed is a whole commit.
            if ref != "0" * 40:
                self.assertIsNotNone(error(commit=ref, url=url), ref)
        # The card names another commit than the source.
        self.assertEqual(error(commit="0" * 40), "the Echap source has another url")
        # What the source takes out is read from its branch, so that it leaves by itself: never from a fixed copy.
        names_from = ECHAP_COPY + "watchware.yaml"
        self.assertEqual(error(exclude_apps=dict(ECHAP_FIXTURE["exclude_apps"], names_from=names_from)),
                         "the Echap source has another exclude_apps")

    def test_echap_card_says_its_fixed_copy(self):
        text = LEGAL.read_text(encoding="utf-8")
        copy = echap_card_copy(text)
        card = flat(echap_card(text))
        for literal in ECHAP_COPY_DATE:
            self.assertEqual(card.count(literal), 1, literal[:20])
        datetime.date.fromisoformat(copy[1])
        self.assertEqual(check_echap.card_sha256(text), copy[2])
        # Wherever the document gives the address of that file, it is that of the copy.
        urls = re.findall(re.escape(ECHAP_PREFIX) + r"\S*?samples\.csv", text)
        self.assertGreaterEqual(len(urls), 2)
        self.assertEqual(set(urls), {ECHAP_PREFIX + copy[0] + "/samples.csv"})

    def test_echap_card_says_which_names_enter_and_none_of_those_left_out(self):
        text = LEGAL.read_text(encoding="utf-8")
        card = flat(echap_card(text))
        for literal in ECHAP_NAMES:
            self.assertEqual(card.count(literal), 1, literal[:20])
        # The entry says the two lists are values, never a name; only condition (c) names its three apps.
        entry = card[card.index("**Entrada para `data/sources.json`**"):card.index("- Seguridad de las víctimas:")]
        for field in ("`names_also`", "`reviewed_names`"):
            self.assertIn(field, entry)
        self.assertNotRegex(text, r'"?names_also"?: *\[ *"')
        left = [w for w in re.findall(r"\w+", text) if fetch_sources.app_name_hash(w) in ECHAP_LEFT_OUT]
        self.assertEqual(len(left), 3)

    def test_echap_card_copy_self_test(self):
        good = "%s\n- %s\n- %s\n"
        a, b = ("a" * 40, "2027-01-01", "b" * 64), ("c" * 40, "2027-01-01", "b" * 64)
        self.assertEqual(echap_card_copy(good % (CARD_HEADING, ECHAP_COPY_ES % a, ECHAP_COPY_EN % a)), a)
        for es, en in ((a, b), (a, (*a[:2], "d" * 64)), (a, (a[0], "2026-12-28", a[2])), (("a" * 7, *a[1:]),) * 2,
                       (("master", *a[1:]),) * 2, ((a[0], "hoy", a[2]),) * 2, ((*a[:2], "b" * 63),) * 2):
            with self.assertRaises(AssertionError, msg=(es, en)):
                echap_card_copy(good % (CARD_HEADING, ECHAP_COPY_ES % es, ECHAP_COPY_EN % en))
        for text in (CARD_HEADING + "\n", good % (CARD_HEADING, ECHAP_COPY_ES % a, ECHAP_COPY_ES % a),
                     good % (CARD_HEADING, ECHAP_COPY_ES % a, ECHAP_COPY_EN % a) + ECHAP_COPY_ES % b + "\n"):
            with self.assertRaises(AssertionError, msg=text[-40:]):
                echap_card_copy(text)

    def test_public_test_certificates_file(self):
        text = (ROOT / "data" / "certificados-publicos-de-prueba.txt").read_text(encoding="utf-8")
        lines = [line for line in text.split("\n") if line and not line.startswith("#")]
        self.assertGreaterEqual(len(lines), 1)
        for line in lines:
            self.assertRegex(line, r"\A[0-9a-f]{40}\Z")
        self.assertEqual(len(lines), len(set(lines)))
        # Where they come from: the official repository and the commit the certificates were read at.
        self.assertRegex(text, r"https://android\.googlesource\.com/platform/build/")
        self.assertRegex(text, r"\b[0-9a-f]{40}\b(?=.*\n(?:.*\n)*[0-9a-f]{40}\n)")

    def test_notice_attributions(self):
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        # The Echap card in fuentes-de-datos.md quotes the block that NOTICE has while Echap is a source.
        card = legal_section("### echap-stalkerware-hashes")
        fence = re.search(r"```text\n(.*?)\n *```", card, re.S).group(1).split("\n")
        indent = len(fence[0]) - len(fence[0].lstrip(" "))
        self.assertEqual("\n".join(line[indent:] for line in fence) + "\n", ECHAP_NOTICE)
        for needle in (
            "https://github.com/AdguardTeam/cname-trackers", "Copyright 2021 Adguard Software Ltd",
            "https://github.com/Cisco-Talos/IOCs", "CC0-1.0",
            "ShadowWhisperer BlockLists: Ads, Tracking (Unlicense",
        ):
            self.assertIn(needle, notice)
        # Every NOTICE line quoted in a legal card is the real NOTICE line, except in the cards of the sources out
        # of V1, whose quoted line must be gone from NOTICE.
        quoted = re.findall(r"`(- [^`]* - https://[^`]*)`", LEGAL.read_text(encoding="utf-8"))
        out = {q for sid in OUT_OF_V1_SOURCES if "\n### %s\n" % sid in LEGAL.read_text(encoding="utf-8")
               for q in re.findall(r"`(- [^`]* - https://[^`]*)`", legal_section("### %s\n" % sid))}
        self.assertGreaterEqual(len(out), 3)  # durablenapkin, nocoin, ublock-badware
        self.assertGreaterEqual(len(set(quoted) - out), 7)
        for q in quoted:
            if q in out:
                self.assertNotIn(q, notice)
            else:
                self.assertIn(q, notice)
        # Never redistributed, so never attributed as distributed data.
        self.assertNotIn("NorwegianList", notice)
        self.assertNotIn("DandelionSprout", notice)

    def test_danger_source_changed_without_new_measurement(self):
        # c02b_basis.definition_sha256 is the SHA-256 of the source's definition (its entry
        # without c02b_basis, canonical JSON); a definition changed without a new measurement fails here.
        import copy
        import fetch_sources

        def stale(sources):
            return [s["id"] for s in sources if s.get("kind") in fetch_sources.DANGER_KINDS
                    and s.get("c02b_basis", {}).get("definition_sha256") != fetch_sources.definition_sha256(s)]

        sources = self.doc["sources"]
        self.assertTrue([s for s in sources if s["kind"] in fetch_sources.DANGER_KINDS])
        self.assertEqual(stale(sources), [])
        changed = copy.deepcopy(sources)
        cert = next(s for s in changed if s["id"] == "cert-polska")
        cert["url"] = "https://hole.cert.pl/domains/v2/domains_hosts.txt"
        self.assertEqual(stale(changed), ["cert-polska"])
        # The basis itself is not part of the definition: a new measurement changes only c02b_basis.
        remeasured = copy.deepcopy(sources)
        next(s for s in remeasured if s["id"] == "cert-polska")["c02b_basis"]["measured"] = "otra medición"
        self.assertEqual(stale(remeasured), [])

    def test_danger_sources_pass_validate_source(self):
        # Plan 5c Task FP-2: every source of data/sources.json passes the false-positive control's field checks.
        import fetch_sources
        for s in self.doc["sources"]:
            self.assertEqual(fetch_sources.validate_source(s), [], s["id"])
        cert = next(s for s in self.doc["sources"] if s["id"] == "cert-polska")
        self.assertEqual(cert["confidence"], "confirmed")
        self.assertEqual(cert["c02b_basis"]["via"], "channel")
        self.assertEqual(cert["c02b_basis"]["ref"],
                         "fuentes-de-datos.md §10.9 (totales); FP-0")
        self.assertEqual(cert["c02b_basis"]["measured"],
                         "fp0-medicion.md §2–§4 (totales); fp0b-crux.md; FP-6 Paso 3, CrUX 2026-11 (totales)")

    def test_every_danger_source_has_c02b_basis_and_confidence(self):
        # Plan 5c Task FP-6 Step 1: on the real data/sources.json, every danger source
        # has its confidence and a complete c02b_basis that is no longer FP-2's provisional one: its ref points to
        # the public totals of fuentes-de-datos.md §10.9 (which exists), not only to private files.
        import fetch_sources
        danger = [s for s in self.doc["sources"] if s["kind"] in fetch_sources.DANGER_KINDS]
        self.assertTrue(danger)
        public = legal_section("### 10.9 ")
        self.assertIn("Control de falsos positivos", public.splitlines()[0])
        for s in danger:
            self.assertIn(s.get("confidence"), ("confirmed", "community"), s["id"])
            basis = s.get("c02b_basis")
            self.assertIsInstance(basis, dict, s["id"])
            self.assertEqual(set(basis), fetch_sources.C02B_FIELDS, s["id"])
            self.assertTrue(all(isinstance(basis[k], str) and basis[k] for k in basis), s["id"])
            self.assertNotEqual(basis["ref"], "FP-0", s["id"])  # FP-2's provisional basis
            self.assertTrue(basis["ref"].startswith("fuentes-de-datos.md §10.9"), s["id"])
            self.assertEqual(basis["definition_sha256"], fetch_sources.definition_sha256(s), s["id"])
            # Each danger source is named in the public section with its values.
            self.assertIn("`%s`" % s["id"], public, s["id"])
            self.assertIn("fp_alarm", s, s["id"])
            self.assertIn("growth_alarm", s, s["id"])

    def test_cert_polska_alarms_are_the_directors_values(self):
        # growth_alarm cert-polska / 262 148 (2 × 131 074) / 0.5; fp_alarm from the Step 3 dry run
        # with CrUX 2026-11: 1 removed among the first 10 000 and 380 of 130 972 removed (0.29 %), so
        # max_removed_top10k = max(10, 2 × 1 + 5) and max_removed_share = max(0.005, ceil_thousandth(2 × 0.0029)).
        import math
        cert = next(s for s in self.doc["sources"] if s["id"] == "cert-polska")
        self.assertEqual(cert["growth_alarm"], {"group": "cert-polska", "max_entries": 2 * 131074, "max_growth": 0.5})
        top10k, removed, entries = 1, 380, 130972
        self.assertLessEqual(top10k, 5)  # over 5: back for review, nothing written
        self.assertLessEqual(removed / entries, 0.005)
        share = max(0.005, math.ceil(2 * removed / entries * 1000) / 1000)
        self.assertEqual(cert["fp_alarm"], {"max_removed_top10k": max(10, 2 * top10k + 5),
                                            "max_removed_share": share})
        self.assertEqual(cert["fp_alarm"], {"max_removed_top10k": 10, "max_removed_share": 0.006})

    def test_every_group_c_source_has_growth_alarm(self):
        # Plan 5c Task FP-3 (amendment 70): every foreign source of group (c) has a
        # growth alarm with max_growth 0.5; the AdGuard DNS server sections share the group "adguard" (the CNAME
        # list has its own); every alarm passes the checks `korin lists build` makes (validate_alarms; one group,
        # one limit: load_sources).
        import fetch_sources
        for s in self.doc["sources"]:
            self.assertEqual(fetch_sources.validate_alarms(s), [], s["id"])
            if s["kind"] in ("ads", "trackers", "shorteners"):
                self.assertIn("growth_alarm", s, s["id"])
                self.assertEqual(s["growth_alarm"]["max_growth"], 0.5, s["id"])
                if s["id"] == "adguard-cname-trackers":
                    # Another repository (review of FP-3, I-3),
                    # ~300 000 entries: its own group, capped at 2 × measured (298 203 on 2026-12-20).
                    self.assertEqual(s["growth_alarm"]["group"], s["id"])
                    self.assertEqual(s["growth_alarm"]["max_entries"], 2 * 298203)
                elif s["id"].startswith("adguard-"):
                    self.assertEqual(s["growth_alarm"]["group"], "adguard", s["id"])
        fetch_sources.load_sources(ROOT / "data" / "sources.json")

    def test_checker_sources_present_with_fichas(self):
        # Plan 5c Task 15: every source of the checker is in sources.json with its card (anchor) and its `legal`,
        # and the caution kinds and psl carry no source of another kind.
        anchors = legal_anchors()
        by_kind = {}
        for s in self.doc["sources"]:
            by_kind.setdefault(s["kind"], set()).add(s["id"])
        for kind, ids in CHECKER_SOURCES.items():
            self.assertEqual(by_kind.get(kind), ids, kind)
            for sid in ids:
                s = next(x for x in self.doc["sources"] if x["id"] == sid)
                self.assertIn(sid, anchors, sid)
                self.assertEqual(s["legal"], "docs/legal/fuentes-de-datos.md#%s" % sid, sid)
                self.assertNotIn("confidence", s, sid)
                self.assertNotIn("fp_alarm", s, sid)
                self.assertNotIn("c02b_basis", s, sid)
        self.assertEqual({s["license"] for s in self.doc["sources"] if s["id"] in CHECKER_SOURCES["shorteners"]},
                         {"Unlicense", "CC-BY-SA-4.0"})

    def test_checker_sources_measured_values(self):
        # Task 15 Step 2: growth_alarm and min_entries from the measured entries; no per-source skipped ratio (each
        # source had 0 skipped lines, so the build's default bound stays).
        for s in self.doc["sources"]:
            if s["id"] not in CHECKER_MEASURED:
                continue
            n = CHECKER_MEASURED[s["id"]]
            self.assertEqual(s["growth_alarm"], {"group": s["id"], "max_entries": 2 * n, "max_growth": 0.5}, s["id"])
            self.assertEqual(s["min_entries"], n // 2 // 100 * 100, s["id"])
            self.assertNotIn("max_skipped_ratio", s, s["id"])

    def test_every_hosting_source_has_growth_alarm(self):
        # A hosting list that grows without limit puts «Precaución» on ordinary sites.
        import fetch_sources
        hosting = [s for s in self.doc["sources"] if s["kind"] == "hosting"]
        self.assertTrue(hosting)
        for s in hosting:
            self.assertIn("growth_alarm", s, s["id"])
            self.assertEqual(s["growth_alarm"]["max_growth"], 0.5, s["id"])
            self.assertEqual(fetch_sources.validate_alarms(s), [], s["id"])

    def test_et_open_phishing_is_not_in_v1(self):
        # Et-open-phishing is not activated in V1; Task 15 goes on for the caution kinds only.
        ids = {s["id"] for s in self.doc["sources"]}
        self.assertNotIn("et-open-phishing", ids)
        self.assertNotIn("et-open-phishing", APPROVED)

    def test_ads_tracker_sources_present_with_fichas(self):
        # Plan 5c Task 17: the ads and trackers sources of §11, each as its card says (kind, format, manifest name,
        # licence, attribution page), with the growth alarm of group (c): its own group at 2 × the valid entries the
        # build counted on 2026-12-20 (the AdGuard sections share the group "adguard": test below).
        by_id = {s["id"]: s for s in self.doc["sources"]}
        for sid, (kind, fmt, name, licence, attribution, measured) in TASK17_SOURCES.items():
            s = by_id.get(sid)
            self.assertIsNotNone(s, sid)
            self.assertEqual((s["kind"], s["format"], s["name"], s["license"]), (kind, fmt, name, licence), sid)
            self.assertEqual(s.get("attribution_url"), attribution, sid)
            self.assertEqual(s["legal"], "docs/legal/fuentes-de-datos.md#" + sid, sid)
            card = flat(legal_section("### %s\n" % sid))
            self.assertIn(s["url"], card, sid)
            self.assertIn('`name: "%s"`' % name, card, sid)
            self.assertIn('`license: "%s"`' % licence, card, sid)
            self.assertIn("**admitida con condiciones**", card, sid)
            self.assertEqual(s["growth_alarm"]["max_growth"], 0.5, sid)
            if measured is not None:
                self.assertEqual(s["growth_alarm"], {"group": sid, "max_entries": 2 * measured, "max_growth": 0.5})
            self.assertIn(s["kind"], ("ads", "trackers"), sid)

    def test_jcoscia_and_smarttv_out_of_v1_keep_their_card(self):
        # D4, D5: out of the V1, each with its card and only its one public phrase, no reason given.
        text = LEGAL.read_text(encoding="utf-8")
        for sid, phrase in (("jcoscia-evasive-ads", "no entra en la V1"), ("perflyst-smarttv", "no entra en la V1")):
            self.assertIn(sid, OUT_OF_V1_SOURCES)
            self.assertNotIn(sid, {s["id"] for s in self.doc["sources"]})
            card = flat(legal_section("### %s\n" % sid))
            self.assertIn("**2026-12-20: %s.**" % phrase, card)
            row = next(l for l in text.splitlines() if l.startswith("| [`%s`]" % sid))
            self.assertTrue(row.endswith("| **%s** (2026-12-20) |" % phrase), sid)
            self.assertIn("| `%s` | **%s** | — |" % (sid, phrase), text)

    def test_adguard_five_server_sections_only(self):
        # Amendment 70, D2: the five server sections, only in ads and trackers and in the group "adguard"; none of
        # the *_firstparty sections. The cap is the project's: 8648, 2 × the sum of the five sections'
        # valid entries as the build counts them, +50 %; a section with 0, a skipped share over 5 % (malformed lines
        # only) or a sum over 150 000 sends it back for review.
        adguard = {s["id"]: s for s in self.doc["sources"]
                   if s["id"].startswith("adguard-") and s["id"] != "adguard-cname-trackers"}
        self.assertEqual(set(adguard), set(ADGUARD_SERVER_SECTIONS))
        for s in self.doc["sources"]:
            self.assertNotIn("firstparty", s["id"])
            self.assertNotIn("firstparty", s["url"])
        counts = ADGUARD_SECTION_COUNTS
        self.assertEqual(set(counts), set(ADGUARD_SERVER_SECTIONS))
        for sid, (entries, skipped, _filtered) in counts.items():
            self.assertGreater(entries, 0, sid)
            # The filtered rules ($, path, regex, @@, IP, wildcard) never enter the share.
            self.assertLessEqual(skipped, 0.05 * (entries + skipped), sid)
        total = sum(e for e, _, _ in counts.values())
        self.assertLessEqual(total, 150_000)
        self.assertEqual(ADGUARD_MAX_ENTRIES, 2 * total)
        cap = {"group": "adguard", "max_entries": ADGUARD_MAX_ENTRIES, "max_growth": 0.5}
        for sid, kind in ADGUARD_SERVER_SECTIONS.items():
            s = adguard[sid]
            self.assertEqual((s["kind"], s["format"], s["license"]), (kind, "adblock", "GPL-3.0-only"), sid)
            self.assertTrue(s["url"].startswith(
                "https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/"), sid)
            self.assertEqual(s["growth_alarm"], cap, sid)

    def test_watchware_line_in_the_legal_register_is_counsels_literal(self):
        # Counsel's T-WATCHWARE, literal, right after «Apps de monitorización».
        text = (ROOT / "docs" / "legal" / "fuentes-de-datos.md").read_text(encoding="utf-8")
        line = ("- **`watchware.yaml` (2026-12-20; Plan 5c, tarea FP-3).** Fichero del mismo repositorio de Echap y "
                "bajo la misma licencia (CC-BY-4.0): `https://raw.githubusercontent.com/AssoEchap/stalkerware-"
                "indicators/master/watchware.yaml`. Se usa **solo como filtro**: se leen los nombres de sus apps para "
                "descartar sus muestras de `samples.csv`. Ningún dato suyo se publica, se compila en una lista ni "
                "entra en el APK; por eso no añade obligación de atribución propia (las condiciones del §3 de CC BY "
                "4.0 se activan al compartir) y la atribución de Echap en `NOTICE` no cambia. Si no puede leerse, la "
                "fuente se retiene (párrafo anterior). Precisa la condición (c): `watchware.yaml` sigue sin usarse "
                "como dato.\n")
        self.assertEqual(text.count(line), 1)
        before = text.split(line)[0].rsplit("\n- **", 1)[1]
        self.assertTrue(before.startswith("Apps de monitorización.** Se aplica la regla del §10.3. La compilación quita"), before[:60])

    def test_monitoring_source_is_not_in_a_danger_kind(self):
        for s in self.doc["sources"]:
            if s["id"] in MONITORING_SOURCES:
                self.assertNotIn(s["kind"], DANGER_KINDS, s["id"])

    def test_no_out_of_v1_source_in_sources_json(self):
        ids = {s["id"] for s in self.doc["sources"]}
        self.assertEqual(ids & (OUT_OF_V1_SOURCES | {"echap-stalkerware-websites"}), set())
        self.assertEqual(APPROVED & OUT_OF_V1_SOURCES, set())

    def test_v1_danger_kinds(self):
        # FP-R: phishing is CERT Polska alone and malware has no source in V1 (korin then builds no malware list).
        by_kind = {}
        for s in self.doc["sources"]:
            by_kind.setdefault(s["kind"], set()).add(s["id"])
        self.assertEqual(by_kind.get("phishing"), {"cert-polska"})
        self.assertNotIn("malware", by_kind)

    def test_norwegianlist_is_gone(self):
        self.assertNotIn("norwegianlist", {s["id"] for s in self.doc["sources"]})
        self.assertFalse([s["id"] for s in self.doc["sources"] if "exclude" in s or s["kind"] == "exclude"])
        card = flat(LEGAL.read_text(encoding="utf-8").split("\n#### norwegianlist\n", 1)[1].split("\n### ", 1)[0])
        self.assertIn("**Veredicto (2026-12-20):** sale con `durablenapkin-scam` (FP-R); sin fuente de la que restar, "
                      "no tiene uso.", card)

    def test_notice_and_readme_have_no_out_of_v1_attribution(self):
        for name in ("NOTICE", "README.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            for needle in OUT_OF_V1_ATTRIBUTIONS:
                self.assertNotIn(needle, text, name)
            for line in text.splitlines():
                if "ShadowWhisperer" in line:
                    self.assertNotIn("Malware", line, name)
                    self.assertNotIn("Scam", line, name)
        # The MIT notice lists only the copyrights of MIT lists still in NOTICE's data section.
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        head = notice.split("MIT permission notice, applicable to the MIT-licensed lists above", 1)[1].split("):", 1)[0]
        self.assertEqual(flat(head).strip(), "(Copyright (c) 2018 Anudeep ND; Copyright (c) 2018 Perflyst; "
                                             "Copyright 2021 Adguard Software Ltd")

    def notice_data_bullets(self):
        """The `- ` lines of NOTICE's two data sections (the distributed lists and the Plan 5c sources)."""
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        data = notice.split("\nData (block lists distributed by the signed list channel)\n", 1)[1]
        bullets = [l for l in data.splitlines() if l.startswith("- ")]
        self.assertGreater(len(bullets), 10)
        return bullets

    def test_notice_attributes_exactly_the_sources_of_sources_json(self):
        # Both ways: each id of data/sources.json has its attribution in NOTICE, and each data
        # attribution of NOTICE is that of an id of data/sources.json.
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        ids = {s["id"] for s in self.doc["sources"]}
        self.assertEqual(set(NOTICE_SOURCE_ATTRIBUTIONS), ids)
        for sid, text in NOTICE_SOURCE_ATTRIBUTIONS.items():
            self.assertIn(text, notice, sid)
        for bullet in self.notice_data_bullets():
            if any(bullet.startswith("- " + n) for n in NOTICE_NON_SOURCE_DATA):
                continue
            self.assertTrue(any(text in bullet for text in NOTICE_SOURCE_ATTRIBUTIONS.values()), bullet)
        for sid in OUT_OF_V1_SOURCES:
            self.assertNotIn(sid, NOTICE_SOURCE_ATTRIBUTIONS)

    def test_mit_notice_only_while_an_mit_source_remains(self):
        # The MIT notice stays only while a data source is MIT, once, naming only their copyrights.
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        mit = {s["id"] for s in self.doc["sources"] if s["license"] == "MIT"}
        self.assertEqual(set(MIT_COPYRIGHTS), mit)
        self.assertEqual(notice.count(MIT_NOTICE_HEAD), 1 if mit else 0)
        if mit:
            head = flat(notice.split(MIT_NOTICE_HEAD, 1)[1].split("):", 1)[0])
            named = set(re.findall(r"Copyright[^;]*", head.split("(", 1)[1]))
            self.assertEqual({n.strip() for n in named}, set(MIT_COPYRIGHTS.values()))

    def test_every_data_licence_text_is_used_by_a_source(self):
        # A licence text of LICENSES/ for data that no source uses any more leaves too.
        used = {s["license"] for s in self.doc["sources"]}
        for licence in ("CC-BY-SA-4.0", "MPL-2.0"):
            self.assertEqual((ROOT / "LICENSES" / ("%s.txt" % licence)).exists(), licence in used, licence)

    def test_sources_out_of_v1_say_only_so(self):
        # The rows of zscaler-iocs and et-open-phishing say only «no entra en la V1», no reason.
        text = LEGAL.read_text(encoding="utf-8")
        for sid in ("zscaler-iocs", "et-open-phishing"):
            self.assertNotIn(sid, {s["id"] for s in self.doc["sources"]})
            row = next(l for l in text.splitlines() if l.startswith("| [`%s`]" % sid))
            self.assertTrue(row.endswith("| libre, sin registro | **no entra en la V1** (2026-12-20) |"), sid)
            self.assertIn("| `%s` | **no entra en la V1** | — |" % sid, text)
            card = flat(legal_section("### %s\n" % sid))
            self.assertIn("**2026-12-20: no entra en la V1.**", card)

    def test_notice_has_no_shadowwhisperer_malware_attribution(self):
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        sw = [line for line in notice.splitlines() if "ShadowWhisperer" in line]
        self.assertTrue(sw)
        self.assertFalse([line for line in sw if re.search(r"\b(Malware|Scam)\b", line)], sw)
        # Ads and Tracking stay while they are used.
        self.assertIn("- ShadowWhisperer BlockLists: Ads, Tracking (Unlicense, public domain) - "
                      "https://github.com/ShadowWhisperer/BlockLists", notice)

    def test_notice_and_readme_name_echap_only_if_it_is_a_source(self):
        # Attribution goes with the data: the whole block and the README line while Echap is a source, and nothing of it
        # while it is not (a notice that names a source nobody publishes says something false).
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Fuentes de datos", readme)
        self.assertNotIn("generated/hosts", ECHAP_NOTICE)
        if check_echap.echap_sources(self.doc["sources"]):
            self.assertEqual(notice.count("\n\n" + ECHAP_NOTICE), 1)
            self.assertEqual(notice.count(ECHAP_REPO), 1)
            self.assertIn(README_ECHAP, readme.split("## Fuentes de datos", 1)[1])
        else:
            for name, text in (("NOTICE", notice), ("README.md", readme)):
                self.assertNotRegex(text, r"(?i)echap", name)

    def test_fuentes_has_credit_removal_note(self):
        # Condition (g): if Echap asks to remove its credit, every place that names it is listed.
        section = flat(legal_section("## 4. "))
        m = re.search(r"retire su crédito.*?(?=\s\d+\. \*\*|$)", section)
        self.assertIsNotNone(m, "§4.3 has no credit removal note")
        note = m.group(0)
        for place in ("`NOTICE`", "`README.md`", "manifiesto", "§2", "§4.2", "§4.7", "`apps_known_malware_match`",
                      "test_notice_attributions", "test_notice_and_readme_name_echap_only_if_it_is_a_source", "AppStringsTest"):
            self.assertIn(place, note)

    def test_fuentes_claims_channels_name_echap(self):
        # Condition (e): the claims channel (§4.2) and «App marcada por error» (§4.7) name Echap.
        section = flat(legal_section("## 4. "))
        claims = re.search(r"2\. \*\*Canal de reclamación\.\*\*(.*?)(?= 3\. \*\*)", section).group(1)
        self.assertIn("Echap", claims)
        self.assertIn("contact AT echap.eu.org", claims)
        unquoted = flat(re.sub(r"^\s*> ?", "", legal_section("## 4. "), flags=re.M))
        wrong_app = re.search(r"7\. \*\*App marcada por error\*\*(.*)", unquoted).group(1)
        self.assertIn("ESET `malware-ioc`, Cisco Talos IOCs o Echap `stalkerware-indicators`", wrong_app)

    def test_hash_sources_table_complete(self):
        # Every kind "hashes" source has a row in §6 «Fuentes de hashes» (N12).
        section = legal_section("## 6. ")
        ids = set(re.findall(r"^\| \[?`([a-z0-9-]+)`", section, re.M))
        for s in self.doc["sources"]:
            if s["kind"] == "hashes":
                self.assertIn(s["id"], ids)
        # Echap is no source of that list: its row says so, and no card says that the app names it as one.
        row = next(l for l in section.splitlines() if l.startswith("| [`echap-stalkerware-hashes`]"))
        self.assertIn("nunca en `hashes`", row)
        self.assertNotIn("fuentes de la lista: ESET, Cisco Talos y Echap", flat(LEGAL.read_text(encoding="utf-8")))

    def test_echap_card_conditions_are_counsels_literals(self):
        card = flat(legal_section("### echap-stalkerware-hashes"))
        names = re.findall("([^,{}]+)".join(map(re.escape, ECHAP_CONDITION_C.split("{}"))), card)
        self.assertEqual([tuple(map(fetch_sources.app_name_hash, n)) for n in names], [ECHAP_LEFT_OUT])
        self.assertEqual(card.count(ECHAP_CONDITION_D), 1)
        self.assertNotIn("ni los certificados (el motor no los admite", card)

    def test_counsels_two_sentences_on_the_public_report_and_the_controls(self):
        public = flat(legal_section("## 4. "))
        public = public[public.index("**Qué es público.**"):]
        self.assertIn("El informe de compilación publicado lleva además los recuentos de cada fuente y de la última lista "
                      "entera. Son totales: no dicen el motivo ni son una valoración de ninguna fuente.",
                      public[:public.index("**Echap**")])
        self.assertIn("error del proyecto que hay que corregir. La lista de sufijos públicos y la de popularidad son "
                      "controles de todas las demás: con una de ellas retenida no se publica nada.",
                      flat(legal_section("### 10.9 ")))

    def test_echap_open_conditions_listed(self):
        card = legal_section("### echap-stalkerware-hashes")
        head, sep, rest = card.partition("**Condiciones abiertas**")
        self.assertTrue(sep, "no «Condiciones abiertas» list in the Echap card")
        open_list = re.match(r".*?:\n((?:  +- [^\n]*\n(?:    +[^\n]*\n)*)+)", rest, re.S).group(1)
        items = [flat(i) for i in re.split(r"\n(?=  +- )", open_list.strip("\n"))]
        self.assertEqual(len(items), 3 if echap_victim_safety_open() else 2, items)
        # (f) is met: point 5 of the legal notice has the reservation about the data of others.
        self.assertFalse(any("(f)" in i for i in items))
        self.assertIn("legal (punto 5) lleva la salvedad sobre datos de terceros", flat(card))
        self.assertIn("(g) revisión semestral de la licencia y de las fuentes del README — próxima el 2027-06-10 "
                      "(§4.3)", items[0])
        self.assertIn("Ninguna release de la app se compila desde un commit anterior a la Tarea 7c una vez publicada "
                      "Echap — procedimiento de release del Plan 6", items[1])
        self.assertFalse(any("(h)" in i for i in items))
        # (h) is closed: the user decided not to write to Echap.
        self.assertIn("El usuario decidió el 2026-12-10 no escribir a Echap: el enlace del README a la CC BY 4.0 "
                      "basta según el dictamen.", flat(card))
        # §4.3: the six-monthly review reads Echap's licence line and its sources paragraph from 2027-06-10.
        review = flat(legal_section("## 4. "))
        self.assertIn("2027-06-10", review)
        self.assertIn("These indicators are largely based on", review)


# The Echap card's open condition on victim safety (legal opinion of the final review of Plan 5b, I3).
# Its list item carries a stable id, so it is found by the id and never by its wording; plan C1
# (ii)'s closing commit flips the marker to «cerrada» and removes the item from «Condiciones abiertas».
VICTIM_ID = "[ECHAP-VICTIMAS]"
CARD_HEADING = "### echap-stalkerware-hashes"


def echap_card(text):
    """The Echap card: the section under the line that is exactly its heading, which must occur exactly once."""
    lines = text.split("\n")
    starts = [i for i, ln in enumerate(lines) if ln == CARD_HEADING]
    if len(starts) != 1:
        raise AssertionError(f"the heading line «{CARD_HEADING}» must occur exactly once (found {len(starts)})")
    end = next((i for i in range(starts[0] + 1, len(lines)) if re.match(r"#{1,3} ", lines[i])), len(lines))
    return "\n".join(lines[starts[0]:end])


def open_conditions(card):
    """The items of the card's «Condiciones abiertas» list, each on one line."""
    _, sep, rest = card.partition("**Condiciones abiertas**")
    if not sep:
        raise AssertionError("no «Condiciones abiertas» list in the Echap card")
    open_list = re.match(r".*?:\n((?:  +- [^\n]*\n(?:    +[^\n]*\n)*)+)", rest, re.S).group(1)
    return [flat(i).strip() for i in re.split(r"\n(?=  +- )", open_list.strip("\n"))]


def echap_open_conditions():
    return open_conditions(echap_card(LEGAL.read_text(encoding="utf-8")))


# The explicit marker in a fixed line of the Echap card: «- Seguridad de las víctimas: abierta» or «...: cerrada».
# Neither found, more than one in the file, or a reworded line is an error, never «closed» (CI I1).
VICTIM_MARKER = re.compile(r"^- Seguridad de las víctimas: (abierta|cerrada)[ \t]*$", re.M)
VICTIM_MARKER_ANY = re.compile(r"^.*Seguridad de las víctimas\b.*$", re.M)


def victim_safety_state(text):
    """«abierta» or «cerrada» from the whole of fuentes-de-datos.md; AssertionError unless the Echap card is found by
    its exact heading exactly once, exactly one marker line exists in the whole file and it is in that card, and the
    conditions list agrees: the item with VICTIM_ID is listed once while «abierta» and not at all while «cerrada»."""
    card = echap_card(text)
    valid, anything = VICTIM_MARKER.findall(text), VICTIM_MARKER_ANY.findall(text)
    if len(valid) != 1 or len(anything) != 1 or len(VICTIM_MARKER.findall(card)) != 1:
        raise AssertionError(
            "the file must have exactly one line «- Seguridad de las víctimas: abierta» or «...: cerrada», in the "
            f"Echap card (found {anything!r}); the gate does not guess")
    state = valid[0]
    listed = [i for i in open_conditions(card) if VICTIM_ID in i]
    if len(listed) != (1 if state == "abierta" else 0):
        raise AssertionError(f"marked «{state}» but {len(listed)} open-condition item(s) carry {VICTIM_ID}")
    return state


def echap_victim_safety_open():
    return victim_safety_state(LEGAL.read_text(encoding="utf-8")) == "abierta"


# Counsel's literals for conditions (c) and (d) of the Echap card (2026-12-27).
ECHAP_CONDITION_C = (
    "(c) De `samples.csv` se usan las columnas `SHA256`, `Package Name` y `Certificate`; `App` se lee solo para excluir. "
    "Paquete y certificado se usan solo juntos y de la misma fila, nunca uno sin el otro. Van en una lista propia de apps "
    "espía, nunca en `hashes` ni en ningún tipo de peligro. Antes de compilar se quitan, tanto de las huellas como de las "
    "parejas, las apps que `watchware.yaml` también lista, {}, {} y {}. De una fila firmada con una clave "
    "pública de prueba se usa solo la huella del archivo, nunca la pareja. Si `watchware.yaml` no puede leerse, la lista no "
    "se publica. No se usan `hosts`, `hosts_full` ni `websites`.")
ECHAP_CONDITION_D = (
    "(d) La app dice que coincide con «una lista pública de apps espía (*stalkerware*)», distingue el archivo idéntico de la "
    "pareja de paquete y certificado, y toma la fuente y la fecha del manifiesto firmado. Nunca afirma que la app sea espía "
    "o malware, ni atribuye una conducta a nadie. Textos: dictamen del 2026-12-27.")
# The value of each name that condition (c) has where the literal has {}, in its order; the names are only there.
ECHAP_LEFT_OUT = (
    "62c7380b9cefc521a36cd57698d16e985d27e39ad3905df781fe3aa98b5dafc5",
    "3ebaec6ba84c8234aa2587b17103ad39726d124cf811ecefe39c754f04e87a0a",
    "db9bb600e03ccafb94fde91d472cde708b7b82ab2acd2a3e51a24beab1cde70b",
)
# Counsel's literals for the fixed copy of samples.csv (commit, date of the review, SHA-256 of the file), and for the
# date the app shows.
ECHAP_COPY_ES = (
    "**Copia fija.** `samples.csv` se descarga siempre del *commit* `%s`, mirado por el proyecto el `%s` (SHA-256 del "
    "archivo: `%s`). Nada que la fuente añada o retire después entra en la lista hasta que el proyecto lo revisa y cambia el "
    "*commit*. La revisión se hace una vez al mes y en cada versión de la app, y antes si llega una queja o una corrección. "
    "`watchware.yaml` se lee de la rama `master`: lo que la fuente pasa a ese archivo deja de publicarse en la compilación "
    "siguiente.")
ECHAP_COPY_EN = (
    "**Fixed copy.** `samples.csv` is always downloaded from commit `%s`, reviewed by the project on `%s` (SHA-256 of the "
    "file: `%s`). Nothing the source adds or removes afterwards enters the list until the project reviews it and changes the "
    "commit. The review is done once a month and with each version of the app, and earlier if a complaint or a correction "
    "arrives. `watchware.yaml` is read from the `master` branch: what the source moves to that file is no longer published "
    "from the next build.")
ECHAP_COPY_DATE = (
    "**Fecha.** La fecha de la lista en la app es la de su publicación, no la de esta revisión.",
    "**Date.** The date of the list in the app is that of its publication, not of this review.")

# And for the names of the apps.
ECHAP_NAMES = (
    "**Nombres.** Solo entran las apps cuyo nombre ha revisado el proyecto (`reviewed_names`). Las de `names_also` quedan "
    "fuera, también sus archivos y paquetes cuando aparecen bajo otro nombre.",
    "**Names.** Only apps whose name the project has reviewed are included (`reviewed_names`). Those in `names_also` are "
    "left out, along with their files and packages when they appear under another name.")


def echap_card_copy(text):
    """(commit, date, SHA-256) of the fixed copy of samples.csv that the Echap card says, once in Spanish and once in
    English and the same in both; AssertionError otherwise."""
    card, values = flat(echap_card(text)), ("([0-9a-f]{40})", r"(\d{4}-\d{2}-\d{2})", "([0-9a-f]{64})")
    spanish, english = (re.findall(re.escape(x) % values, card) for x in (ECHAP_COPY_ES, ECHAP_COPY_EN))
    if len(spanish) != 1 or spanish != english:
        raise AssertionError("the Echap card does not say one fixed copy, once in Spanish and once in English")
    return spanish[0]


# The Echap source as it may come back (its commit, the counts of `growth_alarm` and the minimums of `exclude_apps` are
# made up).
ECHAP_FIXTURE_COMMIT = "c0" * 20
ECHAP_COPY = ECHAP_PREFIX + ECHAP_FIXTURE_COMMIT + "/"
ECHAP_FIXTURE = {
    "id": "echap-stalkerware-hashes", "kind": "stalkerware", "format": "hashes-csv", "column": "SHA256",
    "url": ECHAP_COPY + "samples.csv", "license": "CC-BY-4.0",
    "pair_columns": {"package": "Package Name", "certificate": "Certificate"},
    "exclude_apps": {"column": "App", "names_from": ECHAP_PREFIX + "master/watchware.yaml",
                     "names_also": sorted(ECHAP_LEFT_OUT), "min_names": 2, "min_packages": 2},
    "reviewed_names": [fetch_sources.app_name_hash("Una app")],
    "growth_alarm": {"group": "echap", "max_entries": 10, "max_growth": 0.5},
}


def real_sources():
    return json.loads((ROOT / "data" / "sources.json").read_text(encoding="utf-8"))["sources"]


def echap_source_error(sources, commit):
    """None if the Echap entries of `sources` are none, or one as condition (c) of its card says and of the `commit` the
    card names; else what is wrong."""
    echap = check_echap.echap_sources(sources)
    if not echap:
        return None
    if len(echap) != 1:
        return "more than one Echap source"
    s = echap[0]
    exclude = s.get("exclude_apps")
    if not isinstance(exclude, dict) or not set(ECHAP_FIXTURE["exclude_apps"]["names_also"]) <= set(exclude["names_also"]):
        return "the Echap source does not take out the apps of condition (c)"
    # The other names, the minimums and the reviewed names are its own.
    s = dict(s, exclude_apps={k: v for k, v in exclude.items() if k in ("column", "names_from")})
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        return "the Echap card does not name a whole commit"
    want = dict(ECHAP_FIXTURE, url=ECHAP_PREFIX + commit + "/samples.csv",
                exclude_apps={k: ECHAP_FIXTURE["exclude_apps"][k] for k in ("column", "names_from")})
    if not s.get("reviewed_names"):
        return "the Echap source has no reviewed names"
    for k in ("kind", "url", "format", "column", "license", "pair_columns", "exclude_apps"):
        if s.get(k) != want[k]:
            return "the Echap source has another %s" % k
    return None if "growth_alarm" in s else "the Echap source has no growth_alarm"


def echap_gate(sources, condition_open):
    """None when nothing stops the run, else why it must fail: no Echap source may be in data/sources.json while the
    card's condition on victim safety is open, on any branch. With no such source nothing of Echap is published, and
    there is nothing to stop."""
    if condition_open and check_echap.echap_sources(sources):
        return ("the Echap card's condition on victim safety is still open: its data stays unpublished, so "
                "data/sources.json must not have an Echap source until that condition is closed")
    return None


class EchapVictimSafetyGate(unittest.TestCase):
    """Pinned by a check, not by memory. Red, on every branch and locally, while data/sources.json has an Echap source and
    the Echap card lists the victim-safety condition as open."""

    def test_condition_is_listed_with_its_owner(self):
        items = [i for i in echap_open_conditions() if VICTIM_ID in i]
        if not echap_victim_safety_open():
            return  # Closed by plan C1 (ii): victim_safety_state already checked that no item carries the id.
        item = items[0]
        for part in ("2026-12-12-revision-final-plan-5b.md", "I3", "C1 (ii)", "Dueño:", "commit de cierre",
                     "EchapVictimSafetyGate", "`data/sources.json`"):
            self.assertIn(part, item)

    def test_gate_table(self):
        for ref in (ECHAP_FIXTURE_COMMIT, "0" * 40, "master", "refs/heads/master"):    # found at any commit
            echap = [{"id": "x", "kind": "stalkerware", "url": ECHAP_PREFIX + ref + "/samples.csv"}]
            self.assertIsNotNone(echap_gate(echap, True), ref)     # the red one: a source, and the condition still open
            self.assertIsNone(echap_gate(echap, False), ref)
        other = [{"id": "x", "kind": "hashes", "url": "https://github.com/assoechap/stalkerware-indicators/raw/master/x"}]
        self.assertIsNotNone(echap_gate(other, True))     # and however its address is written
        self.assertIsNotNone(echap_source_error(other, ECHAP_FIXTURE_COMMIT))
        self.assertIsNone(echap_gate([], True))           # nothing of it is published: nothing to stop
        self.assertIsNone(echap_gate([], False))

    def test_real_files_pass_the_gate(self):
        why = echap_gate(real_sources(), echap_victim_safety_open())
        self.assertIsNone(why, why)

    def test_real_card_with_the_source_put_back_is_red_while_open(self):
        self.assertEqual(echap_victim_safety_open(),
                         echap_gate(real_sources() + [ECHAP_FIXTURE], echap_victim_safety_open()) is not None)

    def test_marker_self_test(self):
        item = f"  - {VICTIM_ID} Seguridad de víctimas: texto (otra redacción).\n"
        card = ("{decoy}\n" + CARD_HEADING + "\n- Fuente: y\n{marker}\n- **Condiciones abiertas** (x):\n"
                "  - (f) otra.\n{item}- Veredicto: z\n\n### siguiente\n")
        good = {"decoy": "", "marker": "- Seguridad de las víctimas: abierta", "item": item}

        def state(**kw):
            return victim_safety_state(card.format(**{**good, **kw}))

        self.assertEqual("abierta", state())
        self.assertEqual("cerrada", state(marker="- Seguridad de las víctimas: cerrada", item=""))
        old_card = "### echap-stalkerware-hashes-old\n- Seguridad de las víctimas: cerrada\n"
        for name, kw in (
                ("reworded value", {"marker": "- Seguridad de las víctimas: pendiente"}),
                ("reworded line", {"marker": "- Seguridad de las víctimas — abierta"}),
                ("no list dash", {"marker": "Seguridad de las víctimas: abierta"}),
                ("old item wording", {"marker": "- Seguridad de víctimas de *stalkerware*: abierta"}),
                ("two markers", {"marker": "- Seguridad de las víctimas: abierta\n- Seguridad de las víctimas: cerrada"}),
                ("missing", {"marker": ""}),
                # A decoy card earlier in the file, with a «cerrada» marker of its own.
                ("decoy card, prefix heading", {"decoy": old_card}),
                ("decoy marker outside the card", {"decoy": "### otra\n- Seguridad de las víctimas: cerrada\n"}),
                # Marked «cerrada» while an item, even reworded, still carries the id.
                ("closed but item listed", {"marker": "- Seguridad de las víctimas: cerrada"}),
                ("closed, item reworded", {"marker": "- Seguridad de las víctimas: cerrada",
                                           "item": f"  - {VICTIM_ID} otra frase muy distinta.\n"}),
                # Marked «abierta» but the item is gone.
                ("open but item missing", {"item": ""})):
            with self.assertRaises(AssertionError, msg=name):
                state(**kw)
        # The heading must occur exactly once, as a whole line.
        with self.assertRaises(AssertionError):
            victim_safety_state(card.format(**good) + CARD_HEADING + "\n")
        with self.assertRaises(AssertionError):
            victim_safety_state(card.format(**good).replace(CARD_HEADING, CARD_HEADING + "-v2"))
        # A broken marker fails the real gate, with an Echap source or without one.
        for sources in ([], [ECHAP_FIXTURE]):
            with self.assertRaises(AssertionError):
                echap_gate(sources, state(marker="- reworded") == "abierta")


class DomainFiles(unittest.TestCase):
    def check(self, path):
        entries = domains(path)
        self.assertTrue(entries, path.name)
        seen = set()
        for n, d in entries:
            self.assertRegex(d, DOMAIN, f"{path.name}:{n}")
            self.assertNotIn(d, seen, f"{path.name}:{n} duplicate")
            seen.add(d)
        return seen

    def test_own_lists_and_never_block(self):
        ads = self.check(ROOT / "data" / "lists" / "ads.txt")
        trackers = self.check(ROOT / "data" / "lists" / "trackers.txt")
        never = self.check(ROOT / "data" / "never-block.txt")
        for required in ("github.com", "api.github.com", "raw.githubusercontent.com", "f-droid.org",
                         "connectivitycheck.gstatic.com", "wikipedia.org", "api.pwnedpasswords.com"):
            self.assertIn(required, never)
        self.assertFalse(ads & trackers)
        for d in ads | trackers:
            labels = d.split(".")
            for i in range(len(labels) - 1):
                self.assertNotIn(".".join(labels[i:]), never, d)

    def test_hashes_allow_file(self):
        # Same rule as `korin lists build --hashes-allow`: lowercase SHA-256 or comment.
        path = ROOT / "data" / "hashes-allow.txt"
        text = path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: Apache-2.0", text)
        for n, line in domains(path):
            self.assertRegex(line, r"^[0-9a-f]{64}$", f"hashes-allow.txt:{n}")

    def check_trackers_doc(self, doc):
        # The format rules, exactly as the engine applies them when it opens a scan context (check_trackers_format),
        # then data-quality rules for the repository's own files: at least one signature, no blank name, no `;` in a
        # prefix (a DEX descriptor ends at its `;`).
        check_trackers_format(doc)
        self.assertTrue(doc["trackers"])
        for t in doc["trackers"]:
            self.assertTrue(t["name"].strip(), t["id"])
            for prefix in t["prefixes"]:
                self.assertRegex(prefix, r"^L[^;]+/$", f"{t['id']}: {prefix}")

    def test_trackers_shared_fixtures_agree(self):
        # fixtures/json/trackers/ is shared with the engine (trackers.rs) and the app
        # (TrackerSignaturesTest.kt): accept-*.json accepted, reject-*.json rejected, by every reader.
        wrong = []
        files = sorted((ROOT / "fixtures" / "json" / "trackers").iterdir())
        self.assertGreaterEqual(len(files), 60)
        for f in files:
            self.assertRegex(f.name, r"^(accept|reject)-.*\.json$")
            try:
                read_trackers(f.read_bytes())
                accepted = True
            except ValueError:
                accepted = False
            if accepted != f.name.startswith("accept-"):
                wrong.append(f.name)
        self.assertEqual(wrong, [])

    def test_trackers_json_license_and_ids(self):
        self.check_trackers_doc(read_trackers((ROOT / "data" / "trackers.json").read_bytes()))
        # The APK asset is read with a 1 MiB cap (TrackerSignatures).
        self.assertLessEqual((ROOT / "data" / "trackers.json").stat().st_size, 1 << 20)

    def test_debug_merge_with_the_e2e_signature_stays_valid(self):
        # Plan 5b Task 7: the debug APK's asset is data/trackers.json plus android/e2e-target/tracker.json
        # (Gradle task mergeDebugTrackers). The merged document must still pass the engine's rules, and the e2e
        # entry must never shadow a real signature.
        doc = read_trackers((ROOT / "data" / "trackers.json").read_bytes())
        extra_doc = read_trackers((ROOT / "android" / "e2e-target" / "tracker.json").read_bytes())
        self.check_trackers_doc(extra_doc)
        self.assertEqual(len(extra_doc["trackers"]), 1)
        extra = extra_doc["trackers"][0]
        self.assertEqual(extra["id"], "e2e-test")
        self.assertEqual(extra["prefixes"], ["Lio/github/egt17baa/e2etarget/tracker/"])
        self.assertIn(extra["category"], {"ads", "analytics", "crash", "marketing"})
        self.assertNotIn(extra["id"], {t["id"] for t in doc["trackers"]})
        # mergeDebugTrackers writes only these keys and fails the build on any other (Task 7c carry).
        for t in doc["trackers"] + extra_doc["trackers"]:
            self.assertEqual(set(t), {"id", "name", "category", "prefixes"}, t["id"])
        doc["trackers"] = sorted(doc["trackers"] + [extra], key=lambda t: t["id"])
        self.check_trackers_doc(doc)

    def test_trackers_doc_limits_match_the_reply(self):
        def doc(ids):
            return {"format": 1, "license": "Apache-2.0", "trackers": [
                {"id": i, "name": "N", "category": "ads", "prefixes": [f"Lp{n}/"]}
                for n, i in enumerate(ids)]}
        self.check_trackers_doc(doc(["a" * 64]))
        self.check_trackers_doc(doc([f"t{n}" for n in range(256)]))
        for bad in (doc(["a" * 65]), doc([f"t{n}" for n in range(257)])):
            with self.assertRaises(ValueError):
                self.check_trackers_doc(bad)

    def test_every_id_has_provenance(self):
        # Opinion docs/legal/dictamenes/2026-12-08-firmas-de-rastreadores.md, condition 4: each
        # signature names the vendor's own documentation page it was written from.
        doc = strict_json((ROOT / "data" / "trackers.json").read_bytes())
        rows = {}
        text = (ROOT / "docs" / "legal" / "firmas-de-rastreadores.md").read_text(encoding="utf-8")
        for line in text.splitlines():
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            m = re.match(r"^`([a-z0-9-]+)`$", cells[0]) if len(cells) == 6 else None
            if m:
                self.assertNotIn(m.group(1), rows, f"{m.group(1)} listed twice")
                rows[m.group(1)] = cells
        self.assertEqual(set(rows), {t["id"] for t in doc["trackers"]})
        for t in doc["trackers"]:
            _, name, category, prefixes, url, date = rows[t["id"]]
            self.assertEqual(name, t["name"], t["id"])
            self.assertEqual(category, t["category"], t["id"])
            self.assertEqual(re.findall(r"`(L[^`]+/)`", prefixes), t["prefixes"], t["id"])
            # One or more vendor pages, each as an autolink: <https://…>.
            self.assertRegex(url, r"^<https://[^ <>]+>(, <https://[^ <>]+>)*$", t["id"])
            self.assertRegex(date, r"^\d{4}-\d{2}-\d{2}$", t["id"])

    def test_own_lists_have_license_header(self):
        for name in ("ads.txt", "trackers.txt"):
            head = (ROOT / "data" / "lists" / name).read_text(encoding="utf-8")[:600]
            self.assertIn("Apache-2.0", head)
            self.assertIn("Inclusion criterion", head)


# --- Plan 5c Task 14: the checker's own data (docs/legal/datos-propios-comprobador.md) -----------------------------

CHECKER_REGISTER = ROOT / "docs" / "legal" / "datos-propios-comprobador.md"
# The six own text files of the checker, Apache-2.0 with an SPDX header (data/marcas.json admits no comment).
CHECKER_TEXT_FILES = ("acortadores.txt", "acortadores-exactos.txt", "alojamientos.txt", "alojamientos-exactos.txt",
                      "no-precaucion.txt", "parametros-de-rastreo.txt")
# Each own caution list and the `korin lists build` argument that brings it into the published list.
OWN_CAUTION_ARGS = (("acortadores.txt", "--own shorteners=data/acortadores.txt"),
                    ("acortadores-exactos.txt", "--own-exact shorteners=data/acortadores-exactos.txt"),
                    ("alojamientos.txt", "--own hosting=data/alojamientos.txt"),
                    ("alojamientos-exactos.txt", "--own-exact hosting=data/alojamientos-exactos.txt"))
# Neutral list of brand ids the file must carry, each with a name (Task 10b checks the same ids).
MUST_HAVE_BRANDS = ("correos", "seur", "mrw", "dhl", "bbva", "santander", "caixabank")
# FP-4 (amendment 73): the output gate fails without any of these in the compiled `shorteners` list.
MUST_HAVE_SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly", "t.ly",
                        "tr.ee")
# The limits of korin-core check::limits and check::data, copied.
MAX_BRANDS_JSON_BYTES, MAX_BRANDS, MAX_BRAND_TOKENS, MAX_BRAND_DOMAINS, MAX_BRAND_ID_BYTES = 256 * 1024, 500, 32, 256, 64
MIN_BRAND_TOKEN_CHARS, MAX_LABEL_BYTES = 3, 63
MAX_BRAND_NAMES, MAX_BRAND_NAME_BYTES, MAX_BRAND_NAME_WORDS, MIN_BRAND_NAME_CHARS = 16, 64, 4, 3
MAX_PARAMS_BYTES, MAX_PARAMS_LINES, MAX_PARAM_BYTES = 64 * 1024, 1000, 64
CAUTION_KINDS = ("shorteners", "hosting")
# Words that name a service, not a brand: never a brand token on its own, or every
# `<word>-<anything>` host of any business would raise brand_in_domain. Compound tokens (`bookingcom`) are fine.
# The only tokens of 3 characters (each matches only as an exact whole part); `ups` and `ing` are
# parts of ordinary names and stay out. A new one needs a review.
THREE_LETTER_TOKENS = ("dhl", "mrw", "gls", "dgt")
# Forcing lists of Task 14: common words and places, lowercase without accents. A name
# that folds to one of them goes in names_cased, as people write it (with a second word it is free, in names); in
# capitals only the acronyms that are also words.
COMMON_WORDS = ROOT / "scripts" / "testdata" / "palabras_corrientes.txt"
PLACES = ROOT / "scripts" / "testdata" / "lugares.txt"
ACRONYM_WORDS = ("ing", "ups", "once", "dia")
# Counsel's conditions for public bodies, health, rail, airports and metros, as written in
# the register's header and in NOTICE (e6ec990).
BRAND_CRITERION = ("entidades, públicas o privadas, a las que suelen nombrar los mensajes sobre los que avisan las "
                   "autoridades de ciberseguridad o las propias entidades")
BRAND_DISCLAIMER = ("Los nombres y dominios de `data/marcas.json` se usan solo para reconocer cuándo un mensaje nombra a "
                    "una entidad con un enlace que no es suyo. Figurar en él no implica aval ni valoración de la "
                    "entidad, ni ninguna relación entre ella y EgtKorin.")
NOTICE_BRAND_DISCLAIMER = ("The names and domains in data/marcas.json are used only to recognise when a message names an "
                           "entity with a link that is not its own. Being listed there implies no endorsement or "
                           "assessment of the entity, and no relationship between it and EgtKorin.")
BRAND_KINDS = ("empresa", "organismo")
# Words that would give a reason for one entity (counsel §9.4): never in the register.
# The four kinds of homonym, each named in its register row, and the field's sentences in
# the method and above the table.
HOMONYM_OTHER_HOLDER = "otro titular con el mismo nombre"
HOMONYM_OWN_USER_PAGES = "dominio del propio titular para páginas de sus usuarios"
HOMONYM_OWN_SHORT_LINKS = "dominio del propio titular para enlaces cortos"
HOMONYM_STATE_REGISTRY = "nombre bajo un registro reservado a un Estado"
OWN_SITE_ON_HOSTING_SOURCE = ("es un sitio propio del titular cuya función no es alojar páginas de otros; el nombre "
                              "figura también en una fuente de alojamientos")
HOMONYMS_METHOD_SENTENCE = ("un dominio que no figura como oficial y es de uno de estos cuatro tipos: de otro titular con "
                            "el mismo nombre (un ayuntamiento, un periódico, el servicio postal de otro país); del propio "
                            "titular para páginas de sus usuarios (`paypal.me`, `t.me`); del propio titular para enlaces "
                            "cortos (`apple.news`); o un nombre bajo un registro reservado a un Estado (`.mil`), caso en "
                            "el que la fila no afirma quién es el titular.")
HOMONYMS_SENTENCE = ("Dominios de otro titular con el mismo nombre, del propio titular para páginas de sus usuarios o para "
                     "enlaces cortos, o nombres bajo un registro reservado a un Estado (punto 6 del método).")
# The holders' own hosts for their users' pages, homonyms of their brand; those the provider shows as user pages
# are also exact user-content hosts.
OWN_USER_PAGE_HOMONYMS = {"paypal.me": ("paypal", True), "telegram.me": ("telegram", True), "t.me": ("telegram", True),
                          "telegram.dog": ("telegram", True)}
REASON_WORDS = ("hackead", "fuga", "filtraci", "suplantad", "brecha")
SERVICE_LABELS = ("booking", "outlook", "mail", "drive", "pay", "login", "account", "cloud", "office", "store", "shop",
                  "maps")


def _name_alnum(c):
    return c.isalpha() or c in "0123456789"


def brand_name_shape_ok(name):
    """The rules every name follows, in `names` or `names_cased` (check::data::valid_name_shape)."""
    words = name.split(" ")
    return (len(name.encode("utf-8")) <= MAX_BRAND_NAME_BYTES and len(words) <= MAX_BRAND_NAME_WORDS
            and all(words) and all(_name_alnum(c) or c in " -'.&" for c in name)
            and sum(map(_name_alnum, name)) >= MIN_BRAND_NAME_CHARS)


CONFUSABLES = ROOT / "core" / "crates" / "korin-core" / "data" / "confusables.txt"
# check::confusables FOLD, copied: the base letter of each code point of U+00C0-U+017F, or `_`.
_LATIN_FOLD = ("AAAAAA_CEEEEIIII_NOOOOO__UUUUY__aaaaaa_ceeeeiiii_nooooo__uuuuy_y"
               "AaAaAaCcCcCcCcDd__EeEeEeEeEeGgGgGgGgHh__IiIiIiIiI___JjKk_LlLlLl_"
               "___NnNnNn___OoOoOo__RrRrRrSsSsSsSsTtTt__UuUuUuUuUuUuWwYyYZzZzZz_")
_ZERO_WIDTH = {0xAD, 0x34F, 0x2060, 0xFEFF} | set(range(0x180B, 0x1810)) | set(range(0x200B, 0x200E)) | set(
    range(0xFE00, 0xFE10))
_PROTOTYPES = None


def _push_lower(c, prototype):
    """check::confusables::push_lower: `c` ASCII-lower-cased, through the prototype of the lowered letter if any."""
    if not ("A" <= c <= "Z"):
        return c
    p = prototype(c.lower())
    return "".join(x.lower() if x.isascii() else x for x in p) if p is not None else c.lower()


def _prototypes():
    global _PROTOTYPES
    if _PROTOTYPES is None:
        raw = {}
        for line in CONFUSABLES.read_text(encoding="utf-8").splitlines():
            if line.startswith("#") or not line.strip():
                continue
            fields = [f.strip() for f in line.split("#", 1)[0].split(";")]
            source = chr(int(fields[0], 16))
            if source not in raw:
                raw[source] = "".join(chr(int(h, 16)) for h in fields[1].split())
        _PROTOTYPES = {src: "".join(_push_lower(t, raw.get) for t in target) for src, target in raw.items()}
    return _PROTOTYPES


def skeleton(s):
    """check::confusables::skeleton, copied."""
    table, out = _prototypes(), []
    for c in s:
        i = ord(c) - 0xC0
        if 0 <= i < len(_LATIN_FOLD) and _LATIN_FOLD[i] != "_":
            c = _LATIN_FOLD[i]
        p = table.get(c)
        out.append(p if p is not None else _push_lower(c, table.get))
    return "".join(out)


def fold_for_match(s):
    """check::fold::fold_for_match, copied: two names that fold the same are the same name for the matcher. Lowercase
    comes from Python's own Unicode database, so a few letters newer than it (added in Unicode 16 to 18, none in a
    brand name) may fold differently from the core; every other code point of confusables.txt folds the same
    (checked against the core on 2026-12-20)."""
    lower = "".join(c.lower() for c in s if ord(c) not in _ZERO_WIDTH)
    return skeleton(lower).lower()


def brand_names_error(names, names_cased):
    """None if `names` and `names_cased` of one brand follow check::data::folded_names, else the reason."""
    if len(names) > MAX_BRAND_NAMES or len(names_cased) > MAX_BRAND_NAMES:
        return "more than %d names in one list" % MAX_BRAND_NAMES
    seen = set()
    for n in list(names) + list(names_cased):
        if not isinstance(n, str) or not brand_name_shape_ok(n):
            return "bad name %r" % n
        if fold_for_match(n) in seen:
            return "repeated name %r" % n
        seen.add(fold_for_match(n))
    for n in names_cased:
        if not n[0].isupper():
            return "%r: a names_cased name starts with an uppercase letter" % n
    return None


def _normalised_domain(d):
    """`d` as crate::domain::normalize leaves it: lowercase ASCII labels, two or more, not an IPv4 literal."""
    return (isinstance(d, str) and d.isascii() and d == d.lower() and "." in d and DOMAIN.match(d) is not None
            and not all(label.isdigit() for label in d.split(".")))


def check_brands_doc(raw):
    """data/marcas.json read with the rules of check::data::parse_brands. ValueError on the first one broken."""
    if len(raw) > MAX_BRANDS_JSON_BYTES:
        raise ValueError("larger than %d bytes" % MAX_BRANDS_JSON_BYTES)
    doc = strict_json(raw)
    if not isinstance(doc, dict) or set(doc) != {"version", "brands"}:
        raise ValueError("root: an object with exactly version, brands")
    if not _int(doc["version"]) or doc["version"] != 1:
        raise ValueError("version: the integer 1")
    brands = doc["brands"]
    if not isinstance(brands, list) or not 1 <= len(brands) <= MAX_BRANDS:
        raise ValueError("brands: an array of 1 to %d" % MAX_BRANDS)
    ids, folded = set(), {}
    for i, b in enumerate(brands):
        if not isinstance(b, dict) or not {"id", "tokens", "domains"} <= set(b) <= {
                "id", "tokens", "domains", "homonyms", "names", "names_cased"}:
            raise ValueError("brand %d: id, tokens, domains and optional homonyms, names, names_cased" % i)
        bid = b["id"]
        if (not isinstance(bid, str) or not 1 <= len(bid) <= MAX_BRAND_ID_BYTES
                or not re.fullmatch(r"[a-z0-9-]+", bid) or bid in ids):
            raise ValueError("brand %d: bad or repeated id" % i)
        ids.add(bid)
        for field, cap, ok in (
                ("tokens", MAX_BRAND_TOKENS, lambda t: isinstance(t, str) and re.fullmatch(
                    r"[a-z0-9]{%d,%d}" % (MIN_BRAND_TOKEN_CHARS, MAX_LABEL_BYTES), t)),
                ("domains", MAX_BRAND_DOMAINS, _normalised_domain)):
            items = b[field]
            if (not isinstance(items, list) or not 1 <= len(items) <= cap or not all(map(ok, items))
                    or len(set(items)) != len(items)):
                raise ValueError("brand %s: bad %s" % (bid, field))
        homonyms = b.get("homonyms", [])
        if (not isinstance(homonyms, list) or len(homonyms) > MAX_BRAND_DOMAINS
                or not all(map(_normalised_domain, homonyms)) or len(set(homonyms)) != len(homonyms)
                or set(homonyms) & set(b["domains"])):
            raise ValueError("brand %s: bad homonyms" % bid)
        names, cased = b.get("names", []), b.get("names_cased", [])
        if not isinstance(names, list) or not isinstance(cased, list):
            raise ValueError("brand %s: names and names_cased are arrays" % bid)
        why = brand_names_error(names, cased)
        if why:
            raise ValueError("brand %s: %s" % (bid, why))
        for n in names + cased:
            other = folded.setdefault(fold_for_match(n), (bid, n))
            if other[0] != bid:
                raise ValueError("brand %s: name %r folds as name %r of brand %s (SharedName)" % (
                    bid, n, other[1], other[0]))
    return doc


def check_params_text(text):
    """A tracking parameter list read with the rules of check::data::parse_tracking_params: the entries, in order.
    ValueError on the first rule broken."""
    if len(text.encode("utf-8")) > MAX_PARAMS_BYTES:
        raise ValueError("larger than %d bytes" % MAX_PARAMS_BYTES)
    entries, seen = [], set()
    for n, raw in enumerate(text.removeprefix("\ufeff").splitlines(), 1):
        if n > MAX_PARAMS_LINES:
            raise ValueError("more than %d lines" % MAX_PARAMS_LINES)
        entry = raw.split("#", 1)[0].strip(" \t\r\f")
        if not entry:
            continue
        name = entry[:-1] if entry.endswith("*") else entry
        if not re.fullmatch(r"[a-z0-9_.-]{1,%d}" % MAX_PARAM_BYTES, name):
            raise ValueError("line %d: bad parameter" % n)
        if entry in seen:
            raise ValueError("line %d: repeated parameter" % n)
        seen.add(entry)
        entries.append(entry)
    if not entries:
        raise ValueError("no entry")
    return entries


def register_rows(section):
    """The rows of one `## ` section of datos-propios-comprobador.md: every cell of each table row whose first cell
    is a backticked value."""
    text = CHECKER_REGISTER.read_text(encoding="utf-8")
    start = text.index("\n## " + section)
    end = text.find("\n## ", start + 1)
    rows = []
    for line in text[start:end if end != -1 else len(text)].splitlines():
        # A cell may hold a literal page title with `|`, escaped as `\|` (Markdown).
        cells = [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]
        if line.startswith("|") and re.fullmatch(r"`[^`]+`", cells[0]):
            rows.append([c.strip("`") if re.fullmatch(r"`[^`]+`", c) else c for c in cells])
    return rows


def assert_checked(test, url, date, what):
    test.assertRegex(url, r"^<https://[^ <>]+>$", what)
    test.assertRegex(date, r"^\d{4}-\d{2}-\d{2}$", what)


class CheckerOwnData(unittest.TestCase):
    """Plan 5c Task 14: data/marcas.json, data/acortadores.txt, data/alojamientos.txt, data/alojamientos-exactos.txt,
    data/no-precaucion.txt and data/parametros-de-rastreo.txt, each entry checked on its owner's own web page."""

    def brands(self):
        return check_brands_doc((ROOT / "data" / "marcas.json").read_bytes())["brands"]

    def own(self, name):
        return [d for _, d in domains(ROOT / "data" / name)]

    def test_brands_validate_with_core_rules(self):
        self.brands()
        # The checker itself: a file outside any rule is refused whole.
        good = b'{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"]}]}'
        check_brands_doc(good)
        # A token of 3 characters is accepted (it matches only as an exact whole part).
        check_brands_doc(good.replace(b'"ejemplo"]', b'"ejm"]', 1))
        # Optional homonyms, domains of another holder with the same name.
        with_homonyms = good.replace(b'"domains"', b'"homonyms":["ejemplo.example"],"domains"')
        check_brands_doc(with_homonyms)
        for bad in (good.replace(b'"ejemplo"]', b'"ej"]', 1), good.replace(b"ejemplo.test", b"Ejemplo.test"),
                    good.replace(b'"version":1', b'"version":2'), good.replace(b'"id"', b'"logo":"x","id"'),
                    good.replace(b'"brands":[{', b'"brands":[{"id":"ejemplo","tokens":["ejemplo"],'
                                 b'"domains":["ejemplo.test"]},{'),
                    with_homonyms.replace(b"ejemplo.example", b"ejemplo.test"),
                    with_homonyms.replace(b"ejemplo.example", b"Ejemplo.example"),
                    with_homonyms.replace(b"ejemplo.example", b"example"),
                    with_homonyms.replace(b'"ejemplo.example"', b'"ejemplo.example","ejemplo.example"'),
                    with_homonyms.replace(b'["ejemplo.example"]', b'"ejemplo.example"')):
            with self.assertRaises(ValueError, msg=bad):
                check_brands_doc(bad)

    def test_brands_names_follow_core_rules(self):
        # The rules of names / names_cased (check::data::folded_names), copied. There is no longer «a name of
        # four letters or fewer goes in names_cased, in capitals»: a short name is welcome in names.
        for names, cased in ((["Ejemplo"], []), ([], ["EJM"]), (["Banco Ejemplo"], ["Ejemplo"]),
                             (["eJemplo", "Paquetix Express"], ["Ejemplo & Co."]), ([], ["EJM."]), (["EJM"], []),
                             (["Ejem"], []), ([], ["Ejm"])):
            self.assertIsNone(brand_names_error(names, cased), (names, cased))
        for names, cased in (([], ["ejemplo"]), (["Ejemplo", "ejemplo"], []), (["Ejemplo"], ["EJEMPLO"]),
                             (["Ejemplo", "Ejémplo"], []), (["Ejemplo", "\u0415jemplo"], []),
                             (["Ejemplo  Uno"], []), ([" Ejemplo"], []), (["Uno Dos Tres Cuatro Cinco"], []),
                             (["Ejemplo!"], []), (["a" * 65], []), (["Ej"], []),
                             (["Ejemplo%d" % i for i in range(17)], [])):
            self.assertIsNotNone(brand_names_error(names, cased), (names, cased))
        for b in self.brands():
            self.assertIsNone(brand_names_error(b.get("names", []), b.get("names_cased", [])), b["id"])

    def test_shared_name_refuses_the_whole_file(self):
        # check::data::parse_brands, SharedName: two brands whose names fold the same (fold_for_match) would both be
        # named by one message; the file is refused, and the message shows the pair.
        two = ('{"version":1,"brands":[{"id":"uno","tokens":["uno1"],"domains":["uno.test"],"names":["Paquetix"]},'
               '{"id":"dos","tokens":["dos2"],"domains":["dos.test"],"names_cased":["%s"]}]}')
        check_brands_doc((two % "Paquetix Norte").encode())
        for clash in ("PAQUETIX", "Páquetix", "\u0420aquetix"):
            with self.assertRaises(ValueError, msg=clash) as caught:
                check_brands_doc((two % clash).encode())
            message = str(caught.exception)
            for words in ("uno", "dos", "Paquetix"):
                self.assertIn(words, message)

    def test_fold_for_match_follows_the_core(self):
        # check::fold tests, copied: case, accents of U+00C0-U+017F, widths, zero-width, look-alikes of other scripts.
        for s in ("paquetix", "PAQUETIX", "Páquetix", "PÁQUETIX",
                  "\uFF30\uFF21\uFF31\uFF35\uFF25\uFF34\uFF29\uFF38", "Paque\u200Btix", "Paque\u00ADtix\uFE0F"):
            self.assertEqual(fold_for_match(s), fold_for_match("paquetix"), s)
        self.assertEqual(fold_for_match("Ñandú Envíos"), fold_for_match("nandu envios"))
        self.assertNotEqual(fold_for_match("paquetix"), fold_for_match("paquetis"))
        self.assertNotEqual(fold_for_match("Ejemplo Norte"), fold_for_match("Ejemplo"))
        self.assertEqual(fold_for_match("\u0440\u0430\u0443\u0440\u0430l"), fold_for_match("paypal"))
        for s in ("Páquetix", "\u0415J\u0415\u041cPLO", "Paque-tix S.A. & D'Ejemplo", "Ñandú"):
            self.assertEqual(fold_for_match(fold_for_match(s)), fold_for_match(s), s)

    def homonym_kinds(self, rows=None):
        restricted = check_restricted_text((ROOT / "data" / "sufijos-restringidos.txt").read_text(encoding="utf-8"))
        kinds = {}
        for cells in register_rows("Homónimos") if rows is None else rows:
            self.assertEqual(len(cells), 5, cells)
            found = [k for k in (HOMONYM_OTHER_HOLDER, HOMONYM_OWN_USER_PAGES, HOMONYM_OWN_SHORT_LINKS,
                                 HOMONYM_STATE_REGISTRY) if k in cells[4]]
            self.assertEqual(len(found), 1, "%s: one kind of homonym" % cells[1])
            if found[0] == HOMONYM_STATE_REGISTRY:
                self.assertTrue(under_restricted_suffix(cells[1], restricted),
                                "%s: not under a suffix of data/sufijos-restringidos.txt" % cells[1])
            kinds[(cells[0], cells[1])] = found[0]
        return kinds

    def test_no_homonym_is_a_public_suffix_or_listed_except_own_user_pages(self):
        # A homonym silences one brand's host signals under it: never a public suffix (it would cover every site
        # registered under it) and never a shortener or hosting entry (those keep their own signals). The one exception
        # is an exact user-content host that is the holder's own domain for its users' pages.
        forbidden = set(self.own("acortadores.txt")) | set(self.own("acortadores-exactos.txt")) | set(
            self.own("alojamientos.txt"))
        exact = set(self.own("alojamientos-exactos.txt"))
        kinds = self.homonym_kinds()
        homonyms = sorted((b["id"], h) for b in self.brands() for h in b.get("homonyms", []))
        for bid, h in homonyms:
            labels = h.split(".")
            for i in range(len(labels) - 1):
                s = ".".join(labels[i:])
                self.assertNotIn(s, forbidden, "%s: %s" % (bid, h))
                if s in exact:
                    self.assertEqual(s, h, "%s: %s is under an exact user-content host" % (bid, h))
                    self.assertEqual(kinds.get((bid, h)), HOMONYM_OWN_USER_PAGES,
                                     "%s: %s, an exact user-content host, is the holder's own" % (bid, h))
        psl = os.environ.get("KORIN_PSL_DAT")
        if not psl:
            self.skipTest("set KORIN_PSL_DAT to a downloaded public_suffix_list.dat to check the PSL too")
        rules = set()
        for line in Path(psl).read_text(encoding="utf-8").splitlines():
            rule = line.split("//", 1)[0].strip()
            if rule:
                rules.add(".".join(lab.encode("idna").decode("ascii") if not lab.isascii() else lab
                                   for lab in rule.lower().split(".")))
        for bid, h in homonyms:
            parent = h.split(".", 1)[1]
            self.assertFalse(h in rules or "*." + parent in rules, "%s: %s is a public suffix" % (bid, h))

    def test_the_holders_own_short_link_domain_is_a_homonym(self):
        # An upstream shorteners source lists it, so it is not official (the build would drop it from
        # the shorteners list, rule c3). The own files: test_brand_domain_is_not_a_shortener_or_hosting_entry.
        self.assertNotIn("apple.news", {d for b in self.brands() for d in b["domains"]})
        self.assertEqual(self.homonym_kinds().get(("apple", "apple.news")), HOMONYM_OWN_SHORT_LINKS)

    def test_a_state_registry_homonym_is_under_a_restricted_suffix(self):
        # The fourth kind only for a name under a suffix of data/sufijos-restringidos.txt.
        self.assertEqual(self.homonym_kinds().get(("docusign", "docusign.mil")), HOMONYM_STATE_REGISTRY)

        def row(name):
            return [["ejemplo", name, "<https://ejemplo.test/>", "2026-12-22", HOMONYM_STATE_REGISTRY + ": …"]]

        for good in ("ejemplo.mil", "sede.ejemplo.mil", "ejemplo.gob.es"):
            self.assertEqual(self.homonym_kinds(row(good)), {("ejemplo", good): HOMONYM_STATE_REGISTRY})
        for bad in ("ejemplo.com", "mil.ejemplo.com", "ejemplo.mil.com", "ejemplomil", "mil", "gob.es",
                    "ejemplo.gob.com"):
            with self.assertRaisesRegex(AssertionError, "not under a suffix", msg=bad):
                self.homonym_kinds(row(bad))

    def test_official_names_on_a_hosting_source_are_the_named_ones(self):
        # Such a name is official only when it is the holder's own site whose
        # function is not to host pages, files or short links of others, and its row says so. A new one goes
        # for review first.
        said = {(c[0], c[1]) for c in register_rows("Marcas") if OWN_SITE_ON_HOSTING_SOURCE in c[4]}
        self.assertEqual(said, {("amazon", "amazon.se")})
        self.assertIn("amazon.se", {d for b in self.brands() for d in b["domains"]})

    def test_an_app_association_file_never_stands_alone(self):
        # The file is public and can be copied; the row also names a datum the holder controls.
        rows = [c for c in register_rows("Marcas") if "fichero de asociación" in c[4]]
        self.assertTrue(rows)
        for c in rows:
            self.assertRegex(c[4], r"; además, .*(certificado de los registros públicos|servidores de nombres propios)",
                             c[1])

    def test_must_have_brands_have_names(self):
        by_id = {b["id"]: b for b in self.brands()}
        for bid in MUST_HAVE_BRANDS:
            self.assertIn(bid, by_id)
            self.assertTrue(by_id[bid].get("names") or by_id[bid].get("names_cased"), bid)

    def test_every_brand_entry_has_a_checked_source(self):
        rows = {}
        for cells in register_rows("Marcas"):
            self.assertEqual(len(cells), 5, cells)
            bid, domain, url, date, _ = cells
            self.assertNotIn((bid, domain), rows, "listed twice")
            rows[(bid, domain)] = (url, date)
            assert_checked(self, url, date, domain)
        pairs = {(b["id"], d) for b in self.brands() for d in b["domains"]}
        self.assertEqual(set(rows), pairs)

    def test_own_lists_are_normalised_domains(self):
        for name in ("acortadores.txt", "acortadores-exactos.txt", "alojamientos.txt", "alojamientos-exactos.txt"):
            entries = self.own(name)
            self.assertTrue(entries, name)
            self.assertEqual(len(entries), len(set(entries)), name)
            for d in entries:
                self.assertTrue(_normalised_domain(d), "%s: %s" % (name, d))
        seen = set()
        for n, line in domains(ROOT / "data" / "no-precaucion.txt"):
            kind, _, d = line.partition(" ")
            self.assertIn(kind, CAUTION_KINDS, "no-precaucion.txt:%d" % n)
            self.assertTrue(_normalised_domain(d), "no-precaucion.txt:%d" % n)
            self.assertNotIn(line, seen, "no-precaucion.txt:%d" % n)
            seen.add(line)
        # Two lists, two meanings: the same name never in both.
        self.assertFalse(set(self.own("alojamientos.txt")) & set(self.own("alojamientos-exactos.txt")))

    def test_own_list_entries_have_provider_pages(self):
        for section, name in (("Acortadores", "acortadores.txt"), ("Alojamientos", "alojamientos.txt")):
            rows = register_rows(section)
            for cells in rows:
                self.assertEqual(len(cells), 4, cells)
                assert_checked(self, cells[1], cells[2], cells[0])
            self.assertEqual([c[0] for c in rows], self.own(name), section)

    def test_every_exact_hosting_entry_has_a_provider_page(self):
        rows = register_rows("Sitios exactos")
        for cells in rows:
            self.assertEqual(len(cells), 4, cells)
            assert_checked(self, cells[1], cells[2], cells[0])
        self.assertEqual([c[0] for c in rows], self.own("alojamientos-exactos.txt"))

    def test_every_exact_shortener_entry_has_a_provider_page(self):
        # An own shortener entry whose subdomains are the provider's own first-party links (goo.gl:
        # maps.app.goo.gl, photos.app.goo.gl) is exact, so those links are not «enlace acortado».
        rows = register_rows("Acortadores exactos")
        for cells in rows:
            self.assertEqual(len(cells), 4, cells)
            assert_checked(self, cells[1], cells[2], cells[0])
        exact = self.own("acortadores-exactos.txt")
        self.assertEqual([c[0] for c in rows], exact)
        self.assertIn("goo.gl", exact)
        self.assertFalse(set(exact) & set(self.own("acortadores.txt")), "two lists, two meanings")

    def test_own_caution_lists_reach_the_build(self):
        for workflow in ("lists.yml", "lists-dry-run.yml"):
            text = " ".join((ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8").split())
            for name, arg in OWN_CAUTION_ARGS:
                self.assertTrue((ROOT / "data" / name).is_file(), name)
                self.assertIn(arg + " \\", text, "%s: %s" % (workflow, arg))

    def test_must_have_shorteners_are_in_own_list(self):
        own = self.own("acortadores.txt") + self.own("acortadores-exactos.txt")
        paged = {c[0] for c in register_rows("Acortadores") + register_rows("Acortadores exactos")}
        for name in MUST_HAVE_SHORTENERS:
            self.assertIn(name, own)
            self.assertIn(name, paged)

    def test_params_have_vendor_sources(self):
        entries = check_params_text((ROOT / "data" / "parametros-de-rastreo.txt").read_text(encoding="utf-8"))
        rows = register_rows("Parámetros de rastreo")
        for cells in rows:
            self.assertEqual(len(cells), 4, cells)
            assert_checked(self, cells[1], cells[2], cells[0])
        self.assertEqual([c[0] for c in rows], entries)
        # The checker of the list itself.
        self.assertEqual(check_params_text("# c\nutm_*\n fbclid \n"), ["utm_*", "fbclid"])
        for bad in ("UTM_*\n", "a b\n", "fbclid\nfbclid\n", "# only a comment\n", "x" * 65 + "\n"):
            with self.assertRaises(ValueError, msg=bad):
                check_params_text(bad)

    def test_own_data_has_apache_header(self):
        import check_spdx_headers
        for name in CHECKER_TEXT_FILES:
            path = "data/" + name
            self.assertEqual(check_spdx_headers.EXCEPTIONS.get(path), "Apache-2.0", path)
            text = (ROOT / path).read_text(encoding="utf-8")
            self.assertIn("# SPDX-License-Identifier: Apache-2.0", text.splitlines()[:3], path)
            self.assertEqual(check_spdx_headers.problems(path, text), [], path)
        # marcas.json admits no comment: its licence is stated in NOTICE and in its register.
        self.assertNotIn("data/marcas.json", check_spdx_headers.EXCEPTIONS)
        notice = flat((ROOT / "NOTICE").read_text(encoding="utf-8"))
        self.assertTrue("data/*.txt, data/marcas.json" in notice, "NOTICE names data/marcas.json as own data")
        self.assertIn("Apache-2.0", CHECKER_REGISTER.read_text(encoding="utf-8"))

    def test_brand_domain_is_not_a_shortener_or_hosting_entry(self):
        # An official domain in one of these lists would never count as official.
        listed = set(self.own("acortadores.txt")) | set(self.own("acortadores-exactos.txt")) | set(
            self.own("alojamientos.txt")) | set(self.own("alojamientos-exactos.txt"))
        suffixes = set(self.own("acortadores.txt")) | set(self.own("alojamientos.txt"))
        for b in self.brands():
            for d in b["domains"]:
                self.assertNotIn(d, listed, b["id"])
                labels = d.split(".")
                for i in range(1, len(labels) - 1):
                    self.assertNotIn(".".join(labels[i:]), suffixes, "%s: %s" % (b["id"], d))

    def test_no_brand_domain_is_in_a_bundled_danger_list(self):
        # The lists the repository bundles (data/lists/*.txt) and the never-block companion: an official domain is
        # never one of their entries, nor under one (the build would otherwise drop protection or block it).
        bundled = set()
        for path in sorted((ROOT / "data" / "lists").glob("*.txt")):
            bundled |= {d for _, d in domains(path)}
        for b in self.brands():
            for d in b["domains"]:
                labels = d.split(".")
                for i in range(len(labels) - 1):
                    self.assertNotIn(".".join(labels[i:]), bundled, "%s: %s" % (b["id"], d))

    def test_no_token_is_a_service_label(self):
        for b in self.brands():
            for t in b["tokens"]:
                self.assertNotIn(t, SERVICE_LABELS, b["id"])

    def test_three_letter_tokens_are_the_ruled_ones(self):
        for b in self.brands():
            for t in b["tokens"]:
                if len(t) == 3:
                    self.assertIn(t, THREE_LETTER_TOKENS, b["id"])
        tokens = {t for b in self.brands() for t in b["tokens"]}
        for t in THREE_LETTER_TOKENS:
            self.assertIn(t, tokens)
        for t in ("ups", "ing"):
            self.assertNotIn(t, tokens)

    def test_common_word_names_only_in_names_cased(self):
        words = set()
        for path in (COMMON_WORDS, PLACES):
            entries = [w for _, w in domains(path)]
            self.assertTrue(entries, path)
            for w in entries:
                self.assertRegex(w, r"^[a-z]+( [a-z]+)*$", path.name)
            words |= {fold_for_match(w) for w in entries}
        acronyms = {fold_for_match(w) for w in ACRONYM_WORDS}
        self.assertLessEqual(acronyms, words)
        for b in self.brands():
            for n in b.get("names", []):
                self.assertNotIn(fold_for_match(n), words, "%s: %r is a common word or a place: names_cased"
                                 % (b["id"], n))
            for n in b.get("names_cased", []):
                if fold_for_match(n) in acronyms:
                    self.assertEqual(n, n.upper(), "%s: %r, an acronym that is also a word, is written in capitals"
                                     % (b["id"], n))
        # A common word or a place is written as people write it («Correos: su envío…»), never
        # all in capitals; the engine, not the data, keeps «Correos electrónicos: …» from counting as a sender.
        cased = {n for b in self.brands() for n in b.get("names_cased", [])}
        for n in ("Correos", "Santander", "Sabadell", "Booking", "Apple", "ING", "Telefónica", "Metro de Madrid",
                  "Metro Bilbao", "Metro de Sevilla", "Metro de Málaga"):
            self.assertIn(n, cased)
        for n in ("CORREOS", "SANTANDER", "SABADELL", "BOOKING", "APPLE"):
            self.assertNotIn(n, cased)

    def test_every_homonym_has_a_checked_page_and_its_kind(self):
        rows = {}
        for cells in register_rows("Homónimos"):
            self.assertEqual(len(cells), 5, cells)
            bid, domain, url, date, what = cells
            self.assertNotIn((bid, domain), rows, "listed twice")
            rows[(bid, domain)] = url
            assert_checked(self, url, date, domain)
        kinds = self.homonym_kinds()
        self.assertEqual(set(rows), {(b["id"], h) for b in self.brands() for h in b.get("homonyms", [])})
        # The reader's sentence for the field, in the method and in the section.
        text = flat(CHECKER_REGISTER.read_text(encoding="utf-8"))
        self.assertIn(HOMONYMS_METHOD_SENTENCE, text.split("## Marcas")[0].replace("**", ""))
        self.assertIn(HOMONYMS_SENTENCE, text.split("## Homónimos")[1].split("|")[0])
        # The holders' own hosts for their users' pages.
        exact = set(self.own("alojamientos-exactos.txt"))
        for h, (bid, shown_as_user_pages) in OWN_USER_PAGE_HOMONYMS.items():
            self.assertEqual(kinds.get((bid, h)), HOMONYM_OWN_USER_PAGES, h)
            self.assertEqual(h in exact, shown_as_user_pages, h)

    def test_every_brand_domain_has_a_checked_page_and_date(self):
        import datetime
        today = datetime.date.today()
        for bid, domain, url, date, what in register_rows("Marcas"):
            day = datetime.date.fromisoformat(date)
            self.assertTrue(datetime.date(2026, 1, 1) <= day <= today, (domain, date))
            host = url.strip("<>").split("/")[2]
            # The page is served by the domain, or it is the holder's own page that names the domain.
            self.assertTrue(host == domain or host.endswith("." + domain) or domain in what.lower(),
                            "%s %s: %s neither served by the domain nor naming it" % (bid, domain, url))

    def test_no_brand_is_a_natural_person(self):
        rows = register_rows("Entidades")
        kinds = {}
        for cells in rows:
            self.assertEqual(len(cells), 2, cells)
            self.assertNotIn(cells[0], kinds, "listed twice")
            self.assertIn(cells[1], BRAND_KINDS, cells)
            kinds[cells[0]] = cells[1]
        self.assertEqual(set(kinds), {b["id"] for b in self.brands()})

    def test_brand_register_has_the_general_criterion_and_disclaimer(self):
        text = flat(CHECKER_REGISTER.read_text(encoding="utf-8"))
        self.assertEqual(text.count(BRAND_CRITERION), 1, "the criterion, written once")
        self.assertIn(BRAND_DISCLAIMER, text.split("## Método")[0], "the disclaimer, in the register's header")
        lower = text.lower()
        for word in REASON_WORDS:
            self.assertNotIn(word, lower)

    def test_sources_opinion_has_the_brand_criterion(self):
        # The register header's point «Criterio de entrada y descargo», literal, also in §12 of the
        # sources opinion.
        header = CHECKER_REGISTER.read_text(encoding="utf-8").split("## Método")[0]
        point = flat(header.split("- **Criterio de entrada y descargo")[1].split("\n- **")[0])
        self.assertIn(BRAND_CRITERION, point)
        opinion = flat((ROOT / "docs" / "legal" / "fuentes-de-datos.md").read_text(encoding="utf-8"))
        section = opinion.split("## 12. Datos propios del Plan 5c")[1]
        self.assertEqual(section.count("**Criterio de entrada y descargo" + point), 1)

    def test_notice_has_the_brand_disclaimer(self):
        notice = flat((ROOT / "NOTICE").read_text(encoding="utf-8"))
        self.assertEqual(notice.count(NOTICE_BRAND_DISCLAIMER), 1)
        self.assertLess(notice.index("data/marcas.json"), notice.index(NOTICE_BRAND_DISCLAIMER))

    def test_register_states_the_method(self):
        text = flat(CHECKER_REGISTER.read_text(encoding="utf-8"))
        for words in ("una prueba que depende del propio titular", "ClearURLs", "AdGuard", "uso referencial", "Wikidata",
                      "verificación indirecta"):
            self.assertIn(words, text)


FP_HEADER = (
    "# Regla 7: retiradas que decide el proyecto. Una línea: nombre, fecha, referencia y fuentes que lo listaban.\n"
    "# La referencia tiene siempre la forma retirada:<AAAA-MM-DD>-<n> y no dice el motivo. Una línea no es una\n"
    "# valoración del dominio. Sin datos personales.\n"
)
FP_FILES = ("sufijos-restringidos.txt", "falsos-positivos.txt", "plataformas-multiusuario.txt",
            "excepciones-anuncios-rastreo.txt")
# The exceptions file of ads and trackers (exact names, no reason).
EXCEPTIONS_FILE = "excepciones-anuncios-rastreo.txt"
EXCEPTIONS_ARG = "--ads-trackers-exceptions data/" + EXCEPTIONS_FILE
DATE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$")
SOURCE_ID = re.compile(r"^[a-z0-9-]{1,32}$")
# NOTICE's sentence on the project's own data (amendment 70, M-11): the patterns it names.
OWN_DATA_PATTERNS = ("data/lists/*.txt", "data/*.txt", "data/marcas.json", "data/trackers.json", "data/sources.json")
OWN_DATA_SENTENCE = ("The project's own data files (data/lists/*.txt, data/*.txt, data/marcas.json, data/trackers.json "
                     "and data/sources.json, all written by the project) are licensed under the Apache License, "
                     "Version 2.0")


def data_lines(path):
    """The lines of an own file that are not empty and not a `#` comment, with their numbers."""
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip() and not line.lstrip().startswith("#"):
            out.append((n, line))
    return out


def check_restricted_text(text):
    """The rules of data/sufijos-restringidos.txt (korin-cli fp.rs read_restricted), or ValueError."""
    rules = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not re.fullmatch(r"(tld|cc2):[a-z0-9-]{1,63}", line.strip()) or line.strip() in rules:
            raise ValueError(line)
        rules.append(line.strip())
    if not rules:
        raise ValueError("no rule")
    return rules


def under_restricted_suffix(name, rules):
    """True when `name` hangs from a suffix that `rules` (check_restricted_text) lists."""
    labels = name.split(".")
    return ((len(labels) >= 2 and "tld:" + labels[-1] in rules)
            or (len(labels) >= 3 and len(labels[-1]) == 2 and "cc2:" + labels[-2] in rules))


def check_false_positives_text(text):
    """The rules of data/falsos-positivos.txt (fp.rs read_false_positives, without the PSL check), or ValueError."""
    if FP_HEADER not in text:
        raise ValueError("header")
    names = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 4:
            raise ValueError("fields: %r" % line)
        name, date, ref, sources = fields
        m = re.fullmatch(r"retirada:(\d{4}-\d{2}-\d{2})-([1-9]\d{0,8})", ref)
        ids = sources.split(",")
        if (not _normalised_domain(name) or not DATE.match(date) or not m or not DATE.match(m.group(1))
                or not all(SOURCE_ID.match(i) for i in ids) or len(ids) != len(set(ids)) or name in names):
            raise ValueError(line)
        names.append(name)
    return names


def check_tenancy_text(text):
    """The rules of data/plataformas-multiusuario.txt (fp.rs read_tenancy), or ValueError."""
    apexes = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 3:
            raise ValueError("fields: %r" % line)
        apex, url, date = fields
        if ("*" in apex or not _normalised_domain(apex) or "." not in apex or not url.startswith("https://")
                or len(url) <= 8 or any(c.isspace() for c in url) or not DATE.match(date) or apex in apexes):
            raise ValueError(line)
        apexes.append(apex)
    return apexes


class SmsGolden(unittest.TestCase):
    """The owner's message as one template in two languages (Plan 5c Task 24, amendment 73)."""

    def test_golden_sms_is_identical_everywhere(self):
        """The template CheckEndToEndTest.kt fills is, byte for byte, core's sms_golden.txt (which the Rust tests
        include), and it names no real brand: the brand comes from marcas.json when the test runs."""
        golden = (ROOT / "core" / "crates" / "korin-core" / "tests" / "data" / "sms_golden.txt").read_text("utf-8")
        kotlin = (ROOT / "android" / "app" / "src" / "androidTest" / "kotlin" / "io" / "github" / "egt17baa"
                  / "egtkorin" / "check" / "CheckEndToEndTest.kt").read_text("utf-8")
        constant = re.search(r'const val SMS_GOLDEN =((?:\s*"[^"$]*"\s*\+?)+)\n', kotlin)
        self.assertIsNotNone(constant, "SMS_GOLDEN is one constant of plain strings")
        text = "".join(re.findall(r'"([^"]*)"', constant.group(1))).replace("\\n", "\n")
        self.assertNotIn("\\", text)
        self.assertEqual(golden.encode("utf-8"), text.encode("utf-8"))
        self.assertEqual(1, golden.count("{marca}"))
        self.assertEqual(1, golden.count("{parecido}"))


class FalsePositiveControlData(unittest.TestCase):
    """Plan 5c Task FP-1: the own files of the false-positive control of the channel build."""

    def text(self, name):
        return (ROOT / "data" / name).read_text(encoding="utf-8")

    def test_own_fp_files_validate(self):
        self.assertEqual(set(check_restricted_text(self.text("sufijos-restringidos.txt"))),
                         {"tld:gov", "tld:edu", "tld:mil", "tld:int", "cc2:gov", "cc2:gob", "cc2:edu", "cc2:ac"})
        check_false_positives_text(self.text("falsos-positivos.txt"))
        self.assertTrue(self.text("falsos-positivos.txt").startswith("# SPDX-License-Identifier: Apache-2.0\n"
                                                                    + FP_HEADER))
        self.assertTrue(check_tenancy_text(self.text("plataformas-multiusuario.txt")))
        # The checkers themselves.
        line = "empresa.test\t2026-12-20\tretirada:2026-12-20-1\tcert-polska"
        self.assertEqual(check_false_positives_text(FP_HEADER + line + "\n"), ["empresa.test"])
        for bad in (line.rsplit("\t", 1)[0], line.replace("retirada:2026-12-20-1", "aviso-3"),
                    line.replace("2026-12-20\t", "2026-13-20\t"), line + ",cert-polska", "Empresa.test" + line[12:]):
            with self.assertRaises(ValueError, msg=bad):
                check_false_positives_text(FP_HEADER + bad + "\n")
        with self.assertRaises(ValueError):
            check_false_positives_text(line + "\n")
        for bad in ("# none\n", "tld:GOV\n", "gov\n", "tld:gov\ntld:gov\n"):
            with self.assertRaises(ValueError, msg=bad):
                check_restricted_text(bad)
        ok = "platform.test\thttps://platform.test/docs\t2026-12-20\n"
        self.assertEqual(check_tenancy_text(ok), ["platform.test"])
        for bad in ("*.platform.test\thttps://platform.test/\t2026-12-20", "platform.test\thttp://platform.test/\t2026-12-20",
                    "platform.test\thttps://platform.test/", "test\thttps://platform.test/\t2026-12-20"):
            with self.assertRaises(ValueError, msg=bad):
                check_tenancy_text(bad)

    def test_rule7_lines_name_no_platform_or_protected_name(self):
        """Plan 5c Task FP-5c (korin-cli fp.rs check_rule7_names): a line of rule 7 never names an own platform
        (data/alojamientos.txt, data/plataformas-multiusuario.txt) nor a protected name (data/never-block.txt, the
        official domains of data/marcas.json); the build refuses the file otherwise. Upstream `hosting` apexes are
        the build's to check."""
        def names(name):
            return {l.strip() for l in self.text(name).splitlines() if l.strip() and not l.lstrip().startswith("#")}
        forbidden = names("alojamientos.txt") | names("never-block.txt")
        forbidden |= set(check_tenancy_text(self.text("plataformas-multiusuario.txt")))
        brands = _strict_json.loads(self.text("marcas.json").encode("utf-8"))["brands"]
        forbidden |= {d for b in brands for d in b.get("domains", [])}
        self.assertGreater(len(forbidden), 10)
        lines = check_false_positives_text(self.text("falsos-positivos.txt"))
        self.assertEqual(sorted(set(lines) & forbidden), [])

    def test_rule7_reference_has_the_one_neutral_form(self):
        # Amendment 73: one form for every withdrawal, whatever its cause; any other form, a section or a
        # word that would say the cause, invalidates the file.
        line = "empresa.test\t2026-12-20\t%s\tcert-polska\n"
        self.assertEqual(check_false_positives_text(FP_HEADER + line % "retirada:2026-12-20-12"), ["empresa.test"])
        for bad in ("revision-mensual:2026-12-20-1", "retirada:2026-12-20", "retirada:2026-12-20-1-reclamacion",
                    "Retirada:2026-12-20-1", "retirada:2026-12-20-01", "§5.3", "aviso:17"):
            with self.assertRaises(ValueError, msg=bad):
                check_false_positives_text(FP_HEADER + line % bad)

    def test_fp_files_have_apache_header(self):
        import check_spdx_headers
        for name in FP_FILES:
            path = "data/" + name
            self.assertEqual(check_spdx_headers.EXCEPTIONS.get(path), "Apache-2.0", path)
            self.assertEqual(self.text(name).splitlines()[0], "# SPDX-License-Identifier: Apache-2.0", path)
            self.assertEqual(check_spdx_headers.problems(path, self.text(name)), [], path)

    def test_fp_files_are_in_the_register(self):
        section = legal_section("## 12. ")
        for name in FP_FILES:
            self.assertIn("`data/%s`" % name, section)
        self.assertIn("solo de compilación", flat(section))

    def test_tenancy_file_has_no_wildcard_line(self):
        for n, line in data_lines(ROOT / "data" / "plataformas-multiusuario.txt"):
            self.assertNotIn("*", line, "plataformas-multiusuario.txt:%d" % n)

    def test_ads_trackers_exceptions_file(self):
        # One exact name per line, no reason; the header says a line is no judgement of the name; the
        # project's own ads and trackers lists never hold one of its names (the exit gate would fail).
        path = ROOT / "data" / EXCEPTIONS_FILE
        text = path.read_text(encoding="utf-8")
        self.assertIn("Una línea no es una valoración del dominio ni de su titular, ni implica ninguna relación "
                      "entre ese titular y EgtKorin.", " ".join(
            l.lstrip("# ") for l in text.splitlines() if l.startswith("#")))
        names = []
        for n, line in data_lines(path):
            self.assertRegex(line, r"^[a-z0-9-]+(\.[a-z0-9-]+)+$", "%s:%d" % (EXCEPTIONS_FILE, n))
            names.append(line)
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(names)
        for own in ("ads.txt", "trackers.txt"):
            listed = {l.split()[0] for _, l in data_lines(ROOT / "data" / "lists" / own)}
            self.assertFalse(listed & set(names), own)

    def test_ads_trackers_exceptions_reach_the_build_and_the_gate(self):
        for workflow in ("lists.yml", "lists-dry-run.yml"):
            text = " ".join((ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8").split())
            self.assertIn(EXCEPTIONS_ARG + " \\", text, workflow)
            gate = next(l for l in text.split(" | ") if "cross_check_sources.py gate" in l)
            self.assertIn(EXCEPTIONS_ARG, gate, workflow)

    def test_tenancy_file_is_never_an_app_asset(self):
        # Build only. Not copied by the app's build, not in its assets, named by no app code.
        name = "plataformas-multiusuario"
        self.assertNotIn(name, (ROOT / "android" / "app" / "build.gradle.kts").read_text(encoding="utf-8"))
        assets = ROOT / "android" / "app" / "src" / "main" / "assets"
        if assets.exists():
            self.assertEqual([p for p in assets.rglob("*") if name in p.name], [])
        for path in (ROOT / "android").rglob("*"):
            if path.is_file() and path.suffix in (".kt", ".kts", ".java", ".xml", ".gradle", ".pro"):
                self.assertNotIn(name, path.read_text(encoding="utf-8", errors="replace"), str(path))
        for path in (ROOT / "core" / "crates").rglob("*.rs"):
            if "korin-cli" not in path.parts:
                self.assertNotIn(name, path.read_text(encoding="utf-8"), str(path))

    def test_publicsuffix_source_url_is_exact(self):
        doc = strict_json((ROOT / "data" / "sources.json").read_bytes())
        psl = [s for s in doc["sources"] if s["kind"] == "psl"]
        self.assertEqual(len(psl), 1)
        self.assertEqual(psl[0], {
            "id": "publicsuffix-list", "kind": "psl", "format": "psl", "url": PSL_URL,
            "attribution_url": "https://publicsuffix.org/", "archive": None, "auth": None, "max_bytes": 1048576,
            "name": "Public Suffix List (Mozilla Foundation)", "license": "MPL-2.0",
            "legal": "docs/legal/fuentes-de-datos.md#publicsuffix-list",
        })

    def test_popularity_source_is_never_a_published_kind(self):
        # Plan 5c Task FP-2 Step 6 (fuentes-de-datos.md §10.2, conditions 1, 2 and 6): CrUX, approved by the owner
        # (Q1 «Sí»), is rule 5's list and nothing else. Its own kind is no list kind anywhere: not in korin's KINDS
        # (build.rs), nor in the names publish_lists.py uploads, nor in the kinds a manifest may hold (manifest.rs),
        # so it is never built, published, attributed in a manifest nor sent to a phone.
        import publish_lists
        doc = strict_json((ROOT / "data" / "sources.json").read_bytes())
        pop = [s for s in doc["sources"] if s["kind"] == POPULARITY_KIND]
        self.assertEqual(pop, [{
            "id": "crux-top-1m", "kind": "popularity", "format": "crux-csv",
            "url": "https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/",
            "attribution_url": "https://developer.chrome.com/docs/crux/methodology", "archive": None, "auth": None,
            "max_bytes": 134217728, "name": "Chrome UX Report (CrUX) top 1M origins (Google)",
            "license": "CC-BY-4.0", "legal": "docs/legal/fuentes-de-datos.md#crux-top-1m",
        }])
        self.assertNotIn(POPULARITY_KIND, KINDS)
        self.assertNotIn(POPULARITY_KIND, publish_lists.LIST_KINDS)
        for name in ("crux-top-1m-202611.csv", "202611.csv.gz", "popularity-0123456789abcdef.kfl"):
            self.assertIsNone(publish_lists.FILE_RE.fullmatch(name), name)
        build = (ROOT / "core" / "crates" / "korin-cli" / "src" / "build.rs").read_text(encoding="utf-8")
        kinds = re.search(r"fn kind_name\(kind: ListKind\) -> &'static str \{(.*?)\n\}", build, re.S).group(1)
        self.assertEqual(sorted(re.findall(r'=> "([a-z]+)"', kinds)), sorted(KINDS))
        manifest = (ROOT / "core" / "crates" / "korin-core" / "src" / "manifest.rs").read_text(encoding="utf-8")
        variants = re.search(r"pub enum ListKind \{(.*?)\n\}", manifest, re.S).group(1)
        self.assertEqual(sorted(v.lower() for v in re.findall(r"^    ([A-Z][a-z]+),$", variants, re.M)),
                         sorted(KINDS))
        # Its licence is one the project accepts (never NC or ND), and its card gives Google's statement.
        self.assertIsNone(source_rule_error(pop[0]))
        card = flat(legal_section("### crux-top-1m"))
        self.assertIn("CrUX datasets by Google are licensed under a Creative Commons Attribution 4.0 International "
                      "License", card)
        self.assertIn("§10.2", card)

    def test_subdomains_only_is_an_unknown_field(self):
        # Amendment 70, D2: no section of subdomains only is built, so the field does not exist anywhere.
        import fetch_sources
        self.assertNotIn("subdomains_only", FIELDS | OPTIONAL)
        self.assertNotIn("subdomains_only", fetch_sources.REQUIRED | fetch_sources.OPTIONAL)
        fixture = ROOT / "fixtures" / "json" / "sources" / "reject-subdomains-only.json"
        self.assertIn(b'"subdomains_only"', fixture.read_bytes())
        with self.assertRaises(fetch_sources.FetchError):
            fetch_sources.load_sources(fixture)
        build = (ROOT / "core" / "crates" / "korin-cli" / "src" / "build.rs").read_text(encoding="utf-8")
        self.assertNotIn("subdomains_only", build)

    def test_notice_own_data_sentence_covers_every_own_data_file(self):
        import fnmatch
        import subprocess
        files = subprocess.run(["git", "ls-files", "data"], cwd=ROOT, capture_output=True, text=True,
                               check=True).stdout.split()
        files += ["data/" + n for n in FP_FILES]  # also before they are committed
        # keys/ holds public keys, which a program generates: they are not a work, so NOTICE does not license them.
        own = {f for f in files if not f.startswith("data/keys/")}
        self.assertTrue(own)
        for f in sorted(own):
            self.assertTrue(any(fnmatch.fnmatchcase(f, p) and (p != "data/*.txt" or f.count("/") == 1)
                                for p in OWN_DATA_PATTERNS), f)

    def test_notice_own_data_sentence_appears_once(self):
        # Task 14 wrote M-11's sentence; FP-1 must not add it again.
        notice = flat((ROOT / "NOTICE").read_text(encoding="utf-8"))
        self.assertEqual(notice.count(OWN_DATA_SENTENCE), 1)
        self.assertEqual(notice.count("The project's own data files"), 1)
        self.assertNotIn("data/revisadas/", notice)


# --- Plan 5c Task FP-5a: the false-positive report form and the formal route ---------------------------------------

ISSUE_TEMPLATES = ROOT / ".github" / "ISSUE_TEMPLATE"
FP_FORM = ISSUE_TEMPLATES / "falso-positivo.yml"
# Counsel's text of the form's header (round 3 of C0.2, §4.2; the opinion is not published, fuentes-de-datos.md §10.7),
# with the formal route written in. Only counsel changes it.
FORM_HEADER = {
    "español": """\
EgtKorin usa listas públicas de terceros. No comprueba cada dominio a mano ni dice que una web sea peligrosa:
indica en qué lista figura.

**Este aviso es público.** No escribas datos personales.

**Cómo funciona.** Un proceso automático, sin intervención humana, responde a cada aviso: te dice si el dominio
figura en las listas que publica EgtKorin, en cuál y, cuando sea posible, de qué fuentes, y dónde pedirles la
corrección. Después vuelve a comprobarlo cada vez que se publican las listas, durante un máximo de 14 días, y
cierra el aviso.
**Un aviso, por sí solo, no retira ningún dominio**, porque cualquiera podría pedirlo. Un dominio sale de las
listas por reglas fijas que se aplican solas (por ejemplo, si es una web conocida y muy visitada) o cuando su
fuente lo retira. Los dominios avisados se tienen en cuenta en la revisión periódica de las listas.

Mientras tanto, quien use EgtKorin puede pulsar «Permitir este dominio».

Si eres titular del dominio y quieres presentar una reclamación formal o ejercer tus derechos de protección de
datos, usa esta vía: seguridad.egt17baa@gmail.com.

EgtKorin es un proyecto personal sin ánimo de lucro.
""",
    "inglés": """\
EgtKorin uses public third-party lists. It does not check every domain by hand and does not say that a website is
dangerous: it shows which list includes it.

**This report is public.** Do not include personal data.

**How it works.** An automatic process, with no human involvement, answers every report: it tells you whether
the domain is in the lists EgtKorin publishes, in which one and, when possible, from which sources, and where to
ask them for a correction. It then checks again each time the lists are published, for at most 14 days, and
closes the report.
**A report alone never removes a domain**, because anyone could ask for that. A domain leaves the lists through
fixed rules that apply by themselves (for example, if it is a well-known, much-visited website) or when its
source removes it. Reported domains are taken into account in the periodic review of the lists.

In the meantime, anyone using EgtKorin can tap "Allow this domain".

If you hold the domain and want to make a formal complaint or exercise your data protection rights, use this
route: seguridad.egt17baa@gmail.com.

EgtKorin is a personal, non-profit project.
""",
}
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
# The published files of the channel that write the formal route (FP-5a Interfaces): each one writes it as
# FORMAL_ROUTE and no other address. Other legal documents may quote third parties' addresses (a security.txt line).
FORMAL_ROUTE_FILES = ("docs/legal/textos-avisos.md", "docs/legal/fuentes-de-datos.md", "docs/legal/falsos-positivos.md")


def formal_route():
    sys.path.insert(0, str(ROOT / "scripts"))
    import fp_triage  # noqa: E402
    return fp_triage.FORMAL_ROUTE


def paragraphs(text):
    """The paragraphs of a text, each with its whitespace collapsed to single spaces."""
    return [" ".join(p.split()) for p in re.split(r"\n\s*\n", text) if p.strip()]


def form_header(language):
    """Counsel's text of the form's header in `language` («español» or «inglés»), as paragraphs."""
    return paragraphs(FORM_HEADER[language])


def form_items(text):
    """The `body:` items of an issue form, read as text (no YAML parser): [(type, {key: value}, [block lines])].
    Keys are the scalar `key: value` lines of the item; block lines are those of its `value: |` scalar."""
    items = []
    lines = text.splitlines()
    i = lines.index("body:") + 1
    while i < len(lines):
        m = re.match(r"^  - type: (\S+)$", lines[i])
        if not m:
            i += 1
            continue
        kind, keys, block, options = m.group(1), {}, [], []
        i += 1
        while i < len(lines) and not lines[i].startswith("  - "):
            line = lines[i]
            if line.strip() == "value: |":
                indent = len(line) - len(line.lstrip()) + 2
                i += 1
                while i < len(lines) and (not lines[i].strip() or lines[i].startswith(" " * indent)):
                    block.append(lines[i][indent:])
                    i += 1
                continue
            o = re.match(r"^ {8}- (?:label: )?(.+)$", line)
            if o:
                options.append(o.group(1).strip().strip('"'))
            else:
                k = re.match(r"^\s+([a-z_]+): (.+)$", line)
                if k:
                    keys[k.group(1)] = k.group(2).strip().strip('"')
            i += 1
        keys["options"] = options
        items.append((kind, keys, "\n".join(block)))
    return items


class FalsePositiveForm(unittest.TestCase):
    """Counsel's round 3, §4.2 and C1, C3, C7 (Plan 5c Task FP-5a)."""

    def test_issue_form_has_no_free_text_field_but_domain(self):
        items = form_items(FP_FORM.read_text(encoding="utf-8"))
        fields = [(kind, keys.get("id")) for kind, keys, _ in items if kind != "markdown"]
        self.assertEqual(fields, [("input", "dominio"), ("dropdown", "donde"), ("dropdown", "peticion"),
                                  ("checkboxes", "entiendo")])
        self.assertNotIn("textarea", FP_FORM.read_text(encoding="utf-8"))
        for kind, keys, _ in items:
            if kind != "markdown":
                self.assertEqual(keys.get("required"), "true", keys)

    def test_issue_form_fields_are_counsels_round3_text(self):
        text = FP_FORM.read_text(encoding="utf-8")
        self.assertIn('name: "Falso positivo: web bloqueada o marcada por error"', text)
        self.assertIn('description: "False positive: website blocked or flagged by mistake"', text)
        fields = {keys.get("id"): keys for kind, keys, _ in form_items(text) if kind != "markdown"}
        self.assertEqual(fields["dominio"]["label"], "Dominio / Domain")
        self.assertEqual(fields["dominio"]["description"],
                         "Solo el nombre, por ejemplo `ejemplo.com`, sin `https://` ni ruta. / Only the name, for "
                         "example `example.com`, without `https://` or a path.")
        self.assertEqual(fields["donde"]["label"], "¿Dónde lo ves? / Where do you see it?")
        self.assertEqual(fields["donde"]["options"], ["Bloqueado por el filtro / Blocked by the filter",
                                                      "Aviso del comprobador de enlaces / Link checker warning",
                                                      "Otro / Other"])
        self.assertEqual(fields["peticion"]["label"], "¿Qué pides? / What are you asking for?")
        self.assertEqual(fields["peticion"]["options"], ["Que se quite de las listas / Remove it from the lists",
                                                         "Que se añada a las listas / Add it to the lists"])
        self.assertEqual(fields["entiendo"]["options"],
                         ["Entiendo que este aviso es público, que la respuesta es automática y que un aviso no "
                          "retira por sí solo ningún dominio / I understand that this report is public, that the "
                          "reply is automatic and that a report alone never removes a domain"])

    def test_blank_issues_are_disabled(self):
        lines = (ISSUE_TEMPLATES / "config.yml").read_text(encoding="utf-8").splitlines()
        self.assertIn("blank_issues_enabled: false", lines)

    def test_issue_form_header_is_counsels_round3_text(self):
        route = formal_route()
        headers = [block for kind, _, block in form_items(FP_FORM.read_text(encoding="utf-8")) if kind == "markdown"]
        self.assertEqual(len(headers), 2)
        for language, block in zip(("español", "inglés"), headers):
            want = form_header(language)
            self.assertTrue(any(route in p for p in want), language)
            self.assertEqual(paragraphs(block), want, language)

    def test_formal_route_placeholder_is_not_published(self):
        route = formal_route()
        self.assertEqual(route, "seguridad.egt17baa@gmail.com")
        published = [p for p in (ROOT / ".github").rglob("*") if p.is_file()]
        published += [p for p in (ROOT / "docs" / "legal").rglob("*")
                      if p.is_file() and "dictamenes" not in p.relative_to(ROOT / "docs" / "legal").parts]
        published += [p for p in (ROOT / "android" / "app" / "src" / "main" / "res").glob("values*/*") if p.is_file()]
        self.assertIn(FP_FORM, published)
        for path in published:
            text = path.read_text(encoding="utf-8", errors="replace")
            self.assertNotIn("<via-formal>", text, path)
            self.assertNotIn("&lt;via-formal&gt;", text, path)
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith(".github/") or "/res/" in rel or rel in FORMAL_ROUTE_FILES:
                # The app's list of who to call gives the public service's own address, in its texts and nowhere else.
                known = {route, "016-online@igualdad.gob.es"} if path.name == "strings.xml" else {route}
                self.assertEqual(set(EMAIL.findall(text)) - known, set(), path)
        self.assertIn(route, FP_FORM.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
