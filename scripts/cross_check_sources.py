#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The exit gate of the false-positive control, the cross-check of sources and their measurement (plan 5c Task FP-4).

- `gate`: a SECOND implementation, in Python and without `korin-cli` (decision (b)), of the public suffix algorithm
  and of rules 1, 1b, 2 to 5 and 7 of `docs/formats.md` («Control de falsos positivos»), run on the final entries of
  each danger kind that `korin lists build --dump-entries <dir>` writes. Any entry a rule still matches, any canary
  in a danger list, any shortener of MUST_HAVE_SHORTENERS missing from the compiled `shorteners` list, and any entry
  of the published `ads` or `trackers` list that is a protected name or a suffix over one (`protected_hits`,
  D3), and any entry of them whose name is in the exceptions file, or a suffix entry over
  one (`exception_hits`) make it exit 1: the job fails and nothing is published. What it prints is the
  kind, the rule (for `ads` and `trackers`, the protected set) and the first 12 hex of the name's SHA-256 (a
  truncated hash is not anonymity, but no reader or search engine finds a name in the project's output); a missing
  shortener is printed by name (a shortener is not a name of the control). With `--popularity-pending` rule 5 is
  not checked, and the output says so. It also fails closed on a missing dump (review of FP-4, I-2): `--manifest` is
  the build's manifest.json, and every danger kind, `shorteners`, `hosting`, `ads` and `trackers` it publishes must
  have its dump, and no dump may be of a kind it does not publish; a kind of its `withheld` has no dump and is not a
  fault.
- The gate's platforms (review of FP-4, M-4): the suffix entries of the dumped `hosting` list, with the tenancy file.
  They come from korin's output, not from the control's own set (`FpData.hosting`, the hosting sources and the own
  suffix entries less `--caution-exclude`, held sources and `h3`), because the gate reads no upstream download: it
  checks what is published, with the platforms that are published. The published list is that same set less what
  its compilation drops, so the gate sees as many platforms or fewer. Fewer platforms give a shorter registrable
  domain and a longer chain: rules 3 and 5 then find more, never less (the gate fails, closed); the one thing it
  would not see is rule 1 on a platform apex korin knew and did not publish. Dumping the control's set instead would
  not make the gate independent of korin either, and would check a set nobody receives.
- `measure` (local only, never in CI): what a source would bring, measured against the popularity list.
  `--measure <id>` (the plan's spelling) is the same as `measure --id <id>`.
- `cross` (for FP-6 and Tasks 15 to 17): the names of a source equal to or under a protected one.

Canaries are the names of scripts/testdata/fp_canaries.txt and the names of
scripts/testdata/fp0_regression.tsv present in that day's popularity file. Each canary is a sample the control's own
rules remove (test_cross_check_sources.py checks it): never a fixed list of names that «cannot be listed» (that
would be a forbidden list, and a way to stop every publication from outside).

Standard library only; no network.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import carry_lists  # noqa: E402
import strict_json  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
TESTDATA = Path(__file__).resolve().parent / "testdata"
CANARIES_FILE = TESTDATA / "fp_canaries.txt"
# The names of fp0_regression.tsv are test vectors: each is a name that the rule in its second column must remove
# from a danger list, and the third column is what a public popularity list (CrUX, 2026-11) did with it. Being in
# that file says nothing else about a site: it is no judgement of it and no statement that it is safe.
REGRESSION_FILE = TESTDATA / "fp0_regression.tsv"
REGRESSION_HEADER = "name\texpected_rule\tcrux_2026_11"

DANGER_KINDS = ("phishing", "malware")
# D3: the kinds whose published entries must not cross the protected names.
CROSSED_KINDS = ("ads", "trackers")
# The kinds `korin lists build --dump-entries` writes: the danger kinds, the two caution kinds the gate reads, and
# the kinds it crosses with the protected names.
DUMPED_KINDS = DANGER_KINDS + ("shorteners", "hosting") + CROSSED_KINDS
PROTECTED_SETS = ("never-block", "brand-official", "app-and-system")

# Hosts the app and the system must always reach. Each one is in data/never-block.txt, itself or under a
# parent there (test never_block_has_app_and_system_hosts). A host that would be a registrable domain of its own goes
# for review first (`# reviewed` in never-block.txt): none here is one but those already listed.
APP_AND_SYSTEM_HOSTS = (
    # The app's list updater (android/.../lists/ListsDownloader.kt): the release download and its two redirects.
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    # Android's captive-portal check (AOSP NetworkMonitor: the https URL and the http fallback).
    "connectivitycheck.gstatic.com",
    "www.google.com",
    # The older connectivity check host, still in never-block.txt.
    "clients3.google.com",
    # Android's default NTP server (AOSP frameworks/base, config_ntpServer).
    "time.android.com",
)

# Amendment 73: the shorteners the compiled `shorteners` list must always have; the mirror of the canaries.
MUST_HAVE_SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly",
                        "t.ly", "tr.ee")

_LABEL = re.compile(r"[a-z0-9_-]{1,63}")
TOP_BUCKETS = (10_000, 100_000, 1_000_000)


class GateError(Exception):
    """An input of the gate that cannot be read whole: the gate fails closed."""


def sha12(name):
    """The first 12 hex of the SHA-256 of a name: what the CI may print instead of it."""
    return hashlib.sha256(name.encode("ascii", "replace")).hexdigest()[:12]


# --- Names -----------------------------------------------------------------------------------------------------------

def _label(raw):
    if not raw.isascii():
        try:
            raw = raw.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    raw = raw.lower()
    return raw if _LABEL.fullmatch(raw) else None


def normalise(raw, min_labels=2):
    """A name as the build compares it: ASCII (A-labels), lowercase, no final dot; None if it is not one."""
    if not isinstance(raw, str) or not raw or len(raw) > 300:
        return None
    raw = raw.strip()
    if raw.endswith("."):
        raw = raw[:-1]
    labels = [_label(part) for part in raw.split(".")]
    if not labels or None in labels or len(labels) < min_labels:
        return None
    out = ".".join(labels)
    return out if len(out) <= 253 else None


def proper_parents(name):
    """`a.b.c` → `b.c`, `c`."""
    parts = name.split(".")
    return [".".join(parts[i:]) for i in range(1, len(parts))]


def _numeric(label):
    if label.startswith("0x"):
        return all(c in "0123456789abcdef" for c in label[2:])
    return label != "" and label.isdigit()


def is_ip_literal(name):
    """Rule 1b: every label numeric (any IPv4 form a normalised name can hold), or an IPv6 address."""
    return ":" in name or all(_numeric(x) for x in name.split("."))


# --- The public suffix list (an independent reading of the algorithm at publicsuffix.org/list/) ----------------------

class Psl:
    def __init__(self, exact=(), wildcard=(), exception=()):
        self.exact, self.wildcard, self.exception = set(exact), set(wildcard), set(exception)

    def suffix_parents(self):
        """Every name with a public suffix of the list under it; `*.name` puts one under `name` itself."""
        return {p for n in self.exact | self.wildcard for p in proper_parents(n)} | self.wildcard

    def _prevailing(self, name):
        """(labels of the public suffix, whether a rule of the list gave it), or None for an empty name."""
        labels = name.split(".")
        n = len(labels)
        if not name or "" in labels:
            return None
        longest = exception = 0
        for k in range(1, n + 1):
            suffix = ".".join(labels[n - k:])
            parent = ".".join(labels[n - k + 1:])
            if suffix in self.exact:
                longest = k
            if k >= 2 and parent in self.wildcard:
                longest = k
            if suffix in self.exception:
                exception = k
        if exception:
            return exception - 1, True, n
        if longest:
            return longest, True, n
        return 1, False, n

    def is_known_suffix(self, name):
        p = self._prevailing(name)
        return p is not None and p[1] and p[0] == p[2]

    def registrable(self, name):
        p = self._prevailing(name)
        if p is None or p[0] >= p[2]:
            return None
        return ".".join(name.split(".")[p[2] - p[0] - 1:])


_SECTIONS = ("// ===BEGIN ICANN DOMAINS===", "// ===END ICANN DOMAINS===",
             "// ===BEGIN PRIVATE DOMAINS===", "// ===END PRIVATE DOMAINS===")


def read_psl(dat):
    """The PSL text (ICANN and PRIVATE sections, both required, as the build reads it); GateError otherwise."""
    text = dat.decode("utf-8") if isinstance(dat, bytes) else dat
    text = text.lstrip("\ufeff")
    psl, section, seen = Psl(), None, []
    for raw in text.split("\n"):
        line = raw.strip()
        if line in _SECTIONS:
            i = _SECTIONS.index(line)
            if i % 2 == 0 and section is None and line not in seen:
                section = line
            elif i % 2 == 1 and section == _SECTIONS[i - 1]:
                section = None
            else:
                raise GateError("PSL: section markers out of order")
            seen.append(line)
            continue
        if not line or line.startswith("//"):
            continue
        if section is None:
            raise GateError("PSL: a rule outside the ICANN and PRIVATE sections")
        token = line.split()[0]
        target = psl.exact
        if token.startswith("*."):
            token, target = token[2:], psl.wildcard
        elif token.startswith("!"):
            token, target = token[1:], psl.exception
        name = normalise(token, min_labels=1)
        if name is None or (target is psl.exception and "." not in name):
            raise GateError("PSL: a rule that is not a domain name")
        target.add(name)
    if len(seen) != 4 or section is not None or not (psl.exact or psl.wildcard):
        raise GateError("PSL: missing sections or no rule")
    return psl


# --- The control's files ---------------------------------------------------------------------------------------------

def data_lines(text):
    for line in text.lstrip("\ufeff").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            yield s


def read_names(text, what):
    """One name per line (data/never-block.txt, data/alojamientos-exactos.txt, own suffix lists)."""
    out = set()
    for line in data_lines(text):
        n = normalise(line.split()[0])
        if n is None:
            raise GateError("%s: a line is not a domain name" % what)
        out.add(n)
    return out


def read_exceptions(text):
    """data/excepciones-anuncios-rastreo.txt: one exact, normalised name of two labels or more per
    line and nothing else (no reason), as korin's read_ads_trackers_exceptions reads it."""
    out = set()
    for line in data_lines(text):
        if normalise(line) != line or "." not in line:
            raise GateError("ads/trackers exceptions: a line is not one exact name")
        out.add(line)
    return out


def read_first_field(text, what, min_fields):
    """The first tab-separated field of each data line (data/plataformas-multiusuario.txt, data/falsos-positivos.txt)."""
    out = set()
    for line in data_lines(text):
        fields = line.split("\t")
        n = normalise(fields[0])
        if n is None or len(fields) < min_fields:
            raise GateError("%s: a line is malformed" % what)
        out.add(n)
    return out


def read_brand_official(text):
    """The official domains of data/marcas.json (never its homonyms)."""
    try:
        doc = json.loads(text)
        out = set()
        for b in doc["brands"]:
            for d in b["domains"]:
                n = normalise(d)
                if n is None:
                    raise GateError("marcas.json: an official domain is not a domain name")
                out.add(n)
    except (ValueError, KeyError, TypeError) as e:
        raise GateError("marcas.json: unreadable") from e
    return out


def read_restricted(text):
    out = []
    for line in data_lines(text):
        form, _, label = line.partition(":")
        if form not in ("tld", "cc2") or not _LABEL.fullmatch(label):
            raise GateError("sufijos-restringidos.txt: a line is malformed")
        out.append(line)
    if not out:
        raise GateError("sufijos-restringidos.txt: no rule")
    return out


def read_crux(text, top):
    """[(host, bucket)] of a CrUX top list (`origin,rank`) within the first `top` (by bucket), in file order."""
    lines = text.lstrip("\ufeff").splitlines()
    if not lines or lines[0].strip() != "origin,rank":
        raise GateError("popularity: the first line is not origin,rank")
    out = []
    for line in lines[1:]:
        if not line.strip():
            continue
        origin, _, rank = line.strip().rpartition(",")
        if not rank.isdigit() or int(rank) <= 0 or not re.match(r"https?://", origin):
            raise GateError("popularity: a malformed row")
        if int(rank) > top:
            continue
        authority = origin.split("://", 1)[1].split("/")[0]
        if authority.startswith("["):
            continue
        host, sep, port = authority.rpartition(":")
        if not (sep and port.isdigit()):
            host = authority
        n = normalise(host)
        if n is not None:
            out.append((n, int(rank)))
    return out


def read_dump(path):
    """[(name, is_suffix)] of a dump of `korin lists build --dump-entries`: `||name^` (suffix) or `name` (exact)."""
    out = []
    for line in Path(path).read_text(encoding="ascii").splitlines():
        if not line:
            continue
        suffix = line.startswith("||") and line.endswith("^")
        name = line[2:-1] if suffix else line
        if not suffix and (":" in name and not is_ip_literal(name)):
            raise GateError("dump: a malformed line")
        out.append((name, suffix))
    return out


def read_regression(path=REGRESSION_FILE):
    """[(name, expected_rule, crux_2026_11)] of fp0_regression.tsv; the header exact, three columns, no comment."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    if not lines or lines[0] != REGRESSION_HEADER:
        raise GateError("fp0_regression.tsv: the header is not exact")
    rows = []
    for line in lines[1:]:
        fields = line.split("\t")
        if len(fields) != 3 or line.startswith("#"):
            raise GateError("fp0_regression.tsv: a line is not three columns")
        rows.append(tuple(fields))
    return rows


def read_canaries(path=CANARIES_FILE):
    out = []
    for line in data_lines(Path(path).read_text(encoding="utf-8")):
        n = normalise(line, min_labels=2)
        if n is None:
            raise GateError("fp_canaries.txt: a line is not a domain name")
        out.append(n)
    if not out:
        raise GateError("fp_canaries.txt: no canary")
    return out


# --- The rules -------------------------------------------------------------------------------------------------------

def www_pair(name):
    """The name that is the same site as `name` in the danger lists (korin-core's `www_pair`): without its `www.`, or
    with one before it. The rest has two labels at least and no other `www.` of its own. None if there is none."""
    def bare(n):
        return n[4:] if n.startswith("www.") and "." in n[4:] else None
    rest = bare(name)
    if rest is not None:
        return rest if bare(rest) is None else None
    return "www." + name if "." in name else None


class Rules:
    """Rules 1, 1b, 2, 3, 4, 5 and 7 of the danger kinds, in that order (rule 6 depends on the other sources)."""

    def __init__(self, psl, hosting=(), never_block=(), brand_official=(), exact_user_content=(), restricted=(),
                 false_positives=(), popularity=None):
        self.psl = psl
        self.protected = set(never_block) | set(brand_official)
        # As the build reads it (docs/formats.md; review of FP-1, m-4): a platform apex that is a protected name, or
        # under one, is no platform (it would cut rule 3's chain below the protected name), unless it is a suffix.
        self.hosting = {h for h in hosting if psl.is_known_suffix(h)
                        or not any(n in self.protected for n in [h] + proper_parents(h))}
        self.protected_parents = {p for n in self.protected for p in proper_parents(n)}
        self.exact = set(exact_user_content)
        # A suffix entry above a public suffix, a platform or a user-content host would block the sites of
        # everyone under it (rule 1).
        self.shared_parents = psl.suffix_parents() | {p for h in self.hosting | self.exact for p in proper_parents(h)}
        self.tlds = {r[4:] for r in restricted if r.startswith("tld:")}
        self.cc2 = {r[4:] for r in restricted if r.startswith("cc2:")}
        self.false_positives = set(false_positives)
        # FP-5c; korin's `rule7_parents`: a suffix entry above a line of rule 7 would block the
        # withdrawn name again, so rule 7 removes it too.
        self.fp_parents = {p for n in self.false_positives for p in proper_parents(n)}
        self.popularity_checked = popularity is not None
        self.popular = {}
        for item in popularity or ():
            host, rank = item if isinstance(item, tuple) else (item, 0)
            for n in (host, self.registrable(host)):
                if n is not None and (n not in self.popular or rank < self.popular[n]):
                    self.popular[n] = rank

    def registrable(self, name):
        """R(E): the registrable domain under the PSL plus the platform apexes (hosting and tenancy) as suffixes."""
        if ":" in name or _numeric(name.rsplit(".", 1)[-1]):
            return None  # an address never has one (rule 1b tells it apart)
        if self.psl.is_known_suffix(name) or name in self.hosting:
            return None
        by_psl = self.psl.registrable(name)
        if by_psl is None:
            return None
        labels = name.split(".")
        for i in range(1, len(labels)):
            if ".".join(labels[i:]) in self.hosting:
                by_platform = ".".join(labels[i - 1:])
                return by_platform if len(by_platform) > len(by_psl) else by_psl
        return by_psl

    @staticmethod
    def chain(name, registrable):
        """`name` and its parents down to `registrable`, never above it."""
        out = [name]
        if name == registrable or not name.endswith("." + registrable):
            return out
        for p in proper_parents(name):
            out.append(p)
            if p == registrable:
                break
        return out

    def _restricted(self, registrable):
        labels = registrable.split(".")
        tld = labels[-1]
        if tld in self.tlds:
            return True
        return (len(tld) == 2 and tld.isalpha() and tld.islower() and len(labels) >= 3
                and labels[-2] in self.cc2)

    def rule(self, name, suffix=False):
        """The first rule that removes the entry, or None if it stays. The engine blocks its pair with `www.` too, so
        the entry also goes out by what the rules say of that name (as an exact entry), as korin's `danger_removal`."""
        pair = www_pair(name)
        return self._own_rule(name, suffix) or (pair and self._own_rule(pair, False))

    def _own_rule(self, name, suffix):
        r = self.registrable(name)
        if r is None:
            return "1b" if is_ip_literal(name) else "1"
        if suffix and name in self.shared_parents:
            return "1"
        if name in self.exact:
            return "2"
        chain = self.chain(name, r)
        if any(n in self.protected for n in chain) or (suffix and name in self.protected_parents):
            return "3"
        if self._restricted(r):
            return "4"
        if any(n in self.popular for n in chain):
            return "5"
        if (any(n in self.false_positives for n in [name] + proper_parents(name))
                or (suffix and name in self.fp_parents)):
            return "7"
        return None

    def rule7_lines(self, name, suffix=False):
        """The lines of rule 7 an entry would list again: the name, its pair with `www.` or a parent, and with a
        suffix entry every line under it, as korin's `rule7_relisted` counts them."""
        out = {n for n in [name, www_pair(name)] + proper_parents(name) if n in self.false_positives}
        if suffix and name in self.fp_parents:
            out |= {n for n in self.false_positives if n.endswith("." + name)}
        return out

    def rank(self, name):
        """The best popularity rank of the chain of `name`, or None."""
        r = self.registrable(name)
        ranks = [self.popular[n] for n in self.chain(name, r or name) if n in self.popular]
        return min(ranks) if ranks else None


def matches(name, entries):
    """`name` is matched by a danger list of (entry, is_suffix): itself or its pair with `www.`, or a parent as a
    suffix entry."""
    exact = {n for n, _ in entries}
    suffixes = {n for n, s in entries if s}
    return name in exact or www_pair(name) in exact or any(p in suffixes for p in proper_parents(name))


# --- The gate --------------------------------------------------------------------------------------------------------

def output_gate(dump_dir, psl_dat, hosting, never_block, brand_official, exact_user_content, restricted,
                false_positives, popularity):
    """[(kind, name, rule)] of every final entry of a danger kind that rules 1, 1b, 2-5 or 7 still match. Rule 5 only
    with `popularity` (a list of hosts, or (host, bucket)); None while the popularity list is pending."""
    rules = Rules(read_psl(psl_dat), hosting, never_block, brand_official, exact_user_content, restricted,
                  false_positives, popularity)
    out = []
    for kind in DANGER_KINDS:
        path = Path(dump_dir) / ("%s.txt" % kind)
        if not path.exists():
            continue
        for name, suffix in read_dump(path):
            rule = rules.rule(name, suffix)
            if rule is not None:
                out.append((kind, name, rule))
    return out


def protected_hits(dump_dir, never_block, brand_official, app_and_system=APP_AND_SYSTEM_HOSTS):
    """[(kind, name, set)]: every final entry of `ads` or `trackers` (D3) that is a protected
    name (never-block, a brand's official domain, APP_AND_SYSTEM_HOSTS), or a suffix entry over one, which would block
    it. An entry under a protected name blocks only itself and is no hit: the build's subtraction is the normal one."""
    sets = (("never-block", set(never_block)), ("brand-official", set(brand_official)),
            ("app-and-system", set(app_and_system)))
    over = {label: {p for n in names for p in proper_parents(n)} for label, names in sets}
    out = []
    for kind in CROSSED_KINDS:
        path = Path(dump_dir) / ("%s.txt" % kind)
        if not path.exists():
            continue
        for name, suffix in read_dump(path):
            out.extend((kind, name, label) for label, names in sets
                       if name in names or (suffix and name in over[label]))
    return out


def exception_hits(dump_dir, exceptions):
    """[(kind, name)]: every final entry of `ads` or `trackers` whose name is a name of the exceptions file,
a name entry or a suffix entry of that name, or a suffix entry over one (a parent of it), which would still
    block it (review of the close of Task 17, C-m1; as in protected_hits). A more specific entry (a subdomain) is no
    hit, nor is a name entry above one."""
    over = {p for n in exceptions for p in proper_parents(n)}
    out = []
    for kind in CROSSED_KINDS:
        path = Path(dump_dir) / ("%s.txt" % kind)
        if path.exists():
            out.extend((kind, name) for name, suffix in read_dump(path)
                       if name in exceptions or (suffix and name in over))
    return out


def canaries(day_popularity, canary_file=CANARIES_FILE, regression_file=REGRESSION_FILE, registrable=None):
    """fp_canaries.txt ∪ the names of fp0_regression.tsv present in that day's popularity file: a host of it, or,
    with `registrable` (Rules.registrable), the registrable domain of a host, as rule 5 reads it (review of FP-4,
    M-5: CrUX gives many origins as `www.<name>`)."""
    day = set(day_popularity or ())
    if registrable is not None:
        day |= {r for r in map(registrable, list(day)) if r is not None}
    return set(read_canaries(canary_file)) | {n for n, _, _ in read_regression(regression_file) if n in day}


def canary_hits(dump_dir, names):
    """[(kind, canary)] for each canary a danger list matches."""
    out = []
    for kind in DANGER_KINDS:
        path = Path(dump_dir) / ("%s.txt" % kind)
        if path.exists():
            entries = read_dump(path)
            out.extend((kind, n) for n in sorted(names) if matches(n, entries))
    return out


def manifest_kinds(raw):
    """(published kinds, withheld kinds) of the build's manifest.json; GateError if it cannot be read whole or names
    a kind both published and withheld."""
    try:
        manifest = strict_json.load_manifest(raw)
    except ValueError as e:
        raise GateError("manifest: unreadable") from e
    if not isinstance(manifest, dict) or not isinstance(manifest.get("lists"), list):
        raise GateError("manifest: no lists")
    published = [i.get("kind") if isinstance(i, dict) else None for i in manifest["lists"]]
    withheld = manifest.get("withheld", [])
    if not isinstance(withheld, list) or not all(isinstance(k, str) for k in published + withheld):
        raise GateError("manifest: a kind is not a string")
    if len(set(published)) != len(published) or set(published) & set(withheld):
        raise GateError("manifest: a kind given twice, or both published and withheld")
    return set(published), set(withheld)


def carried_kinds(raw):
    """The kinds of the built manifest.json whose list is that of an earlier publication."""
    try:
        return set(carry_lists.carried_dates(strict_json.load_manifest(raw)))
    except (ValueError, AttributeError) as e:
        raise GateError("manifest: carried") from e


def dump_problems(dump_dir, published, carried=frozenset()):
    """[(kind, why)]: a dumped kind the manifest publishes with no dump («missing»), and a dump of a kind it does not
    publish, or a file that is not a dump of a dumped kind («unexpected»). A withheld kind has no dump: no fault.
    Nor has one of `carried` to have it: carry_lists.py looked at it with the day's names."""
    out = []
    present = sorted(p.name for p in Path(dump_dir).iterdir())
    for kind in DUMPED_KINDS:
        if kind in published - carried and "%s.txt" % kind not in present:
            out.append((kind, "missing"))
    for name in present:
        kind = name[:-4] if name.endswith(".txt") else None
        if kind not in DUMPED_KINDS or kind not in published or not Path(dump_dir, name).is_file():
            out.append((kind if kind in DUMPED_KINDS else "other", "unexpected"))
    return out


def must_have_shorteners_missing(compiled_shorteners):
    """The names of MUST_HAVE_SHORTENERS that the compiled `shorteners` list (its names) does not have."""
    have = set(compiled_shorteners)
    return [n for n in MUST_HAVE_SHORTENERS if n not in have]


def cross(entries_by_source, never_block, brand_official, app_and_system):
    """[(source id, name, set)]: every name equal to or under a protected one."""
    sets = (("never-block", set(never_block)), ("brand-official", set(brand_official)),
            ("app-and-system", set(app_and_system)))
    out = []
    for sid in sorted(entries_by_source):
        for name in sorted(entries_by_source[sid]):
            for label, names in sets:
                if name in names or any(p in names for p in proper_parents(name)):
                    out.append((sid, name, label))
    return out


# --- Measurement (local only) ----------------------------------------------------------------------------------------

def measure(source_id, entries, popularity, popularity_union, ctx):
    """What `source_id` would bring, against `ctx` (a Rules with no popularity) and `popularity` (hosts in
    rank order, or (host, bucket)): hits per rule; hits at 10 000 / 100 000 / 1 000 000; the names popular within the
    first 100 000 (for a one-by-one review); those between 100 000 and 1 000 000; what rule 5 would remove with the
    union of the last 12 monthly files; and the names of rule 7 the source would list again."""
    ranked = [(p, i + 1) if isinstance(p, str) else p for i, p in enumerate(popularity or ())]
    pop = Rules(ctx.psl, ctx.hosting, popularity=ranked)
    union = None
    if popularity_union is not None:
        union = Rules(ctx.psl, ctx.hosting, popularity=[h if isinstance(h, str) else h[0]
                                                          for month in popularity_union for h in month])
    per_rule, buckets = {}, {b: 0 for b in TOP_BUCKETS}
    top_100k, from_100k_to_1m, union_hits, relisted = [], [], 0, set()
    for e in sorted(entries):
        name, suffix = (e[2:-1], True) if e.startswith("||") and e.endswith("^") else (e, False)
        rule = ctx.rule(name, suffix)
        if rule is None and pop.rank(name) is not None:
            rule = "5"
        if rule is not None:
            per_rule[rule] = per_rule.get(rule, 0) + 1
        relisted.update(ctx.rule7_lines(name, suffix))
        rank = pop.rank(name)
        if rank is not None:
            for b in TOP_BUCKETS:
                if rank <= b:
                    buckets[b] += 1
            (top_100k if rank <= 100_000 else from_100k_to_1m).append((name, rank))
        if union is not None and union.rank(name) is not None:
            union_hits += 1
    return {"source": source_id, "entries": len(entries), "per_rule": per_rule, "top": buckets,
            "first_100k": top_100k, "from_100k_to_1m": from_100k_to_1m,
            "union_rule5": union_hits if union is not None else None, "rule7_relisted": sorted(relisted)}


def write_measure(result, out_dir):
    """The measurement as a TSV (one name per line, local only) and a summary; never inside data/."""
    out_dir = Path(out_dir).resolve()
    if out_dir == (ROOT / "data").resolve() or (ROOT / "data").resolve() in out_dir.parents:
        raise GateError("--out must not be inside data/")
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = ["name\trank\twhere"]
    rows += ["%s\t%d\tfirst_100k" % x for x in result["first_100k"]]
    rows += ["%s\t%d\t100k_to_1m" % x for x in result["from_100k_to_1m"]]
    rows += ["%s\t-\trule7_relisted" % n for n in result["rule7_relisted"]]
    (out_dir / ("measure-%s.tsv" % result["source"])).write_text("\n".join(rows) + "\n", encoding="utf-8")
    summary = {k: v for k, v in result.items() if k not in ("first_100k", "from_100k_to_1m", "rule7_relisted")}
    summary.update(first_100k=len(result["first_100k"]), from_100k_to_1m=len(result["from_100k_to_1m"]),
                   rule7_relisted=len(result["rule7_relisted"]), top={str(k): v for k, v in result["top"].items()})
    (out_dir / ("measure-%s.json" % result["source"])).write_text(json.dumps(summary, indent=1, sort_keys=True)
                                                                   + "\n", encoding="utf-8")
    return summary


def read_source_entries(text):
    """The names of a raw source for `measure`: `domains` lines, `hosts` lines or `||name^` rules."""
    out = set()
    for line in data_lines(text):
        if line.startswith("!") or line.startswith("["):
            continue
        parts = line.split()
        token = parts[1] if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::") else parts[0]
        suffix = token.startswith("||") and token.endswith("^")
        n = normalise(token[2:-1] if suffix else token)
        if n is not None:
            out.add("||%s^" % n if suffix else n)
    return out


# --- Command line ----------------------------------------------------------------------------------------------------

def _read(path):
    try:
        return Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise GateError("cannot read %s" % path) from e


def _context_args(p):
    p.add_argument("--psl", required=True)
    p.add_argument("--never-block", required=True)
    p.add_argument("--brands", required=True)
    p.add_argument("--tenancy", required=True)
    p.add_argument("--exact-user-content", required=True)
    p.add_argument("--restricted", required=True)
    p.add_argument("--false-positives", required=True)


def _context(a, hosting):
    return dict(psl_dat=Path(a.psl).read_bytes(),
                hosting=hosting | read_first_field(_read(a.tenancy), "tenancy", 3),
                never_block=read_names(_read(a.never_block), "never-block"),
                brand_official=read_brand_official(_read(a.brands)),
                exact_user_content=read_names(_read(a.exact_user_content), "exact user content"),
                restricted=read_restricted(_read(a.restricted)),
                false_positives=read_first_field(_read(a.false_positives), "false positives", 4))


def gate_main(a, out):
    dump = Path(a.dump)
    if not dump.is_dir():
        raise GateError("--dump: not a directory")
    shorteners_path = dump / "shorteners.txt"
    hosting_path = dump / "hosting.txt"
    hosting = {n for n, s in read_dump(hosting_path) if s} if hosting_path.exists() else set()
    ctx = _context(a, hosting)
    raw = Path(a.manifest).read_bytes()
    published, _ = manifest_kinds(raw)
    popularity = None
    if not a.popularity_pending:
        if not a.popularity or not a.popularity_top:
            raise GateError("--popularity and --popularity-top, or --popularity-pending")
        popularity = [h for h, _ in read_crux(_read(a.popularity), int(a.popularity_top))]
    failed = 0
    for kind, why in dump_problems(dump, published, carried_kinds(raw)):
        out("gate-dump %s %s" % (why, kind))
        failed += 1
    for kind, name, rule in output_gate(dump, popularity=popularity, **ctx):
        out("gate-hit %s rule=%s sha256=%s" % (kind, rule, sha12(name)))
        failed += 1
    registrable = Rules(read_psl(ctx["psl_dat"]), ctx["hosting"], ctx["never_block"],
                        ctx["brand_official"]).registrable
    for kind, name in canary_hits(dump, canaries(popularity, a.canaries, a.regression, registrable)):
        out("gate-hit %s rule=canary sha256=%s" % (kind, sha12(name)))
        failed += 1
    for kind, name, label in protected_hits(dump, ctx["never_block"], ctx["brand_official"]):
        out("gate-hit %s rule=%s sha256=%s" % (kind, label, sha12(name)))
        failed += 1
    for kind, name in exception_hits(dump, read_exceptions(_read(a.ads_trackers_exceptions))):
        out("gate-hit %s rule=exception sha256=%s" % (kind, sha12(name)))
        failed += 1
    compiled = {n for n, _ in read_dump(shorteners_path)} if shorteners_path.exists() else set()
    for name in must_have_shorteners_missing(compiled):
        out("gate-missing-shortener %s" % name)
        failed += 1
    if popularity is None:
        out("gate rule=5 unchecked: popularity list pending")
    out("gate %s problems=%d" % ("failed" if failed else "ok", failed))
    return 1 if failed else 0


def measure_main(a, out):
    hosting = read_names(_read(a.hosting), "hosting") if a.hosting else set()
    c = _context(a, hosting)
    ctx = Rules(read_psl(c["psl_dat"]), c["hosting"], c["never_block"], c["brand_official"],
                c["exact_user_content"], c["restricted"], c["false_positives"], None)
    popularity = [(h, r) for h, r in read_crux(_read(a.popularity), 1_000_000)]
    union = [[h for h, _ in read_crux(_read(p), 1_000_000)] for p in a.popularity_union] \
        if a.popularity_union else None
    result = measure(a.id, read_source_entries(_read(a.entries)), popularity, union, ctx)
    out(json.dumps(write_measure(result, a.out), sort_keys=True))
    return 0


def main(argv=None, out=print):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gate")
    g.add_argument("--dump", required=True)
    g.add_argument("--manifest", required=True)
    _context_args(g)
    g.add_argument("--ads-trackers-exceptions", required=True)
    g.add_argument("--canaries", default=str(CANARIES_FILE))
    g.add_argument("--regression", default=str(REGRESSION_FILE))
    g.add_argument("--popularity")
    g.add_argument("--popularity-top")
    g.add_argument("--popularity-pending", action="store_true")
    m = sub.add_parser("measure")
    m.add_argument("--id", required=True)
    m.add_argument("--entries", required=True)
    _context_args(m)
    m.add_argument("--hosting")
    m.add_argument("--popularity", required=True)
    m.add_argument("--popularity-union", nargs="*")
    m.add_argument("--out", required=True)
    argv = list(sys.argv[1:] if argv is None else argv)
    # Review of FP-4, M-2: the plan and its tasks write `cross_check_sources.py --measure <id>`.
    if argv and argv[0] == "--measure" and len(argv) >= 2:
        argv = ["measure", "--id", argv[1]] + argv[2:]
    elif argv and argv[0].startswith("--measure="):
        argv = ["measure", "--id", argv[0].split("=", 1)[1]] + argv[1:]
    a = ap.parse_args(argv)
    try:
        return gate_main(a, out) if a.cmd == "gate" else measure_main(a, out)
    except (GateError, OSError, ValueError) as e:
        what = str(e) if isinstance(e, GateError) else e.__class__.__name__
        out("%s failed: %s" % (a.cmd, what))
        return 1


if __name__ == "__main__":
    sys.exit(main())
