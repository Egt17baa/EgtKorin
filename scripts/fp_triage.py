#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Automatic triage of false-positive reports (Plan 5c Tasks FP-5a and FP-5b; counsel's round 3, C1 to C7).

Run by .github/workflows/fp-triage.yml with a token that can only write issues. It has no power over the lists: it
reads the current `lists-current` publication (manifest.json, the domain lists, source-counts.json), answers each
report opened with the «Falso positivo» form with the fixed texts of docs/legal/textos-avisos.md, looks again every
day for 14 days, and on day 1 of each month re-reads the reports closed still listed (label `sigue-listado`).

Rules this file keeps (the tests in scripts/test_fp_triage.py check them):
- the report is read from the event file only, once; nothing the reporter wrote is ever written back but the
  validated name (A-label, [a-z0-9_-] labels), always between backticks so it is never a link;
- the daily look reads the domain from the workflow's own first comment (author checked), never the issue body;
- a publication that cannot be read (missing file, SHA-256 or size that does not match the manifest, a list that is
  not KFL2) is T9: nothing says «figura» or «no figura» (C6, Invariant 1);
- no AI, no secret, no shell: standard library only; GitHub's REST API and the public release downloads.
"""
import array
import bisect
import dataclasses
import datetime
import hashlib
import http.client
import json
import os
import re
import struct
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import carry_lists  # noqa: E402
import strict_json  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
TEXTS_FILE = ROOT / "docs" / "legal" / "textos-avisos.md"
REVIEW_FILE = ROOT / "docs" / "legal" / "revision-mensual.md"
SOURCES_FILE = ROOT / "data" / "sources.json"

# The formal route (counsel's round 3, C7 and P1; the owner's address, 2026-12-20): the only source of it. Every
# published file that needs it writes it exactly like this (scripts/test_data_files.py checks it).
FORMAL_ROUTE = "seguridad.egt17baa@gmail.com"

# T1..T9 of counsel's round 3, §4.3, in order; the texts themselves are read from docs/legal/textos-avisos.md.
TEXTS = ("malformed", "duplicate", "over_limit", "add_request", "not_listed", "listed_facts", "left_lists",
         "still_listed_closed", "lists_unreadable")
# T6m and T8m (counsel's text for a kind formed from several sources), T9's closing paragraph,
# counsel's T9b, its closing and T5p (a publication read that cannot answer; a name only in a «Precaución» list) and
# counsel's texts for the monthly relation and the watchdogs (R0 to R5, R9′, R10).
OTHER_TEXTS = ("listed_facts_multi", "still_listed_closed_multi", "lists_unreadable_closed", "lists_inconclusive",
               "lists_inconclusive_closed", "caution_only", "tracking_title",
               "tracking_body", "relation", "relation_unchecked", "relation_empty",
               "relation_unreadable", "watchdog", "watchdog_relisted", "watchdog_relisted_unreadable")
CLOSING = {"es": "Respuesta automática de EgtKorin.", "en": "Automatic reply from EgtKorin."}  # rule 4.1.5

MAX_PER_ACCOUNT_24H = 3
MAX_OPEN = 20
LOOK_DAYS = 14
MAX_FUTURE = datetime.timedelta(hours=48)
RECOVER_AFTER = datetime.timedelta(hours=1)  # a report with no reply of the workflow's after this: answered late
REVIEW_DAYS = 45
RELISTED_DAYS = 7
# Python's idna codec is IDNA 2003 (transitional: «faß.de» → «fass.de»); korin-core's UTS-46 is not. A name with
# one of these characters would be checked as another name than the engine sees: malformed (T1).
IDNA_DEVIATIONS = ("\u00df", "\u1e9e", "\u03c2", "\u200c", "\u200d")
MAX_BODY = 8192  # bytes: the form's own text is far below; anything longer is not the form
MAX_SMALL = 1 << 20  # manifest.json and source-counts.json
MAX_LIST = 64 << 20

BOT = "github-actions[bot]"
TITLE_PREFIX = "Aviso de falso positivo"  # C3: «Aviso de falso positivo: <dominio>»
LABEL_STILL = "sigue-listado"  # C5
LOCK_REASON = "resolved"  # C4
RELEASE_TAG = "lists-current"

# The form (.github/ISSUE_TEMPLATE/falso-positivo.yml), as GitHub writes it in the issue body.
H_DOMAIN = "### Dominio / Domain"
H_WHERE = "### ¿Dónde lo ves? / Where do you see it?"
H_ASK = "### ¿Qué pides? / What are you asking for?"
H_TICK = "### Entiendo / I understand"
WHERE = ("Bloqueado por el filtro / Blocked by the filter", "Aviso del comprobador de enlaces / Link checker warning",
         "Otro / Other")
ASK = {"Que se quite de las listas / Remove it from the lists": "remove",
       "Que se añada a las listas / Add it to the lists": "add"}
TICK = ("Entiendo que este aviso es público, que la respuesta es automática y que un aviso no retira por sí solo "
        "ningún dominio / I understand that this report is public, that the reply is automatic and that a report "
        "alone never removes a domain")

# The lists a report is looked up in, in this order, and `<lista>` for each (rule 4.1.1's fixed table).
LIST_NAMES = {"phishing": ("phishing", "phishing"), "malware": ("malware", "malware"),
              "ads": ("anuncios", "ads"), "trackers": ("rastreadores", "trackers")}
# Danger kinds name the one source that lists a name; a second source in them needs the publication to say which
# source lists each name (condition (A)): until then, a danger kind with several sources is T9b.
DANGER_KINDS = ("phishing", "malware")
# The project's own list of a kind, as `korin lists build` writes it in the manifest (docs/formats.md): known by
# this fixed URL, never by a name. In `<fuentes>` it is counsel's fixed line, with no route.
OWN_URL = "https://github.com/Egt17baa/EgtKorin/blob/main/data/lists/%s.txt"
OWN_LINE = {"es": "- **lista del propio proyecto**: se tiene en cuenta en la revisión periódica de las listas",
            "en": "- **the project's own list**: taken into account in the periodic review of the lists"}
# The published «Precaución» lists of the link checker (docs/formats.md): a name in them is in a published list, so
# it is never «no figura» (review FP-5b, I1). In exactly one of them, and in no blocking list of a publication that
# brings every blocking kind, it is counsel's T5p with this `<lista>`; otherwise T9b. In the app they only warn: the
# filter's configuration takes the blocking kinds alone (EngineConfig.json) and the checker's signals for them are
# «Precaución» (korin-core check/signals.rs).
CAUTION_KINDS = ("shorteners", "hosting")
CAUTION_NAMES = {"shorteners": ("acortadores de enlaces", "link shorteners"),
                 "hosting": ("alojamientos gratuitos", "free hosting")}
READ_KINDS = tuple(LIST_NAMES) + CAUTION_KINDS
MANIFEST_KEYS = {"format", "generated_at", "lists"}
MANIFEST_OPTIONAL = {"withheld", "incomplete", "carried"}
LIST_KEYS = {"id", "kind", "file", "sha256", "size", "sources"}
FILE_NAME = re.compile(r"^(?!\.)[A-Za-z0-9._-]{1,128}$")
MARK = re.compile(r"^<!-- egtkorin-fp (\{[^<>]*\}) -->")
RELISTED_MARK = "<!-- egtkorin-fp-relisted -->"
MASK = (1 << 64) - 1


# --- Values ----------------------------------------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class Report:
    number: int
    author: str
    created_at: datetime.datetime
    name: str
    ask: str  # "remove" or "add"


@dataclasses.dataclass(frozen=True)
class Refusal:
    """A form report that cannot be read (T1)."""
    number: int
    author: str
    created_at: datetime.datetime


IGNORE = object()  # an issue that is not a false-positive report: the workflow leaves it alone
UNKNOWN = object()  # the publication, read, cannot tell whether a name is listed: T9b, never T5 or T7 (Invariant 1)


@dataclasses.dataclass(frozen=True)
class Caution:
    """A name (or a parent, `listed`) in one «Precaución» list and nothing else: T5p."""
    kind: str
    listed: str


@dataclasses.dataclass(frozen=True)
class Unreadable:
    reason: str


@dataclasses.dataclass(frozen=True)
class Release:
    date: str  # YYYY-MM-DD of the manifest's generated_at
    lists: dict  # kind -> ((key, max_labels, sorted values) of its KFL2, ((source name, source url), ...))
    counts: object  # {"retirada_relisted", "retirada_lines", "retirada_relisted_since"} or None (unreadable)
    withheld: tuple = ()  # kinds this publication does not bring (amendment 67): a fault, not a scope
    incomplete: tuple = ()  # kinds published without an important part of their list
    carried: tuple = ()  # kinds whose list is that of an earlier publication, with its own date


@dataclasses.dataclass(frozen=True)
class Action:
    number: int
    text_id: str
    comment: str
    close: bool = False
    lock: bool = False
    title: str = None
    add_labels: tuple = ()
    remove_labels: tuple = ()


@dataclasses.dataclass(frozen=True)
class Relation:
    still: list  # issue numbers checked still listed
    actions: list  # T7 for those that left
    text: str
    unchecked: list = ()  # read but not answered by the publication (T9b's cases, T5p's): in neither count, kept


# --- KFL2 (docs/formats.md) ------------------------------------------------------------------------------------------

def _rotl(x, b):
    return ((x << b) | (x >> (64 - b))) & MASK


def siphash24(key, msg):
    """SipHash-2-4 with a 16-byte key, 64-bit output (the reference implementation)."""
    k0, k1 = struct.unpack("<QQ", key)
    v0, v1, v2, v3 = k0 ^ 0x736f6d6570736575, k1 ^ 0x646f72616e646f6d, k0 ^ 0x6c7967656e657261, k1 ^ 0x7465646279746573

    def rounds(n):
        nonlocal v0, v1, v2, v3
        for _ in range(n):
            v0 = (v0 + v1) & MASK
            v1 = _rotl(v1, 13) ^ v0
            v0 = _rotl(v0, 32)
            v2 = (v2 + v3) & MASK
            v3 = _rotl(v3, 16) ^ v2
            v0 = (v0 + v3) & MASK
            v3 = _rotl(v3, 21) ^ v0
            v2 = (v2 + v1) & MASK
            v1 = _rotl(v1, 17) ^ v2
            v2 = _rotl(v2, 32)

    tail = len(msg) % 8
    for (m,) in struct.iter_unpack("<Q", msg[:len(msg) - tail]):
        v3 ^= m
        rounds(2)
        v0 ^= m
    m = (len(msg) & 0xff) << 56 | int.from_bytes(msg[len(msg) - tail:], "little")
    v3 ^= m
    rounds(2)
    v0 ^= m
    v2 ^= 0xff
    rounds(4)
    return v0 ^ v1 ^ v2 ^ v3


def _kfl(data):
    """(key, max_labels, sorted values) of a KFL2 blob; ValueError for anything korin-core rejects."""
    if len(data) < 36 or data[:4] != b"KFL2" or struct.unpack("<H", data[4:6])[0] != 2:
        raise ValueError("not KFL2")
    if data[6:8] != b"\0\0" or data[29:36] != bytes(7):
        raise ValueError("reserved bytes")
    count = struct.unpack("<I", data[8:12])[0]
    max_labels = data[28]
    if len(data) != 36 + 8 * count or (max_labels == 0 and count > 0):
        raise ValueError("bad length or max_labels")
    values = array.array("Q")
    values.frombytes(data[36:])
    if sys.byteorder == "big":
        values.byteswap()
    if any(values[i] >= values[i + 1] for i in range(len(values) - 1)):
        raise ValueError("not sorted")
    return data[12:28], max_labels, values


def _has(values, v):
    i = bisect.bisect_left(values, v)
    return i < len(values) and values[i] == v


def _parents(q):
    """The proper parents of q with at least two labels, most specific first, with their label counts."""
    labels = q.split(".")
    return [(".".join(labels[i:]), len(labels) - i) for i in range(1, len(labels) - 1)]


def kfl_contains(kfl, name):
    """The engine's match (DomainSet::matches_normalized): the name itself as an exact or suffix entry, or a proper
    parent with 2 to max_labels labels as a suffix entry. `name` is already normalised."""
    key, max_labels, values = _kfl(kfl)
    if not values:
        return False
    h = siphash24(key, name.encode())
    if _has(values, h | 1) or _has(values, h & ~1 & MASK):
        return True
    return any(_has(values, siphash24(key, p.encode()) | 1) for p, n in _parents(name) if n <= max_labels)


def kfl_parent_any(kfl, name):
    """The most specific proper parent (2 to max_labels labels) that is an entry of either kind
    (DomainSet::matches_proper_parent), or None."""
    return _parent_in(_kfl(kfl), name)


def _parent_in(parsed, name):
    key, max_labels, values = parsed
    for p, n in _parents(name):
        if n <= max_labels:
            h = siphash24(key, p.encode()) & ~1 & MASK
            if _has(values, h) or _has(values, h | 1):
                return p
    return None


def kfl_exact_entry(kfl, name):
    """Whether the name itself is an exact entry (DomainSet::matches_exact_entry)."""
    key, _, values = _kfl(kfl)
    return _has(values, siphash24(key, name.encode()) & ~1 & MASK)


def kfl_listed_name(kfl, name):
    """The entry the list holds for `name`: itself if it is an entry, else its most specific listed parent (T5's «ni
    tampoco sus dominios superiores»: a parent listed even as an exact entry is answered with T6), else None."""
    return _listed_in(_kfl(kfl), name)


def _listed_in(parsed, name):
    """kfl_listed_name on a list already parsed (read_release parses each list once)."""
    key, _, values = parsed
    h = siphash24(key, name.encode())
    if _has(values, h | 1) or _has(values, h & ~1 & MASK):
        return name
    return _parent_in(parsed, name)


def www_pair(name):
    """The name that is the same site as `name` in the danger lists (korin-core's `www_pair`): without its `www.`, or
    with one before it. The rest has two labels at least and no other `www.` of its own. None if there is none."""
    def bare(n):
        return n[4:] if n.startswith("www.") and "." in n[4:] else None
    rest = bare(name)
    if rest is not None:
        return rest if bare(rest) is None else None
    return "www." + name if "." in name else None


def _blocking_entry(parsed, name, kind):
    """kfl_listed_name in the list of `kind`; in a danger list, also the pair of `name` with `www.`, which the app
    blocks as the same site. A pair is named before a parent: it is the more specific of the two."""
    listed = _listed_in(parsed, name)
    pair = www_pair(name) if kind in DANGER_KINDS and listed != name else None
    return pair if pair and _listed_in(parsed, pair) == pair else listed


# --- The report ------------------------------------------------------------------------------------------------------

def normalise(name):
    """The name as an A-label: IDNA (homoglyphs become their punycode form), lowercase, one trailing dot dropped;
    KFL2's rules on labels and length; at least two labels, the last not all digits. None ⇒ malformed (T1)."""
    if not isinstance(name, str) or not name or len(name) > 300:
        return None
    if any(c in name for c in IDNA_DEVIATIONS):
        return None
    if name.endswith("."):
        name = name[:-1]
    out = []
    for label in name.split("."):
        if not label.isascii():
            try:
                label = label.encode("idna").decode("ascii")
            except UnicodeError:
                return None
        label = label.lower()
        if not re.fullmatch(r"[a-z0-9_-]{1,63}", label):
            return None
        out.append(label)
    result = ".".join(out)
    if len(out) < 2 or len(result) > 253 or out[-1].isdigit():
        return None
    return result


def _time(value):
    return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)


def parse_report(event):
    """The report of an `issues: opened` event (the event file only). IGNORE if the issue is not a false-positive
    form; Refusal if it is and cannot be read. The name is taken once, here."""
    issue = event.get("issue") if isinstance(event, dict) else None
    if not isinstance(issue, dict):
        return IGNORE
    body = issue.get("body")
    try:
        number, author = issue["number"], issue["user"]["login"]
        created = _time(issue["created_at"])
    except (KeyError, TypeError, ValueError):
        return IGNORE
    if not isinstance(body, str) or not isinstance(number, int) or not isinstance(author, str):
        return IGNORE
    if H_DOMAIN not in body:
        return IGNORE
    refusal = Refusal(number, author, created)
    if len(body.encode("utf-8", "replace")) > MAX_BODY:
        return refusal
    sections, current = {}, None
    for line in body.splitlines():
        if line.startswith("### "):
            current = line.strip()
            if current in sections or current not in (H_DOMAIN, H_WHERE, H_ASK, H_TICK):
                return refusal
            sections[current] = []
        elif current is None:
            if line.strip():
                return refusal
        else:
            sections[current].append(line)
    if set(sections) != {H_DOMAIN, H_WHERE, H_ASK, H_TICK}:
        return refusal
    value = {k: "\n".join(v).strip() for k, v in sections.items()}
    name = normalise(value[H_DOMAIN]) if "\n" not in value[H_DOMAIN] else None
    if name is None or value[H_WHERE] not in WHERE or value[H_ASK] not in ASK:
        return refusal
    if value[H_TICK] not in ("- [X] " + TICK, "- [x] " + TICK):
        return refusal
    return Report(number, author, created, name, ASK[value[H_ASK]])


# --- The publication -------------------------------------------------------------------------------------------------

def _read_counts(path):
    """source-counts.json's retirada_relisted, retirada_lines and retirada_relisted_since, or None."""
    try:
        raw = path.read_bytes()
        if len(raw) > MAX_SMALL:
            return None
        doc = strict_json.loads(raw)
        relisted, lines, since = doc["retirada_relisted"], doc["retirada_lines"], doc["retirada_relisted_since"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    for n in (relisted, lines):
        if not isinstance(n, int) or isinstance(n, bool) or n < 0:
            return None
    if since is not None:
        if not (isinstance(since, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", since)):
            return None
        try:
            since = datetime.date.fromisoformat(since)
        except ValueError:
            return None
    return {"retirada_relisted": relisted, "retirada_lines": lines, "retirada_relisted_since": since}


def read_release(release_dir, now=None):
    """The current publication from a directory with its assets, or Unreadable (decision (j); C6): manifest.json
    strict, every domain list present with the manifest's size and SHA-256 and a valid KFL2. A manifest with
    `withheld` or `incomplete` is read (amendment 67). With `now`, a manifest more than 48 hours in the future is unreadable
    (CRY-004's guard of scripts/fetch_snapshot.py). source-counts.json is read apart: unreadable counts leave
    `counts` None."""
    d = Path(release_dir)
    try:
        raw = (d / "manifest.json").read_bytes()
        if len(raw) > MAX_SMALL:
            return Unreadable("manifest too large")
        manifest = strict_json.load_manifest(raw)
    except (OSError, ValueError):
        return Unreadable("manifest unreadable")
    if not isinstance(manifest, dict) or not MANIFEST_KEYS <= set(manifest) <= MANIFEST_KEYS | MANIFEST_OPTIONAL:
        return Unreadable("manifest fields")
    at = manifest["generated_at"]
    if manifest["format"] != 1 or not isinstance(at, str) or not isinstance(manifest["lists"], list):
        return Unreadable("manifest format")
    try:
        generated = _time(at)
    except ValueError:
        return Unreadable("generated_at")
    if now is not None and generated > now + MAX_FUTURE:
        return Unreadable("generated_at in the future")
    withheld = manifest.get("withheld", [])
    if not isinstance(withheld, list) or not all(isinstance(k, str) for k in withheld):
        return Unreadable("withheld")
    if any(isinstance(i, dict) and i.get("kind") in withheld for i in manifest["lists"]):
        return Unreadable("a kind both published and withheld")
    incomplete = manifest.get("incomplete", [])
    published = [i.get("kind") for i in manifest["lists"] if isinstance(i, dict)]
    if not isinstance(incomplete, list) or not all(isinstance(k, str) and k in published for k in incomplete) \
            or len(set(incomplete)) != len(incomplete):
        return Unreadable("incomplete")
    try:
        carried = tuple(carry_lists.carried_dates(manifest))
    except ValueError:
        return Unreadable("carried")
    if not set(carried) <= set(published):
        return Unreadable("carried")
    lists = {}
    for item in manifest["lists"]:
        if not isinstance(item, dict) or not isinstance(item.get("kind"), str):
            return Unreadable("list entry")
        kind = item["kind"]
        if kind not in READ_KINDS:
            continue
        if set(item) != LIST_KEYS or kind in lists:
            return Unreadable("list fields")
        name, sha, size, sources = item["file"], item["sha256"], item["size"], item["sources"]
        if not (isinstance(name, str) and FILE_NAME.match(name) and isinstance(sha, str)
                and re.fullmatch(r"[0-9a-f]{64}", sha) and isinstance(size, int) and isinstance(sources, list)):
            return Unreadable("list fields")
        named = []
        for s in sources:
            if not (isinstance(s, dict) and isinstance(s.get("name"), str) and isinstance(s.get("url"), str)):
                return Unreadable("sources")
            named.append((s["name"], s["url"]))
        try:
            data = (d / name).read_bytes()
        except OSError:
            return Unreadable("list missing")
        if len(data) != size or hashlib.sha256(data).hexdigest() != sha:
            return Unreadable("list does not match the manifest")
        try:
            parsed = _kfl(data)
        except ValueError:
            return Unreadable("list is not KFL2")
        lists[kind] = (parsed, tuple(named))
    return Release(date=at[:10], lists=lists, counts=_read_counts(d / "source-counts.json"),
                   withheld=tuple(withheld), incomplete=tuple(incomplete), carried=carried)


def via_for(url, attribution_url=None):
    """`<via-fuente>` (rule 4.1.1): a GitHub-hosted source's issues page; else its attribution page; else its home."""
    parts = urllib.parse.urlsplit(url)
    path = [p for p in parts.path.split("/") if p]
    if parts.hostname in ("github.com", "raw.githubusercontent.com") and len(path) >= 2:
        return "https://github.com/%s/%s/issues" % (path[0], path[1])
    if attribution_url:
        return attribution_url
    return "https://%s/" % parts.hostname


def vias_from_sources(doc):
    """{source name: `<via-fuente>`}: the fixed table, from data/sources.json."""
    return {s["name"]: via_for(s["url"], s.get("attribution_url")) for s in doc["sources"]}


def lookup(release, name, vias):
    """[(kind, listed name, sources)] for every blocking list of the publication that lists `name` (in a
    danger list, or its pair with `www.`); `sources` is
    every source the manifest names for the kind, in its order, each [name, via] or None for the project's own
    list (one source: T6/T8; several: T6m/T8m). [] only if the publication can tell that no list holds it; Caution
    for counsel's T5p (no kind withheld, every blocking kind published, in none of them, in exactly one «Precaución»
    list); UNKNOWN otherwise: a withheld kind (amendment 67: the source may still list it) or an incomplete list of
    names, a name in both
    «Precaución» lists or in one of a publication without every blocking kind, a danger kind with several sources
    (which of them lists the name is not known), a kind whose one source is the project's own list (never
    named as a source), and any name while a list of names is of an earlier publication: the answers give one date."""
    if set(release.carried) & set(READ_KINDS):
        return UNKNOWN
    found = []
    for kind in LIST_NAMES:
        if kind not in release.lists:
            continue
        data, sources = release.lists[kind]
        listed = _blocking_entry(data, name, kind)
        if listed:
            if not sources or (len(sources) > 1 and kind in DANGER_KINDS):
                return UNKNOWN
            if len(sources) == 1 and sources[0][1] == OWN_URL % kind:
                return UNKNOWN  # T6 would name the own list as «la fuente EgtKorin» (review FP-5b, R1-m1)
            if len(sources) == 1:
                named = [[s, vias.get(s) or via_for(u)] for s, u in sources]
            else:
                named = [None if u == OWN_URL % kind else [s, vias.get(s) or via_for(u)] for s, u in sources]
            found.append((kind, listed, named))
    if found:
        return found
    if release.withheld or set(release.incomplete) & set(READ_KINDS):
        return UNKNOWN
    caution = [(k, _listed_in(release.lists[k][0], name)) for k in CAUTION_KINDS if k in release.lists]
    caution = [(k, listed) for k, listed in caution if listed]
    if not caution:
        return found
    if len(caution) == 1 and all(k in release.lists for k in LIST_NAMES):
        return Caution(*caution[0])
    return UNKNOWN


# --- Texts -----------------------------------------------------------------------------------------------------------

def load_texts(path=TEXTS_FILE):
    """{text id: {"es": text, "en": text}} from docs/legal/textos-avisos.md (`## ... · `id`` then the quoted
    «Español» and «English» blocks)."""
    texts, tid, lang = {}, None, None
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^## .* · `([a-z_]+)`$", line)
        if m:
            tid, lang = m.group(1), None
            texts[tid] = {"es": [], "en": []}
        elif line in ("**Español:**", "**English:**"):
            lang = "es" if line == "**Español:**" else "en"
        elif tid and lang and line.startswith(">"):
            texts[tid][lang].append(line[2:] if line.startswith("> ") else "")
    return {k: {lg: "\n".join(v[lg]) for lg in v} for k, v in texts.items()}


_TEXTS = None
PLACEHOLDER = re.compile(
    r"<(dominio|lista|fuentes|fuente|via-fuente|fecha|numero|fecha-hoy|n|m|numeros|sin-comprobar|ultima|via-formal)>")


def text(tid, lang):
    global _TEXTS
    if _TEXTS is None:
        _TEXTS = load_texts()
    return _TEXTS[tid][lang]


def fill(template, values):
    """A fixed text with its markers replaced by the workflow's own data: `` `<x>` `` (or `<x>`) becomes the value.
    The domain is given between backticks by the caller, so it is code, never a link."""
    for key, value in values.items():
        template = template.replace("`<%s>`" % key, value).replace("<%s>" % key, value)
    if PLACEHOLDER.search(template):
        raise ValueError("a marker was left in a fixed text")
    return template


def marker(state):
    """The hidden first line of the workflow's comments: its own record of the report (no hyphen, so no `-->`; no
    `<` or `>`, so MARK always reads it back)."""
    raw = json.dumps(state, sort_keys=True, ensure_ascii=True)
    return "<!-- egtkorin-fp %s -->" % raw.replace("-", "\\u002d").replace("<", "\\u003c").replace(">", "\\u003e")


def read_marker(comment):
    """The record in one of the workflow's comments, or None."""
    m = MARK.match(comment or "")
    if not m:
        return None
    try:
        state = json.loads(m.group(1))
    except ValueError:
        return None
    if not isinstance(state, dict) or not isinstance(state.get("name"), str) or normalise(state["name"]) != state["name"]:
        return None
    return state


def reply(tid, values, pairs=(), state=None):
    """A T text: Spanish, its automatic line, English, its automatic line (rules 4.1.5 and 4.1.7). With pairs, the
    text is repeated for each list (rule 4.1.3): with its one source, or, formed from several, as T6m/T8m with
    every source of the manifest in `<fuentes>`."""
    out = [] if state is None else [marker(state)]
    for lang in ("es", "en"):
        rows = pairs or [None]
        for pair in rows:
            v, t = dict(values), tid
            if pair is not None:
                kind, listed, sources = pair
                v.update({"dominio": "`%s`" % listed, "lista": LIST_NAMES[kind][0 if lang == "es" else 1]})
                if len(sources) == 1:
                    v.update({"fuente": sources[0][0], "via-fuente": sources[0][1]})
                else:
                    t = tid + "_multi"
                    v["fuentes"] = "\n".join(OWN_LINE[lang] if s is None else "- **%s**: %s" % (s[0], s[1])
                                             for s in sources)
            out.append(fill(text(t, lang), v))
        out.append(CLOSING[lang])
    return "\n\n".join(out) + "\n"


def _multi(tid, pairs):
    """The text id an action is known by: T6m/T8m's when a list in it is formed from several sources."""
    return tid + "_multi" if any(len(p[2]) > 1 for p in pairs) else tid


def _title(name=None):
    return TITLE_PREFIX if name is None else "%s: %s" % (TITLE_PREFIX, name)


def _closed(number, tid, comment, title=None, labels=()):
    return Action(number, tid, comment, close=True, lock=True, title=title, add_labels=labels)


# --- Decisions -------------------------------------------------------------------------------------------------------

def triage(report, release, vias, others, now):
    """The answer to a report just opened. `others`: the other false-positive reports ({number, author,
    created_at, open, name}). Flood (T3), malformed (T1), add (T4), duplicate (T2): closed at once. Then the
    publication: unreadable (T9, open), read but unable to answer (T9b, open), listed (T6, open), not listed (T5,
    closed)."""
    n = report.number
    recent = [o for o in others if o["number"] != n and o["author"] == report.author
              and now - o["created_at"] < datetime.timedelta(hours=24)]
    still_open = [o for o in others if o["number"] != n and o.get("open")]
    if len(recent) + 1 > MAX_PER_ACCOUNT_24H or len(still_open) + 1 > MAX_OPEN:
        return _closed(n, "over_limit", reply("over_limit", {}),
                       _title())
    if isinstance(report, Refusal):
        return _closed(n, "malformed", reply("malformed", {}),
                       _title())
    name = report.name
    base = {"dominio": "`%s`" % name}
    if report.ask == "add":
        return _closed(n, "add_request", reply("add_request", base, state={"name": name, "state": "closed"}),
                       _title(name))
    twins = sorted(o["number"] for o in still_open if o.get("name") == name)
    if twins:
        return _closed(n, "duplicate", reply("duplicate", dict(base, numero=str(twins[0])),
                                             state={"name": name, "state": "closed"}), _title(name))
    if isinstance(release, Unreadable):
        return Action(n, "lists_unreadable", reply("lists_unreadable", base, state={"name": name, "state": "pending"}),
                      title=_title(name))
    pairs = lookup(release, name, vias)
    if pairs is UNKNOWN:
        return _inconclusive(n, name, release, _title(name))
    if isinstance(pairs, Caution):
        return _caution(n, name, pairs, release, _title(name))
    if not pairs:
        return _closed(n, "not_listed", reply("not_listed", dict(base, fecha=release.date),
                                              state={"name": name, "state": "closed"}), _title(name))
    state = {"name": name, "state": "listed", "date": release.date, "pairs": [list(p) for p in pairs]}
    return Action(n, _multi("listed_facts", pairs), reply("listed_facts", {"fecha": release.date}, pairs, state),
                  title=_title(name))


def _inconclusive(number, name, release, title=None):
    """T9b: the publication of `release` was read and cannot answer about `name` (a withheld kind, a name only in a
    «Precaución» list, several sources in a danger kind). The record says so, for the closing (T9b's, not T9's)."""
    state = {"name": name, "state": "pending", "why": "inconclusive"}
    return Action(number, "lists_inconclusive",
                  reply("lists_inconclusive", {"dominio": "`%s`" % name, "fecha": release.date}, state=state),
                  title=title)


def _caution(number, name, caution, release, title=None):
    """T5p, a final answer like T5: closed."""
    values_es = {"dominio": "`%s`" % caution.listed, "fecha": release.date, "lista": CAUTION_NAMES[caution.kind][0]}
    values_en = dict(values_es, lista=CAUTION_NAMES[caution.kind][1])
    comment = "\n\n".join((marker({"name": name, "state": "closed"}), fill(text("caution_only", "es"), values_es),
                            CLOSING["es"], fill(text("caution_only", "en"), values_en), CLOSING["en"])) + "\n"
    return _closed(number, "caution_only", comment, title)


def _own_records(comments):
    return [s for s in (read_marker(c.get("body")) for c in comments if c.get("author") == BOT) if s]


def daily_look(issue, comments, release, vias, now):
    """The look at an open report: the name from the workflow's own first comment, the state from its last one.
    Never reads the issue body. None: nothing to do today."""
    records = _own_records(comments)
    if not records:
        return None
    name, last, n = records[0]["name"], records[-1], issue["number"]
    if last.get("state") not in ("pending", "listed"):
        return None
    expired = now - issue["created_at"] >= datetime.timedelta(days=LOOK_DAYS)
    done = {"name": name, "state": "closed"}
    # A publication older than the one the record was made with (a release put back by hand) says nothing new.
    unreadable = isinstance(release, Unreadable)
    older = not unreadable and release.date < last.get("date", "")
    pairs = UNKNOWN if unreadable or older else lookup(release, name, vias)
    if pairs is UNKNOWN:
        # Read and unable to answer (not T9's «cannot read»): said once, so that the closing can be T9's only when
        # no publication of the period was read.
        read = not unreadable and not older
        said = any(r.get("why") == "inconclusive" for r in records)
        if last["state"] == "listed" and last.get("pairs") and last.get("date"):
            if not expired:
                return None
            pairs = [tuple(p) for p in last["pairs"]]
            return _closed(n, _multi("still_listed_closed", pairs),
                           reply("still_listed_closed", {"fecha": last["date"]}, pairs, done),
                           labels=(LABEL_STILL,))
        if expired and (said or read):
            return _closed(n, "lists_inconclusive_closed",
                           reply("lists_inconclusive_closed", {"dominio": "`%s`" % name}, state=done))
        if expired:
            return _closed(n, "lists_unreadable_closed", reply("lists_unreadable_closed", {}, state=done))
        if read and not said:
            return _inconclusive(n, name, release)
        return None
    if isinstance(pairs, Caution):
        return _caution(n, name, pairs, release)
    base = {"dominio": "`%s`" % name, "fecha": release.date}
    if not pairs:
        tid = "not_listed" if last["state"] == "pending" else "left_lists"
        return _closed(n, tid, reply(tid, base, state=done))
    if expired:
        return _closed(n, _multi("still_listed_closed", pairs),
                       reply("still_listed_closed", {"fecha": release.date}, pairs, done),
                       labels=(LABEL_STILL,))
    if last["state"] == "pending":
        state = {"name": name, "state": "listed", "date": release.date, "pairs": [list(p) for p in pairs]}
        return Action(n, _multi("listed_facts", pairs), reply("listed_facts", {"fecha": release.date}, pairs, state))
    return None


def _both(tid, values_es, values_en=None):
    return fill(text(tid, "es"), values_es) + "\n\n" + fill(text(tid, "en"), values_en or values_es) + "\n"


def monthly_relation(labelled, release, now):
    """Day 1 of each month (C5, amendment 70): the reports closed still listed (label `sigue-listado`;
    {number, name}) re-read against the current publication. Numbers only, never a domain. R2's «siguen listados»
    counts only the reports checked still listed (review FP-5b, R1-m2): one the publication cannot answer about, or
    whose name is now only in a «Precaución» list, is in neither count, keeps its label and gets no T7."""
    today = now.date().isoformat()
    numbers = sorted(r["number"] for r in labelled)
    if isinstance(release, Unreadable):
        return Relation(numbers, [], _both("relation_unreadable", {"fecha-hoy": today}))
    still, actions, unchecked = [], [], []
    for r in sorted(labelled, key=lambda r: r["number"]):
        found = lookup(release, r["name"], {})
        if found is UNKNOWN or isinstance(found, Caution):
            unchecked.append(r["number"])
        elif found:
            still.append(r["number"])
        else:
            actions.append(Action(r["number"], "left_lists",
                                  reply("left_lists", {"dominio": "`%s`" % r["name"], "fecha": release.date},
                                        state={"name": r["name"], "state": "closed"}),
                                  remove_labels=(LABEL_STILL,)))
    if not still and not actions and not unchecked:
        return Relation([], [], _both("relation_empty", {"fecha-hoy": today}))
    values = {"fecha-hoy": today, "fecha": release.date, "n": str(len(still)), "m": str(len(actions)),
              "numeros": ", ".join("#%d" % k for k in still) or "—", "sin-comprobar": str(len(unchecked))}
    texts = [_relation_text(lang, len(still), len(unchecked)) for lang in ("es", "en")]
    return Relation(still, actions, fill(texts[0], values) + "\n\n" + fill(texts[1], values) + "\n", unchecked)


def _relation_text(lang, n, unchecked):
    """R2 with counsel's «sin comprobar» line (only if `unchecked` > 0) right after the «siguen listados» bullet,
    which goes when `n` is 0 (docs/legal/dictamenes/2026-12-20-r2-sin-comprobar.md)."""
    lines = text("relation", lang).split("\n")
    at = next(i for i, line in enumerate(lines) if line.startswith("- ") and "`<n>`" in line)
    extra = [text("relation_unchecked", lang)] if unchecked else []
    return "\n".join(lines[:at] + (lines[at:at + 1] if n or not unchecked else []) + extra + lines[at + 1:])


def watchdog(relation, last_record, now):
    """R5: reports in the relation (still listed or not checked) and no review recorded in
    docs/legal/revision-mensual.md for 45 days."""
    if not relation.still and not relation.unchecked:
        return None
    if last_record is not None and (now.date() - last_record).days <= REVIEW_DAYS:
        return None
    n = str(len(relation.still) + len(relation.unchecked))
    last = last_record.isoformat() if last_record else None
    return _both("watchdog", {"n": n, "ultima": last or "ninguna"}, {"n": n, "ultima": last or "none"})


def watchdog_relisted(release, last_look, now, last_posted=None):
    """R9′ (amendment 73): retirada_relisted > 0 and 7 days since the later of retirada_relisted_since and the last
    look recorded; the count only. R10 if the counts cannot be read, never silence. At most once every 7 days."""
    if last_posted is not None and (now.date() - last_posted).days < RELISTED_DAYS:
        return None
    if isinstance(release, Unreadable) or release.counts is None:
        return RELISTED_MARK + "\n" + _both("watchdog_relisted_unreadable", {})
    n = release.counts["retirada_relisted"]
    if n == 0:
        return None
    dates = [d for d in (release.counts["retirada_relisted_since"], last_look) if d is not None]
    if dates and (now.date() - max(dates)).days < RELISTED_DAYS:
        return None
    return RELISTED_MARK + "\n" + _both("watchdog_relisted", {"n": str(n)})


def _record_dates(text, pattern):
    dates = []
    for line in text.splitlines():
        m = re.match(pattern, line)
        if m:
            try:
                dates.append(datetime.date.fromisoformat(m.group(1)))
            except ValueError:
                pass
    return max(dates) if dates else None


def last_review(text):
    """The date of the last monthly review line (R7) of docs/legal/revision-mensual.md, or None."""
    return _record_dates(text, r"^- (\d{4}-\d{2}-\d{2}) · relación del \d{4}-\d{2}-\d{2} · ")


def last_relisted_look(text):
    """The date of the last look at the relisted names (R8) of docs/legal/revision-mensual.md, or None."""
    return _record_dates(text, r"^- (\d{4}-\d{2}-\d{2}) · nombres vueltos a listar: \d+ · revisados: \d+$")


# --- GitHub ----------------------------------------------------------------------------------------------------------

class Api:
    """GitHub's REST API with the workflow's token (issues: write and nothing else)."""

    def __init__(self, repo, token):
        self.base = "https://api.github.com/repos/%s" % repo
        self.token = token

    def call(self, method, path, payload=None):
        data = None if payload is None else json.dumps(payload).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method, headers={
            "Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "egtkorin-fp-triage"})
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read(8 << 20)
        return json.loads(raw) if raw else None

    def pages(self, path, limit=10):
        out = []
        sep = "&" if "?" in path else "?"
        for page in range(1, limit + 1):
            got = self.call("GET", "%s%sper_page=100&page=%d" % (path, sep, page))
            out.extend(got)
            if len(got) < 100:
                break
        return out

    def comments(self, number):
        return [{"author": c["user"]["login"], "body": c.get("body") or "", "created_at": c["created_at"]}
                for c in self.pages("/issues/%d/comments" % number)]

    def apply(self, action):
        n = action.number
        if action.title is not None:
            self.call("PATCH", "/issues/%d" % n, {"title": action.title})
        if action.comment:
            self.call("POST", "/issues/%d/comments" % n, {"body": action.comment})
        if action.add_labels:
            self.call("POST", "/issues/%d/labels" % n, {"labels": list(action.add_labels)})
        for label in action.remove_labels:
            self.call("DELETE", "/issues/%d/labels/%s" % (n, urllib.parse.quote(label)))
        if action.close:
            self.call("PATCH", "/issues/%d" % n, {"state": "closed", "state_reason": "completed"})
        if action.lock:
            self.call("PUT", "/issues/%d/lock" % n, {"lock_reason": LOCK_REASON})


def download_release(repo, directory):
    """The publication's assets from the public release (no token): manifest.json, source-counts.json and the
    domain lists the manifest names. A failed download leaves the file out: read_release then answers Unreadable."""
    def get(name, cap):
        url = "https://github.com/%s/releases/download/%s/%s" % (repo, RELEASE_TAG, urllib.parse.quote(name))
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "egtkorin-fp-triage"}),
                                        timeout=30) as r:
                data = r.read(cap + 1)
                if len(data) <= cap and r.length:  # cut before the end: http.client does not say it
                    raise http.client.IncompleteRead(data, r.length)
        except (urllib.error.URLError, http.client.HTTPException, OSError) as e:
            _close(e)
            return
        if len(data) <= cap:
            (Path(directory) / name).write_bytes(data)

    get("manifest.json", MAX_SMALL)
    get("source-counts.json", MAX_SMALL)
    try:
        manifest = strict_json.load_manifest((Path(directory) / "manifest.json").read_bytes())
        names = [i["file"] for i in manifest["lists"] if isinstance(i, dict) and i.get("kind") in READ_KINDS]
    except (OSError, ValueError, KeyError, TypeError):
        return
    for name in names:
        if isinstance(name, str) and FILE_NAME.match(name) and name not in ("manifest.json", "source-counts.json"):
            get(name, MAX_LIST)


def _is_report(issue):
    return "pull_request" not in issue and H_DOMAIN in (issue.get("body") or "")


def _record_name(api, number):
    records = _own_records(api.comments(number))
    return records[0]["name"] if records else None


def _close(error):
    """An error is a response too: an HTTPError left open makes Python warn on stderr (ResourceWarning, with the
    status in the text). Every branch that may catch one closes it first."""
    if isinstance(error, urllib.error.HTTPError):
        error.close()


def _warn(what, error):
    """A failure the run survives: written as a warning of the run, on one line, and the run goes on."""
    line = "%s: %s: %s" % (what, type(error).__name__, error)
    print("::warning::fp-triage: " + " ".join(line.split()).replace("::", ": :"))


def on_opened(api, event, release, vias, now):
    report = parse_report(event)
    if report is IGNORE:
        return
    answer(api, report, release, vias, now)


def answer(api, report, release, vias, now):
    """The reply to a report as if just opened (at opening, or late by the daily look: review FP-5b, I2)."""
    since = (now - datetime.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    others = {}
    for i in api.pages("/issues?state=all&since=%s&creator=%s" % (since, urllib.parse.quote(report.author)), 3):
        if _is_report(i):
            others[i["number"]] = {"number": i["number"], "author": i["user"]["login"],
                                   "created_at": _time(i["created_at"]), "open": i["state"] == "open", "name": None}
    opened = [i for i in api.pages("/issues?state=open", 5) if _is_report(i)]
    for i in opened:
        others[i["number"]] = {"number": i["number"], "author": i["user"]["login"],
                               "created_at": _time(i["created_at"]), "open": True, "name": None}
    if len(opened) <= MAX_OPEN:
        for i in opened:
            if i["number"] != report.number:
                try:  # unread, it is just not seen as a duplicate (two replies with the same facts)
                    others[i["number"]]["name"] = _record_name(api, i["number"])
                except Exception as e:  # noqa: BLE001
                    _close(e)
                    _warn("record of #%d not read" % i["number"], e)
    api.apply(triage(report, release, vias, list(others.values()), now))


def _tracking_issue(api, create):
    title = fill(text("tracking_title", "es"), {}) + " / " + fill(text("tracking_title", "en"), {})
    for i in api.pages("/issues?state=open", 5):
        if i.get("title") == title and i["user"]["login"] == BOT and "pull_request" not in i:
            return i["number"]
    if not create:
        return None
    # Not locked (review FP-5b, I3): with amendment 73's default, a locked issue could not be commented on, and the
    # relation and the watchdogs would never be posted. R0 recommends the lock; FP-6 Step 5 (3) decides it.
    return api.call("POST", "/issues", {"title": title, "body": _both("tracking_body", {})})["number"]


def _post(api, number, text, what):
    """A comment on the tracking issue; a refusal is written as a warning and the run goes on (I3)."""
    try:
        api.call("POST", "/issues/%d/comments" % number, {"body": text})
    except Exception as e:  # noqa: BLE001
        _close(e)
        _warn("%s not posted on #%d" % (what, number), e)


def _look(api, issue, release, vias, now):
    """The daily look at one open report. A report the workflow never answered (the run at opening failed before
    its first comment) is answered now, once, as if just opened; one recorded closed but still open is closed."""
    number, created = issue["number"], _time(issue["created_at"])
    comments = api.comments(number)
    records = _own_records(comments)
    if not records:
        if now - created < RECOVER_AFTER:
            return
        report = parse_report({"issue": issue})
        if report is not IGNORE:
            answer(api, report, release, vias, now)
        return
    if records[-1].get("state") == "closed":
        api.apply(Action(number, "closed", "", close=True, lock=True))
        return
    action = daily_look({"number": number, "created_at": created}, comments, release, vias, now)
    if action is not None:
        api.apply(action)


def _relation(api, release, now, record):
    labelled = []
    for i in api.pages("/issues?state=closed&labels=%s" % LABEL_STILL, 20):
        name = _record_name(api, i["number"])
        if name:
            labelled.append({"number": i["number"], "name": name})
    relation = monthly_relation(labelled, release, now)
    for action in relation.actions:
        try:  # amendment 73: a comment on a closed, locked report is not yet seen to work
            api.call("POST", "/issues/%d/comments" % action.number, {"body": action.comment})
        except Exception as e:  # noqa: BLE001 — logged, and the label still goes
            _close(e)
            _warn("no T7 on #%d" % action.number, e)
        try:
            api.call("DELETE", "/issues/%d/labels/%s" % (action.number, LABEL_STILL))
        except Exception as e:  # noqa: BLE001
            _close(e)
            _warn("label not removed from #%d" % action.number, e)
    tracking = _tracking_issue(api, create=True)
    _post(api, tracking, relation.text, "relation")
    warning = watchdog(relation, last_review(record), now)
    if warning:
        _post(api, tracking, warning, "R5")


def _relisted(api, release, now, record):
    tracking = _tracking_issue(api, create=False)
    posted = None
    if tracking is not None:
        dates = [_time(c["created_at"]).date() for c in api.comments(tracking)
                 if c["author"] == BOT and c["body"].startswith(RELISTED_MARK)]
        posted = max(dates) if dates else None
    warning = watchdog_relisted(release, last_relisted_look(record), now, posted)
    if warning:
        tracking = tracking or _tracking_issue(api, create=True)
        _post(api, tracking, warning, "R9′/R10")


def on_schedule(api, release, vias, now):
    """The daily run. A failure on one report or in one block is logged and the rest goes on (review FP-5b, I2)."""
    try:
        issues = [i for i in api.pages("/issues?state=open", 5) if _is_report(i)]
    except Exception as e:  # noqa: BLE001
        _close(e)
        _warn("open reports not listed", e)
        issues = []
    for i in issues:
        try:
            _look(api, i, release, vias, now)
        except Exception as e:  # noqa: BLE001
            _close(e)
            _warn("look at #%s failed" % i.get("number"), e)
    try:
        record = REVIEW_FILE.read_text(encoding="utf-8")
    except OSError:
        record = ""
    if now.day == 1:
        try:
            _relation(api, release, now, record)
        except Exception as e:  # noqa: BLE001
            _close(e)
            _warn("monthly relation failed", e)
    try:
        _relisted(api, release, now, record)
    except Exception as e:  # noqa: BLE001
        _close(e)
        _warn("relisted watchdog failed", e)


def main():
    env = os.environ
    api = Api(env["GITHUB_REPOSITORY"], env["GITHUB_TOKEN"])
    now = datetime.datetime.now(datetime.timezone.utc)
    vias = vias_from_sources(strict_json.loads(SOURCES_FILE.read_bytes()))
    with tempfile.TemporaryDirectory() as d:
        download_release(env["GITHUB_REPOSITORY"], d)
        release = read_release(d, now)
    if isinstance(release, Unreadable):
        print("fp-triage: the publication cannot be read (%s)" % release.reason)
    if env.get("GITHUB_EVENT_NAME") == "issues":
        with open(env["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
            event = json.load(f)
        if event.get("action") == "opened":
            on_opened(api, event, release, vias, now)
    elif env.get("GITHUB_EVENT_NAME") == "schedule":
        on_schedule(api, release, vias, now)
    return 0


if __name__ == "__main__":
    sys.exit(main())
