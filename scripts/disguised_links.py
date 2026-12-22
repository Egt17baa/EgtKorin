#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Texts and QR codes with a disguised link, for core/crates/korin-core/tests/check_generated.rs: the third judge of the
link check, after the oracle and the model of a browser of that folder.

It shares nothing with the engine. Each text is built from a name whose host is known, so nobody has to look for it; and
the characters that a browser reads as an ASCII letter come from Python's `unicodedata` (NFKC and case folding), not from
the crate that the engine uses. That table changes with the Unicode version of Python, so the first line of the output
says it: after a change of Python, a new failure may be a character that the engine does not know yet.

Usage: disguised_links.py <seed> <how many>. The same seed and the same Python give the same output. After the first
line, one line for each text, with four fields between tabs:
- `text` (to check as a pasted text and as the content of a code) or `code` (a code with fields);
- `cut` when a tab or a line break is inside the name and nobody can take its parts for whole names, so with nothing
  listed the result is never clean; `-` otherwise;
- the host a browser opens, as the lists have it: with it listed, the result is «Peligro»;
- the text, as a JSON string.
Standard library only.
"""
import collections
import json
import random
import sys
import unicodedata
from urllib.parse import quote

ASCII = "abcdefghijklmnopqrstuvwxyz0123456789-"
IGNORED = [chr(c) for c in [0xAD, 0x200B, 0x2060, 0x2064, 0xFEFF, *range(0xFE00, 0xFE10), 0xE0100, 0xE01EF, 0x180B, 0x180F]]
DOTS = "\u3002\uff0e\uff61"
BREAKS = ["\t", "\n", "\r", "\r\n", "\n\n"]
NAMES = ["phish.test", "ph-ish.test", "sub.a.phish.co.uk", "i\u2764mal.test", "caf\u00e9-malo.example",
         "\u4e2d\u56fdmal.test", "phish.invalid", "\u0431\u0430\u043d\u043a.test", "b\u00fccher\u4e2d.test"]
BEFORE = ["", "", "", "Entra en ", "\U0001f449", "\u00ab", "(", "\u00a1", "\u2014", "Web: ", "1) ", "Oferta/", "y/", "*",
          "\u2705 ", "\u00bf", ">", "\u201c", "[aqui](", "hola\n", "#", "\u200f", "\u061f "]
SCHEMES = ["", "", "https://", "HTTP://", "https:", "https:\\\\", "http:/", "https:////", "//", "www."]
USERS = ["", "", "", "ana@", "banco.test@", "a:b@", "https%3A%2F%2Fbanco.test@", "banco.test\uff0f@", "x\"y@", "a@b@",
         "\u4e2d\u6587@", "banco.test:443@", "%40@"]
AFTER = ["", "/", "/acceso", "?x=1", "#a", "\\x", ":443/a", ":0443", ".", "./a", "/a\u00ab", "\u00bb", ")", "!", " hoy",
         ", mira", "\u201d", "\U0001f448", "\u3002", "...", "\n", "\nGracias", " \n", "/%zz", "/%E0", "?u=banco.test",
         "/@banco.test", "#@x", "\u2026", "\u060c", "\u061f", "|", "'s"]
CODE_AFTER = ["", "/", "/a", ":443/a", "?x", "."]


def written_as():
    """For each character of ASCII, the others that a browser reads as it."""
    same = collections.defaultdict(list)
    for code in range(0x80, 0x110000):
        c = chr(code)
        if unicodedata.category(c) in ("Cn", "Co", "Cs"):
            continue
        read = unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", c).casefold())
        if len(read) == 1 and read in ASCII:
            same[read].append(c)
    return same


def ascii_host(name):
    return ".".join(label if label.isascii() else "xn--" + label.encode("punycode").decode() for label in name.split("."))


class Generator:
    def __init__(self, seed):
        self.random = random.Random(seed)
        self.same = written_as()

    def escaped(self, text):
        return "".join(self.random.choice(["%%%02X", "%%%02x"]) % byte for byte in text.encode())

    def one(self, c):
        """`c` in one of the ways a browser reads as `c`."""
        pick, way = self.random.choice, self.random.randrange(5)
        if c == ".":
            return pick(DOTS) if 0 < way < 4 else self.escaped("." if way == 0 else pick(DOTS))
        if way == 0:
            return self.escaped(c)
        if way == 1 and len(c.upper()) == 1:
            return c.upper()
        if way in (2, 3) and self.same[c]:
            other = pick(self.same[c])
            return other if way == 2 else self.escaped(other)
        return unicodedata.normalize("NFD", c) if way == 4 else c

    def disguised(self, name, cut):
        pick, chance, out = self.random.choice, self.random.random, ""
        much = pick([0.1, 0.3, 0.6])
        for at, c in enumerate(name):
            if at and chance() < much / 3:
                out += self.escaped(pick(IGNORED)) if chance() < 0.3 else pick(IGNORED) * pick([1, 1, 3])
            out += self.one(c) if chance() < much else c
        for _ in range(pick([1, 1, 2, 4]) if cut else 0):
            at = self.random.randrange(1, len(out))  # Inside an escape too.
            out = out[:at] + pick(BREAKS) + out[at:]
        return out

    def link(self):
        """The host, a link to it with no more around, whether a break cuts it, and whether it has a scheme."""
        pick = self.random.choice
        name, scheme, user = pick(NAMES), pick(SCHEMES), pick(USERS)
        cut = self.random.random() < 0.35
        host = ascii_host(name)
        if name == "phish.invalid" and scheme in ("", "//", "www."):
            scheme = "https://"  # A bare name needs a known suffix.
        if scheme == "www.":
            host, user = "www." + host, ""
        return host, scheme + user + self.disguised(name, cut), cut, scheme not in ("", "//")

    def text(self):
        host, link, cut, has_scheme = self.link()
        text = self.random.choice(BEFORE) + link + self.random.choice(AFTER)
        has_space = any(c.isspace() and c not in "\t\n\r" for c in text.strip())
        return "text", cut and (has_scheme or not has_space), host, text

    def code(self):
        host, link, cut, has_scheme = self.link()
        value = link + self.random.choice(CODE_AFTER)
        kind = self.random.choice(list(CODES))
        make, is_address = CODES[kind]
        if kind == "sepa" and cut:
            value, cut = value.translate({ord(c): None for c in "\t\r\n"}), False  # Each line is a field.
        return "code", cut and (has_scheme or is_address), host, make(self, value)

    def folded(self, line):
        """A line of a contact, in several lines."""
        out = ""
        while len(line) > 20:
            at = self.random.randrange(5, 20)
            out += line[:at] + self.random.choice(["\r\n ", "\n ", "\n\t"])
            line = line[at:]
        return out + line


def mecard(value):
    return "".join("\\" + c if c in "\\;:,\"" else c for c in value)


def vcard(value):
    value = value.replace("\\", "\\\\").replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\\n")
    return value.replace(",", "\\,").replace(";", "\\;")


def contact(line):
    return f"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ana\r\n{line}\r\nEND:VCARD"


# How each code is made, and whether its value is one address: a break in it is then no end of the name.
CODES = {
    "mecard": (lambda g, v: f"MECARD:N:Ana;TEL:600111222;URL:{mecard(v)};;", True),
    "mecard, two": (lambda g, v: f"mecard:N:Ana;URL:https\\://tienda.test/;URL:{mecard(v)};;", True),
    "mecard, note": (lambda g, v: f"MECARD:N:Ana;EMAIL:ana@tienda.test;NOTE:{mecard(v)};;", False),
    "vcard": (lambda g, v: contact("URL:" + vcard(v)), True),
    "vcard, folded": (lambda g, v: contact(g.folded("item1.URL;TYPE=WORK:" + vcard(v))), True),
    "vcard, note": (lambda g, v: contact(g.folded("NOTE:" + vcard(v))), False),
    "smsto": (lambda g, v: "SMSTO:600111222:Entra " + v, False),
    "sms": (lambda g, v: "sms:600111222?body=" + quote("Entra " + v), False),
    "mailto": (lambda g, v: "mailto:ana@tienda.test?subject=hola&body=" + quote(v), False),
    "geo": (lambda g, v: "geo:40.1,-3.7?q=" + quote(v), False),
    "bitcoin": (lambda g, v: "bitcoin:abc123?message=" + quote(v), False),
    "ethereum": (lambda g, v: "ethereum:0xabc?message=" + quote(v), False),
    "sepa": (lambda g, v: "BCD\n002\n1\nSCT\n\nAna\nES0000\nEUR1\n\n\n\n" + v, False),
    "wifi": (lambda g, v: f"WIFI:T:WPA;S:{mecard(v)};P:x;;", False),
    "urlto": (lambda g, v: "URLTO:titulo:" + v, False),
    "matmsg": (lambda g, v: f"MATMSG:TO:a@tienda.test;SUB:x;BODY:{v};;", False),
}


def lines(seed, count):
    generator = Generator(seed)
    yield f"# Unicode {unicodedata.unidata_version}, seed {seed}"
    for n in range(count):
        kind, cut, host, text = generator.code() if n % 2 else generator.text()
        yield "\t".join([kind, "cut" if cut else "-", host, json.dumps(text)])


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    for line in lines(int(sys.argv[1]), int(sys.argv[2])):
        print(line)


if __name__ == "__main__":
    main()
