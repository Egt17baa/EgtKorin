#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Fails if product code could open a listening socket or an exported runtime receiver (a door).

Scans android/app/src (Kotlin, Java; every source set except test*/androidTest*) and core/crates/*/src
(Rust; `#[cfg(test)]` items and tests/ directories are skipped) for: any *ServerSocket* type (also
createServerSocket, SSLServerSocket*, LocalServerSocket, *ServerSocketChannel), TcpListener, UnixListener,
UnixDatagram, embedded HTTP/WebSocket servers (NanoHTTPD, HttpServer, WebSocketServer, embeddedServer,
*ApplicationEngine), *DatagramChannel, Bluetooth listenUsing*, NsdManager registerService, `.listen(` and
libc::listen, a Kotlin/Java DatagramSocket with any argument but 0 (DatagramSocket(null).bind, a port
variable), a Rust UdpSocket::bind to a fixed port or whose bound variable is not `.connect(`ed within the
next lines, an alias of DatagramSocket or UdpSocket (`import ... as`, `use ... as`, a type alias, a
`::DatagramSocket` reference: audit M6), and a Kotlin/Java registerReceiver( call without RECEIVER_NOT_EXPORTED. Comments and the
contents of string/char literals are ignored. A reviewed per-line exception is
`// no-listener-ok: <reason>` (reason required) on the same line. Exit 0 if clean, 1 otherwise (findings
on stderr). Standard library only.
"""
import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MARKER = re.compile(r"//\s*no-listener-ok:\s*\S")
# How many following lines of the same function may hold the `.connect(` of a UdpSocket::bind.
CONNECT_WINDOW = 12

COMMON = re.compile(
    r"\b(\w*ServerSocket\w*|TcpListener|UnixListener|UnixDatagram|NanoHTTPD|HttpServer|WebSocketServer|"
    r"embeddedServer|\w*ApplicationEngine|\w*DatagramChannel|listenUsing\w*|registerService|"
    r"SunHttpServer)\b")
LISTEN_CALL = re.compile(r"(?:\blibc::|\.)listen\s*\(")
DATAGRAM = re.compile(r"\bDatagramSocket\s*\(\s*([^)]*?)\s*\)")
RUST_BIND = re.compile(r"\bUdpSocket::bind\b")
FIXED_PORT = re.compile(r"""(?::\s*0*[1-9]\d*\s*["']|,\s*0*[1-9]\d*\s*\)|:\s*0*[1-9]\d*\b)""")
REGISTER_RECEIVER = re.compile(r"\bregisterReceiver\s*\(")
# Audit M6: a name the DatagramSocket / UdpSocket checks would not see (import or type alias, constructor
# reference). The aliased type is a finding itself; use the real name.
KT_ALIAS = re.compile(r"\bDatagramSocket\s+as\b|\btypealias\s+\w+\s*=\s*[\w.]*\bDatagramSocket\b|::\s*DatagramSocket\b")
RUST_ALIAS = re.compile(r"\bUdpSocket\s+as\b|\btype\s+\w+\s*(?:<[^>]*>)?\s*=\s*[\w:]*\bUdpSocket\b")


def strip_comments(text, rust=False):
    """The text with comments and the contents of string and char literals blanked (quotes, newlines and
    columns kept). Handles "..." with escapes, Kotlin/Java triple-quoted strings, Rust r#"..."# raw strings
    and nested Rust block comments."""
    out, i, n = [], 0, len(text)

    def blank(s):
        return re.sub(r"[^\n]", " ", s)

    while i < n:
        c, two = text[i], text[i:i + 2]
        if two == "//":
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif two == "/*":
            depth, j = 1, i + 2
            while j < n and depth:
                if rust and text[j:j + 2] == "/*":
                    depth, j = depth + 1, j + 2
                elif text[j:j + 2] == "*/":
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            out.append(blank(text[i:j]))
            i = j
        elif rust and c == "r" and re.match(r'r#*"', text[i:i + 12]) and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            hashes = len(re.match(r"r(#*)", text[i:]).group(1))
            close = '"' + "#" * hashes
            j = text.find(close, i + 2 + hashes)
            j = n if j < 0 else j + len(close)
            out.append(blank(text[i:j]))
            i = j
        elif text.startswith('"""', i) and not rust:
            j = text.find('"""', i + 3)
            j = n if j < 0 else j + 3
            out.append('"' + blank(text[i + 1:j - 1]) + '"' if j - i >= 2 else blank(text[i:j]))
            i = j
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
            out.append('"' + blank(text[i + 1:j - 1]) + '"' if j - i >= 2 else blank(text[i:j]))
            i = j
        elif c == "'":
            m = re.match(r"'(?:\\[^']*|[^\\'\n])'", text[i:i + 12])
            if m:
                out.append("'" + blank(m.group(0)[1:-1]) + "'")
                i += len(m.group(0))
            else:  # a Rust lifetime
                out.append(c)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def skip_cfg_test(lines):
    """Indexes of lines inside `#[cfg(test)]` items (a mod or a fn), by brace matching."""
    skipped, i = set(), 0
    while i < len(lines):
        if re.match(r"\s*#\[cfg\(test\)\]", lines[i]):
            depth, started, j = 0, False, i
            while j < len(lines):
                code = lines[j]
                skipped.add(j)
                for ch in code:
                    if ch == "{":
                        depth, started = depth + 1, True
                    elif ch == "}":
                        depth -= 1
                if started and depth <= 0:
                    break
                if not started and code.rstrip().endswith(";") and j > i:
                    break
                j += 1
            i = j + 1
        else:
            i += 1
    return skipped


def call_text(lines, idx, start):
    """The text of a call from lines[idx][start:] to its balancing `)` (at most 8 lines)."""
    depth, buf, seen = 0, [], False
    for k in range(idx, min(idx + 8, len(lines))):
        seg = lines[k][start:] if k == idx else lines[k]
        for ch in seg:
            buf.append(ch)
            if ch == "(":
                depth, seen = depth + 1, True
            elif ch == ")":
                depth -= 1
                if seen and depth == 0:
                    return "".join(buf)
        buf.append(" ")
    return "".join(buf)


def bound_name(lines, idx):
    """The variable `let NAME = ...` that a bind on lines[idx] (or the line above) is assigned to."""
    for k in (idx, idx - 1):
        if k >= 0:
            m = re.search(r"\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=;]+)?=", lines[k])
            if m:
                return m.group(1)
    return None


def scan_text(text, rust, name="<text>"):
    """Findings (strings `name:line: ...`) for one file's text."""
    raw_lines = text.splitlines()
    lines = strip_comments(text, rust).splitlines()
    skipped = skip_cfg_test(lines) if rust else set()
    found = []
    for idx, line in enumerate(lines):
        if idx in skipped:
            continue
        raw = raw_lines[idx] if idx < len(raw_lines) else ""
        problems = []
        m = COMMON.search(line)
        if m:
            problems.append("%s opens a listening socket" % m.group(1))
        if LISTEN_CALL.search(line):
            problems.append("listen( call: a listening socket")
        alias = (RUST_ALIAS if rust else KT_ALIAS).search(line)
        if alias:
            problems.append("%s: an alias hides the socket from this check (use the real name)" % alias.group(0).strip())
        if not rust:
            for m in DATAGRAM.finditer(line):
                if m.group(1) not in ("", "0"):
                    problems.append("DatagramSocket(%s) may listen (use no argument or 0, and connect)" % m.group(1))
            for m in REGISTER_RECEIVER.finditer(line):
                if "RECEIVER_NOT_EXPORTED" not in call_text(lines, idx, m.start()):
                    problems.append("registerReceiver without RECEIVER_NOT_EXPORTED (an exported runtime receiver)")
        else:
            for m in RUST_BIND.finditer(line):
                arg = " ".join(raw_lines[idx:idx + 3])[m.start():m.start() + 200].split(";")[0]
                var = bound_name(lines, idx)
                window = " ".join(lines[idx:idx + CONNECT_WINDOW + 1])
                if FIXED_PORT.search(arg):
                    problems.append("UdpSocket::bind to a fixed port")
                elif var is None or not re.search(r"\b%s\s*\.connect\(" % re.escape(var), window):
                    problems.append("UdpSocket::bind without `<socket>.connect(` on the bound variable "
                                    "(an unconnected socket receives from anyone)")
        if problems and not MARKER.search(raw):
            found += ["%s:%d: %s" % (name, idx + 1, p) for p in problems]
    return found


def source_files(root):
    for p in sorted((root / "android/app/src").rglob("*")):
        sets = p.relative_to(root / "android/app/src").parts[:1]
        if p.suffix in (".kt", ".java") and p.is_file() and sets and not sets[0].lower().startswith(("test", "androidtest")):
            yield p, False
    for p in sorted((root / "core/crates").glob("*/src/**/*.rs")):
        if "tests" not in p.relative_to(root).parts and p.is_file():
            yield p, True


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=str(ROOT), help="repository root (default: this checkout)")
    args = ap.parse_args(argv)
    root, count, found = Path(args.root), 0, []
    for path, rust in source_files(root):
        count += 1
        found += scan_text(path.read_text(encoding="utf-8", errors="replace"), rust, str(path.relative_to(root)))
    if count == 0:
        print("error: no source files found under %s" % root, file=sys.stderr)
        return 1
    for f in found:
        print("error: %s" % f, file=sys.stderr)
    if found:
        return 1
    print("ok: %d source files, no listening socket" % count)
    return 0


if __name__ == "__main__":
    sys.exit(main())
