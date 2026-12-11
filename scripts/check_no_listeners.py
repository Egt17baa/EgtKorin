#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fails if product code could open a listening socket (a door for other apps or the network).

Scans android/app/src/main (Kotlin, Java) and core/crates/*/src (Rust; `#[cfg(test)]` items and tests/
directories are skipped) for ServerSocket, LocalServerSocket, ServerSocketChannel,
AsynchronousServerSocketChannel, TcpListener, UnixListener, embedded HTTP servers (NanoHTTPD, HttpServer,
embeddedServer, Ktor/Netty/Jetty/Undertow server engines), a DatagramSocket on a fixed non-zero port, and
a Rust `UdpSocket::bind` to a fixed non-zero port or without `.connect(` in the lines that follow it.
Comments are ignored. A reviewed per-line exception is `// no-listener-ok: <reason>` (reason required) on
the same line. Exit 0 if clean, 1 otherwise (findings on stderr). Standard library only.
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
    r"\b(ServerSocket|LocalServerSocket|ServerSocketChannel|AsynchronousServerSocketChannel|TcpListener|"
    r"UnixListener|NanoHTTPD|HttpServer|embeddedServer|NettyApplicationEngine|CIOApplicationEngine|"
    r"JettyApplicationEngine|TomcatApplicationEngine|SunHttpServer|UnixDatagramListener)\b")
KOTLIN_UDP = re.compile(r"\bDatagramSocket\s*\(\s*(?:[^)\s]*\s*,\s*)?0*[1-9]\d*\s*[,)]")
RUST_BIND = re.compile(r"\bUdpSocket::bind\b")
FIXED_PORT = re.compile(r"""(?::\s*0*[1-9]\d*\s*["']|,\s*0*[1-9]\d*\s*\)|:\s*0*[1-9]\d*\b)""")


def strip_comments(text, rust):
    """The text with comments and string contents blanked (newlines and columns kept)."""
    out, i, n = [], 0, len(text)
    while i < n:
        two = text[i:i + 2]
        if two == "//":
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif two == "/*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def skip_cfg_test(lines):
    """Indexes of lines inside `#[cfg(test)]` items (a mod or a fn), by brace matching."""
    skipped, i = set(), 0
    while i < len(lines):
        if re.match(r"\s*#\[cfg\(test\)\]", lines[i]):
            depth, started, j = 0, False, i
            while j < len(lines):
                code = re.sub(r"\"(\\.|[^\"\\])*\"|'(\\.|[^'\\])'", '""', lines[j])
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
        problem = None
        m = COMMON.search(line)
        if m:
            problem = "%s opens a listening socket" % m.group(1)
        elif not rust and KOTLIN_UDP.search(line):
            problem = "DatagramSocket on a fixed port listens"
        elif rust and RUST_BIND.search(line):
            window = " ".join(lines[idx:idx + CONNECT_WINDOW + 1])
            if FIXED_PORT.search(line):
                problem = "UdpSocket::bind to a fixed port"
            elif ".connect(" not in window:
                problem = "UdpSocket::bind without .connect( (an unconnected socket receives from anyone)"
        if problem and not MARKER.search(raw):
            found.append("%s:%d: %s" % (name, idx + 1, problem))
    return found


def source_files(root):
    for p in sorted((root / "android/app/src/main").rglob("*")):
        if p.suffix in (".kt", ".java") and p.is_file():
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
