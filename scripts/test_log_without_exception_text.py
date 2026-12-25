#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The app logs a throwable only through SafeLog.kt, which leaves its text out: that text may be a file's whole path or
what another app wrote. In the product's source sets (android/app/src, all but test*/androidTest*):
- `android.util.Log` is never called with a throwable outside SafeLog.kt, nor renamed on import;
- nothing prints a throwable by itself (`printStackTrace`, `stackTraceToString`, `getStackTraceString`);
- no call to the log puts the text of an exception (`e.message`, ...) in its own message, nor the exception itself or
  its cause (`"$e"`, `"${e.cause}"`, `"a" + e`): only its class or a field that is our own (OWN)."""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_one_file_observer import product_files  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DOOR = "android/app/src/main/kotlin/io/github/egt17baa/egtkorin/SafeLog.kt"
LOG = re.compile(r"\bLog\s*\.\s*(?:v|d|i|w|e|wtf)\s*\(")
ANY_LOG = re.compile(r"\b(?:Log\s*\.\s*(?:v|d|i|w|e|wtf|println)|safeLog|log)\s*\(")
ALIAS = re.compile(r"\bandroid\.util\.Log\s+as\b|\btypealias\s+\w+\s*=\s*[\w.]*\bLog\b|\bLog\s*::"
                   r"|\bimport\s+(?:static\s+)?android\.util\.Log\.")
PRINTED = re.compile(r"\bprintStackTrace\b|\bstackTraceToString\b|\bgetStackTraceString\b")
CAUGHT = re.compile(r"\bcatch\s*\(\s*(?:@\w+(?:\([^)]*\))?\s*)?(?:final\s+)?(?:(\w+)\s*:|[\w.|\s]+?\s(\w+)\s*\))"
                    r"|\bCoroutineExceptionHandler\s*\{\s*\w+\s*,\s*(\w+)|\b(\w+)\s*:\s*(?:Throwable|\w*Exception|\w*Error)\b"
                    r"|\bonFailure\s*\{\s*(\w+)\s*->")
# A value that keeps the text of an exception, to be said later.
KEPT = r"\bva[lr]\s+(\w+)\s*(?::\s*\w+\??\s*)?=\s*%s\s*\??\.\s*(?:cause\s*\??\.\s*)?(?:message|localizedMessage|toString)\b"
TEXT = re.compile(r"\.\s*(?:message|localizedMessage|getMessage|getLocalizedMessage)\b")
# What of a caught [name] may be in a message: its class, one of our own fields, or what a function makes of it.
OWN = r"(?:\s*\??\.\s*cause)*\s*\??\.\s*(?:javaClass|kind|errno|failure)\b|\s*::\s*class\b"
IN_LITERAL = re.compile(r"\$\{([^{}]*)\}|\$(\w+)")


def says(name, code, raw):
    """Whether the argument [code] ([raw] with its literals) turns the throwable [name] into text."""
    code = re.sub(r"^\w+\s*=\s*(?!=)", "", code)
    if re.fullmatch(r"%s(?:\s*\??\.\s*cause)?" % re.escape(name), code):
        return False
    parts = [code] + [m.group(1) or m.group(2) or "" for m in IN_LITERAL.finditer(raw)]
    whole = re.compile(r"(?<![\w.])(?:(?<!\w\()|(?<=format\())%s\b(?!%s)" % (re.escape(name), OWN))
    return any(whole.search(part) for part in parts)


def string_end(text, i):
    """Where the string or char literal that starts at [i] ends, the strings inside its `${...}` included."""
    quote = '"""' if text.startswith('"""', i) else text[i]
    i += len(quote)
    while i < len(text):
        if text.startswith(quote, i):
            return i + len(quote)
        if text[i] == "\\" and quote != '"""':
            i += 2
        elif quote != "'" and text.startswith("${", i):
            depth, i = 1, i + 2
            while i < len(text) and depth:
                if text[i] in "\"'":
                    i = string_end(text, i)
                    continue
                depth += {"{": 1, "}": -1}.get(text[i], 0)
                i += 1
        else:
            i += 1
    return i


def code_of(text):
    """[text] with its comments and what its literals hold blanked, every other character in its place."""
    out, i = [], 0
    while i < len(text):
        if text.startswith("//", i):
            end = text.find("\n", i)
        elif text.startswith("/*", i):
            end = text.find("*/", i) + 2 or 1
        elif text[i] in "\"'":
            end = string_end(text, i)
        else:
            out.append(text[i])
            i += 1
            continue
        end = end if end > i else len(text)
        out.append(re.sub(r"[^\n]", " ", text[i:end]) if text[i] == "/" else '"' + "_" * (end - i - 2) + '"')
        i = end
    return "".join(out)


def arguments(code, text, start):
    """The arguments, as [code] and as [text], of the call whose `(` is just before [start]."""
    depth, i, begin, out = 1, start, start, []
    while i < len(code) and depth:
        c = code[i]
        depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(c, 0)
        if depth == 0 or (c == "," and depth == 1):
            out.append((code[begin:i].strip(), text[begin:i]))
            begin = i + 1
        i += 1
    return [a for a in out if a[0]]


def check(files):
    """[files]: (relative path, text) of product sources. Returns the findings."""
    found = []
    for name, text in files:
        if name == DOOR:
            continue
        code = code_of(text)
        caught = {n for m in CAUGHT.finditer(code) for n in m.groups() if n} - {"_"}
        kept = {m.group(1) for n in caught for m in re.finditer(KEPT % re.escape(n), code)}
        for m in LOG.finditer(code):
            args = arguments(code, text, m.end())
            if len(args) > 2 or (len(args) == 2 and args[1][0] in caught):
                found.append("%s: Log called with a throwable (use safeLog)" % name)
        for m in ANY_LOG.finditer(code):
            args = arguments(code, text, m.end())
            if any(TEXT.search(raw) or any(says(n, arg, raw) for n in caught)
                   or any(arg == n or says(n, arg, raw) for n in kept) for arg, raw in args):
                found.append("%s: the text of an exception in a log message" % name)
        if ALIAS.search(code):
            found.append("%s: an alias of android.util.Log" % name)
        if PRINTED.search(code):
            found.append("%s: a throwable printed whole" % name)
    return found


def one(code):
    return check([("a/A.kt", code)])


class LogWithoutExceptionTextTest(unittest.TestCase):
    def test_the_product_passes(self):
        files = list(product_files(ROOT))
        self.assertIn(DOOR, [n for n, _ in files])
        self.assertEqual(check(files), [])

    def test_a_throwable_given_to_log_fails(self):
        self.assertEqual(len(one('try { a() } catch (e: Exception) { Log.w(TAG, "failed (so)", e) }')), 1)
        self.assertEqual(len(one('Log.e(\n    TAG,\n    "a, b" +\n        "c",\n    cause,\n)')), 1)
        self.assertEqual(len(one('try { a() } catch (e: Exception) { android.util.Log.w(TAG, e) }')), 1)
        self.assertEqual(len(one('try { a(); } catch (IOException ex) { Log.w(TAG, ex); }')), 1)
        self.assertEqual(len(one('val h = CoroutineExceptionHandler { _, t -> Log.w(TAG, t) }')), 1)

    def test_a_message_alone_passes(self):
        self.assertEqual(one('Log.i(TAG, "a, b: ${f(1, 2)}")\nLog.i(TAG, text)\n// Log.w(TAG, "x", e)\n'), [])
        self.assertEqual(one('Log.i(TAG, "a=${if (b) "c, d" else "}"} " + l.joinToString(",") + "\\", ${")"}")'), [])
        self.assertEqual(one('try { a() } catch (e: Exception) { safeLog("failed", e) }'), [])

    def test_the_text_of_an_exception_in_a_message_fails(self):
        self.assertEqual(len(one('safeLog("failed: ${e.message}")')), 1)
        self.assertEqual(len(one('log("failed: " + e.localizedMessage, null)')), 1)

    def test_an_exception_whole_in_a_message_fails(self):
        for said in ('"failed: $e"', '"failed: ${e}"', '"failed: ${e.toString()}"', '"failed: ${e.cause}"',
                     '"failed: ${e.cause?.toString()}"', '"failed: " + e', 'e.toString()', '"$e.kind"', '"%s".format(e)'):
            self.assertEqual(len(one("try { a() } catch (e: Exception) { safeLog(%s) }" % said)), 1, said)
        self.assertEqual(len(one('a.onFailure { e -> safeLog("failed: $e") }')), 1)
        for said in ('m', '"failed: $m"', '"failed: " + m'):
            text = "try { a() } catch (e: Exception) { val m = e.message; safeLog(%s) }" % said
            self.assertEqual(len(one(text)), 1, said)

    def test_its_class_or_our_own_field_passes(self):
        for said in ('"failed: ${e.javaClass.name}"', '"failed (${e.cause?.javaClass?.simpleName})"', '"failed: ${e.kind}"',
                     '"failed${why(e)}"', '"failed, e or not", e', '"failed", e = e', '"$each"', '"failed", e.cause',
                     '"failed: ${e::class.simpleName}"'):
            self.assertEqual(one("try { a() } catch (e: Exception) { safeLog(%s) }" % said), [], said)

    def test_a_name_that_is_not_kept_is_none(self):
        self.assertEqual(one('try { a() } catch (_: Exception) { safeLog("a " + l.joinToString("_")) }'), [])

    def test_an_alias_or_a_whole_print_fails(self):
        self.assertEqual(len(one("import android.util.Log as L\n")), 1)
        self.assertEqual(len(one("e.printStackTrace()\n")), 1)

    def test_only_the_door_is_left_out(self):
        self.assertEqual(check([(DOOR, 'Log.w(TAG, "a", e)')]), [])


if __name__ == "__main__":
    unittest.main()
