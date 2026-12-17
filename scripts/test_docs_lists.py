#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Checks on lists kept in the docs: the manual-check list of `docs/android.md` has its nine Plan 5b lines."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ANDROID = ROOT / "docs" / "android.md"

# The nine lines of Plan 5b Task 29 Step 3 (final review of Plan 5b, CI I2): each key opens a bullet of the list.
MANUAL_LINES = (
    "Rutas reales de WhatsApp, Telegram y Signal",
    "Tarjeta SD real",
    "Arranque tras reiniciar en varios fabricantes",
    "Batería de la vigilancia en un día normal",
    "CRY-017, intents implícitos del sistema",
    "CRY-020, toque sobre «Confío en esta app»",
    "Proceso aislado en un móvil arm64 real",
    "Velocidad y batería del análisis completo de archivos",
    "Desenlazar mata el proceso aislado en un móvil real",
)


def manual_list(text):
    """The bullets of «Comprobaciones manuales pendientes» (up to the next heading), as {bullet start: bullet text}."""
    _, sep, rest = text.partition("#### Comprobaciones manuales pendientes")
    if not sep:
        raise AssertionError("no «Comprobaciones manuales pendientes» section")
    body = re.split(r"^#{1,4} ", rest, maxsplit=1, flags=re.M)[0]
    bullets = re.split(r"^- ", body, flags=re.M)[1:]
    return [" ".join(b.split()) for b in bullets]


def missing_lines(text):
    bullets = manual_list(text)
    out = []
    for key in MANUAL_LINES:
        hits = [b for b in bullets if b.startswith(f"**{key}")]
        # Each line says what to do and what must be seen.
        if len(hits) != 1 or "→" not in hits[0]:
            out.append(key)
    return out


class ManualChecklist(unittest.TestCase):
    def test_all_nine_lines_present(self):
        self.assertEqual([], missing_lines(ANDROID.read_text(encoding="utf-8")))

    def test_pointers_to_the_list_name_a_row_that_exists(self):
        text = ANDROID.read_text(encoding="utf-8")
        for needle in ("fila «Velocidad y batería del análisis completo de archivos»",
                       "fila «CRY-020, toque sobre Confío en esta app»"):
            self.assertEqual(1, text.count(needle), needle)

    def test_self_test_detects_a_missing_or_struck_line(self):
        sample = "#### Comprobaciones manuales pendientes\n\n" + "".join(
            f"- **{k}** (x): hacer → ver.\n" for k in MANUAL_LINES) + "\n### Otra\n"
        self.assertEqual([], missing_lines(sample))
        self.assertEqual([MANUAL_LINES[1]], missing_lines(sample.replace("**Tarjeta SD real**", "**Otra**")))
        self.assertEqual([MANUAL_LINES[2]], missing_lines(sample.replace("**Arranque", "~~**Arranque", 1)))
        self.assertEqual([MANUAL_LINES[0]], missing_lines(sample.replace("hacer → ver", "hacer", 1)))
        beyond = sample.replace("\n### Otra\n", "\n### Otra\n- **" + MANUAL_LINES[0] + "** → x\n")
        self.assertEqual([], missing_lines(beyond))
        with self.assertRaises(AssertionError):
            missing_lines("sin sección")


if __name__ == "__main__":
    unittest.main()
