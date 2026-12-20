#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The narrow door of the live camera QR scan (Plan 5c Task 21b, director decisions-7 §87.2, §92): which files may
name the camera library and its capture activity, the dependency pins, the R8 rule, the derivation note and the
camera texts as counsel read them. Reads the repository's files; standard library only."""
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "android" / "app"
MAIN = APP / "src" / "main"
KOTLIN = MAIN / "kotlin" / "io" / "github" / "egt17baa" / "egtkorin"
SCAN_ZXING = KOTLIN / "scan" / "zxing"
ANALYZER = KOTLIN / "analyzer"
METADATA = ROOT / "android" / "gradle" / "verification-metadata.xml"
CATALOG = ROOT / "android" / "gradle" / "libs.versions.toml"
BUILD = APP / "build.gradle.kts"
PROGUARD = APP / "proguard-rules.pro"
# Counsel's reading lives outside the repository (the director's notes): here, or in the checkout a worktree is under.
LEGAL_TEXTS = next((d / ".superpowers" / "director" / "textos-lane-L.md" for d in (ROOT, *ROOT.parents)
                    if (d / ".superpowers" / "director" / "textos-lane-L.md").exists()), ROOT / "absent")
NS = "{https://schema.gradle.org/dependency-verification}"

C4_CORE = "3.5.4"
EMBEDDED = "4.3.0"
EMBEDDED_HASHES = {
    "zxing-android-embedded-4.3.0.aar": "4ab03353127c34e55cbb80fbc9a34031decbcfb1ec5e8f991944d2d494621a33",
    "zxing-android-embedded-4.3.0.pom": "c4dd09974335c21efee7ca29183ecae5ef7e26b48265a605c653a3efce47f29b",
}
IMPORT = re.compile(r"^\s*import\s+([\w.]+)", re.MULTILINE)


def kotlin_files(base):
    return sorted(p for p in base.rglob("*.kt"))


def inside(path, folder):
    return folder in path.parents


def importers(prefix):
    """Main Kotlin files that import anything under the package [prefix]."""
    return [p for p in kotlin_files(MAIN / "kotlin")
            if any(m == prefix or m.startswith(prefix + ".") for m in IMPORT.findall(p.read_text(encoding="utf-8")))]


def components(group):
    root = ET.parse(METADATA).getroot()
    return [c for c in root.iter(NS + "component") if c.get("group") == group]


class Door(unittest.TestCase):
    def test_journeyapps_imported_only_in_the_scan_zxing_package(self):
        found = importers("com.journeyapps")
        self.assertTrue(found, "the capture is expected to import the library")
        self.assertEqual([p for p in found if not inside(p, SCAN_ZXING)], [])
        # Fully qualified uses without an import count too.
        named = [p for p in kotlin_files(MAIN / "kotlin")
                 if "com.journeyapps" in p.read_text(encoding="utf-8") and not inside(p, SCAN_ZXING)]
        self.assertEqual(named, [])

    def test_zxing_imported_only_in_analyzer_and_scan_zxing(self):
        found = importers("com.google.zxing")
        self.assertEqual([p for p in found if not (inside(p, ANALYZER) or inside(p, SCAN_ZXING))], [])
        door = KOTLIN / "scan" / "LiveQrScan.kt"
        text = door.read_text(encoding="utf-8")
        self.assertNotIn("com.google.zxing", text)
        self.assertNotIn("com.journeyapps", text)

    def test_scan_capture_activity_named_only_in_its_package(self):
        named = []
        for p in sorted(MAIN.rglob("*")):
            if not p.is_file() or inside(p, SCAN_ZXING) or p == MAIN / "AndroidManifest.xml":
                continue
            try:
                if "ScanCaptureActivity" in p.read_text(encoding="utf-8"):
                    named.append(p)
            except UnicodeDecodeError:
                continue
        self.assertEqual(named, [])


class Pins(unittest.TestCase):
    def test_zxing_core_resolved_only_at_the_c4_pin(self):
        core = components("com.google.zxing")
        self.assertEqual(sorted((c.get("name"), c.get("version")) for c in core),
                         [("core", C4_CORE), ("zxing-parent", C4_CORE)], "never core 3.4.1")
        embedded = components("com.journeyapps")
        self.assertEqual([(c.get("name"), c.get("version")) for c in embedded],
                         [("zxing-android-embedded", EMBEDDED)])
        artifacts = {a.get("name"): a.find(NS + "sha256").get("value") for a in embedded[0].iter(NS + "artifact")}
        self.assertEqual(artifacts, EMBEDDED_HASHES)
        self.assertEqual(components("androidx.fragment"), [])
        # The constraint that holds core at the pin, and the catalog entries.
        build = BUILD.read_text(encoding="utf-8")
        self.assertRegex(build, r'implementation\("com\.google\.zxing:core"\)\s*\{\s*version\s*\{\s*strictly\('
                                r'libs\.versions\.zxing\.get\(\)\)')
        catalog = CATALOG.read_text(encoding="utf-8")
        self.assertIn('zxing = "%s"' % C4_CORE, catalog)
        self.assertIn('zxingEmbedded = "%s"' % EMBEDDED, catalog)

    def test_r8_dontwarn_is_exactly_the_two_fragment_classes(self):
        rules = PROGUARD.read_text(encoding="utf-8")
        dontwarn = re.findall(r"^-dontwarn\s+(\S+)\s*$", rules, re.MULTILINE)
        self.assertEqual(dontwarn, ["androidx.fragment.app.Fragment", "androidx.fragment.app.FragmentActivity"])
        comment = rules[:rules.index("-dontwarn")].rstrip("\n").splitlines()[-3:]
        self.assertTrue(all(line.startswith("#") for line in comment), comment)
        self.assertIn("IntentIntegrator", " ".join(comment))
        self.assertFalse([line for line in rules.splitlines() if line.startswith("-keep") and "journeyapps" in line])
        for f in (CATALOG, BUILD):
            text = f.read_text(encoding="utf-8")
            self.assertNotRegex(text, r'"androidx\.fragment:|module = "androidx\.fragment|libs\.androidx\.fragment', f)


class Derivation(unittest.TestCase):
    def test_scan_capture_activity_states_its_derivation(self):
        text = (SCAN_ZXING / "ScanCaptureActivity.kt").read_text(encoding="utf-8")
        header = text[:text.index("package ")]
        for needle in ("com.journeyapps.barcodescanner.CaptureActivity", "Apache License 2.0", "ZXing authors",
                       "JourneyApps", "What changes"):
            self.assertIn(needle, header)


class CameraTexts(unittest.TestCase):
    KEYS = ("check_qr_scan", "check_qr_scan_prompt", "check_camera_rationale", "check_camera_rationale_continue",
            "check_camera_rationale_not_now", "check_qr_no_camera_permission", "check_qr_camera_failed",
            "check_qr_not_read", "check_camera_privacy")

    # Counsel's reading (textos-lane-L.md, L.1), byte for byte: values-es, then values. A changed letter counts as a
    # text counsel has not read (Task 21b review M-4), so the expected lines live here and the check runs in CI.
    ES = (
        '    <string name="check_qr_scan">Escanear QR</string>',
        '    <string name="check_qr_scan_prompt">Pon el código QR dentro del recuadro</string>',
        '    <string name="check_camera_rationale">Para leer un código QR con la cámara, EgtKorin necesita permiso para usarla. Solo la abre cuando tocas «Escanear QR» y mientras ves la pantalla de captura. Lo que ve la cámara se usa en memoria para leer el código; no se guarda ni se envía. Si prefieres no dar el permiso, puedes elegir una imagen con el código.</string>',
        '    <string name="check_camera_rationale_continue">Continuar</string>',
        '    <string name="check_camera_rationale_not_now">Ahora no</string>',
        '    <string name="check_qr_no_camera_permission">Sin permiso para usar la cámara no se puede escanear. Puedes elegir una imagen con el código (una captura o una foto). Si cambias de idea, puedes dar el permiso en los ajustes de Android.</string>',
        '    <string name="check_qr_camera_failed">No se ha podido abrir la cámara. Puedes elegir una imagen con el código (una captura o una foto).</string>',
        '    <string name="check_qr_not_read">No se ha leído ningún código.</string>',
        '    <string name="check_camera_privacy">EgtKorin solo usa la cámara cuando tocas «Escanear QR» y mientras ves la pantalla de captura. Lo que ve la cámara se usa en memoria para leer el código; no se guarda ni se envía.</string>',
    )
    EN = (
        '    <string name="check_qr_scan">Scan QR code</string>',
        '    <string name="check_qr_scan_prompt">Place the QR code inside the frame</string>',
        '    <string name="check_camera_rationale">To read a QR code with the camera, EgtKorin needs permission to use it. It only opens it when you tap «Scan QR code» and while you see the capture screen. What the camera sees is used in memory to read the code; it is not stored or sent. If you prefer not to give permission, you can choose an image with the code.</string>',
        '    <string name="check_camera_rationale_continue">Continue</string>',
        '    <string name="check_camera_rationale_not_now">Not now</string>',
        '    <string name="check_qr_no_camera_permission">Without permission to use the camera it cannot scan. You can choose an image with the code (a screenshot or a photo). If you change your mind, you can give permission in Android settings.</string>',
        '    <string name="check_qr_camera_failed">The camera could not be opened. You can choose an image with the code (a screenshot or a photo).</string>',
        '    <string name="check_qr_not_read">No code was read.</string>',
        '    <string name="check_camera_privacy">EgtKorin only uses the camera when you tap «Scan QR code» and while you see the capture screen. What the camera sees is used in memory to read the code; it is not stored or sent.</string>',
    )

    def lines(self, folder):
        text = (MAIN / "res" / folder / "strings.xml").read_text(encoding="utf-8")
        return {m.group(1): m.group(0) for m in re.finditer(r'^    <string name="(\w+)">.*</string>$', text, re.MULTILINE)}

    def test_camera_texts_present_in_both_languages(self):
        for folder in ("values", "values-es"):
            lines = self.lines(folder)
            for key in self.KEYS:
                self.assertIn(key, lines, (folder, key))
        self.assertEqual(len(self.ES), len(self.KEYS))
        self.assertEqual(len(self.EN), len(self.KEYS))
        for folder, expected in (("values-es", self.ES), ("values", self.EN)):
            lines = self.lines(folder)
            for line in expected:
                key = re.match(r'    <string name="(\w+)">', line).group(1)
                self.assertEqual(lines[key], line, (folder, key))

    def test_the_pinned_lines_are_counsels_reading(self):
        # Where counsel's file is in the checkout (never in CI), the copy above must not have drifted from it.
        if not LEGAL_TEXTS.exists():
            self.skipTest("counsel's reading is not in this checkout")
        md = LEGAL_TEXTS.read_text(encoding="utf-8")
        section = md[md.index("### L.1"):md.index("### L.2")]
        blocks = re.findall(r"```xml\n(.*?)```", section, re.DOTALL)
        self.assertEqual([block.splitlines() for block in blocks], [list(self.ES), list(self.EN)])

    def test_the_capture_shows_no_new_text_over_the_librarys(self):
        # Counsel's condition 1: a library resource may be overridden only by a reference to a read key.
        for folder in ("values", "values-es"):
            text = (MAIN / "res" / folder / "strings.xml").read_text(encoding="utf-8")
            for m in re.finditer(r'<string name="(zxing_\w+)"[^>]*>(.*?)</string>', text):
                self.assertRegex(m.group(2), r"^@string/check_qr_scan_prompt$", m.group(1))


if __name__ == "__main__":
    unittest.main()
