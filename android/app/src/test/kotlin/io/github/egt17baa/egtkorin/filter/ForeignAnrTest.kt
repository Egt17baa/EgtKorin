// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * When the e2e helper may dismiss a system «isn't responding» dialog and retry a step (director decisions 7 §18.3;
 * run 50203408560, API 35: «Pixel Launcher isn't responding | Close app | Wait» over `FileScanEndToEndTest.kt:237`):
 * only for another package, never for EgtKorin's packages or the e2e helpers, only when the package is known, and at
 * most once per test.
 */
class ForeignAnrTest {
    @Test
    fun the_launcher_named_by_the_window_and_the_process_is_dismissed() {
        val packages = ForeignAnr.packages(WINDOWS_LAUNCHER, PROCESSES_LAUNCHER)

        assertEquals(setOf(LAUNCHER), packages)
        assertEquals(
            ForeignAnr.Decision.Dismiss(setOf(LAUNCHER)),
            ForeignAnr.decide(dialogShown = true, title = "Pixel Launcher isn't responding", packages, used = false),
        )
    }

    @Test
    fun the_package_is_read_from_either_dump_alone() {
        assertEquals(setOf(LAUNCHER), ForeignAnr.packages(WINDOWS_LAUNCHER, ""))
        assertEquals(setOf(LAUNCHER), ForeignAnr.packages("", PROCESSES_LAUNCHER))
        assertEquals(setOf(LAUNCHER), ForeignAnr.packages("", PROCESSES_LAUNCHER_OLD))
    }

    /** EgtKorin's main or analyzer process, its test APK, its prueba build, e2e-writer, the decoy: never dismissed. */
    @Test
    fun our_packages_are_never_dismissed() {
        val ours =
            listOf(
                "io.github.egt17baa.egtkorin",
                "io.github.egt17baa.egtkorin:analyzer",
                "io.github.egt17baa.egtkorin.test",
                "io.github.egt17baa.egtkorin.prueba",
                "io.github.egt17baa.e2ewriter",
                "io.github.egt17baa.e2edecoy",
                "io.github.egt17baa.egtkorin.e2etarget",
            )
        ours.forEach { process ->
            val windows = "  Window #3 Window{1a2b3c u0 Application Not Responding: $process}:"
            val packages = ForeignAnr.packages(windows, "")
            val decision = ForeignAnr.decide(dialogShown = true, title = "x isn't responding", packages, used = false)
            assertTrue("$process: $decision", decision is ForeignAnr.Decision.Refuse)
        }
    }

    /** Ours among others (two ANRs at once): refused, the faults verdict for our packages stays the authority. */
    @Test
    fun ours_among_others_is_refused() {
        val ours = "  Window #4 Window{4d5e u0 Application Not Responding: io.github.egt17baa.egtkorin}:"
        val windows = "$WINDOWS_LAUNCHER\n$ours"
        val decision =
            ForeignAnr.decide(true, "Pixel Launcher isn't responding", ForeignAnr.packages(windows, ""), used = false)

        assertTrue("$decision", decision is ForeignAnr.Decision.Refuse)
    }

    /** A title that names EgtKorin, even with another package in the dumps: refused. */
    @Test
    fun a_title_that_names_us_is_refused() {
        val decision = ForeignAnr.decide(true, "EgtKorin isn't responding", setOf(LAUNCHER), used = false)

        assertTrue("$decision", decision is ForeignAnr.Decision.Refuse)
    }

    @Test
    fun an_unknown_package_is_refused() {
        val decision = ForeignAnr.decide(true, "Pixel Launcher isn't responding", emptySet(), used = false)

        assertTrue("$decision", decision is ForeignAnr.Decision.Refuse)
    }

    @Test
    fun no_dialog_is_refused() {
        val decision = ForeignAnr.decide(dialogShown = false, title = null, setOf(LAUNCHER), used = false)

        assertTrue("$decision", decision is ForeignAnr.Decision.Refuse)
    }

    /** At most once per test: a second foreign dialog fails the test. */
    @Test
    fun a_second_dialog_in_the_same_test_is_refused() {
        val decision = ForeignAnr.decide(true, "Pixel Launcher isn't responding", setOf(LAUNCHER), used = true)

        assertTrue("$decision", decision is ForeignAnr.Decision.Refuse)
        assertTrue("$decision", "second" in (decision as ForeignAnr.Decision.Refuse).reason)
    }

    /**
     * Review-mx2 m5: before the fallback tap (the click was not taken), the dialog on screen must still be the one
     * decided on: the same title, the same packages, still none of ours. Otherwise no tap.
     */
    @Test
    fun the_fallback_tap_needs_the_same_foreign_dialog_still_there() {
        val title = "Pixel Launcher isn't responding"
        val decided = setOf(LAUNCHER)

        assertTrue(ForeignAnr.stillForeign(title, decided, nowShown = true, title, setOf(LAUNCHER)))
        assertFalse("gone", ForeignAnr.stillForeign(title, decided, nowShown = false, null, emptySet()))
        val ours = "io.github.egt17baa.egtkorin"
        assertFalse(
            "ours took its place",
            ForeignAnr.stillForeign(title, decided, true, "EgtKorin isn't responding", setOf(ours)),
        )
        assertFalse("ours joined it", ForeignAnr.stillForeign(title, decided, true, title, setOf(LAUNCHER, ours)))
        assertFalse("another title", ForeignAnr.stillForeign(title, decided, true, "Chrome isn't responding", decided))
        assertFalse("package not known now", ForeignAnr.stillForeign(title, decided, true, title, emptySet()))
    }

    /** Review-mx3 m-b: the same title, but another foreign package does not respond now: not the dialog decided on. */
    @Test
    fun the_fallback_tap_needs_the_same_packages() {
        val title = "Pixel Launcher isn't responding"

        assertFalse(ForeignAnr.stillForeign(title, setOf(LAUNCHER), true, title, setOf("com.android.chrome")))
    }

    /**
     * Review-mx3 m-b: a dialog whose title was read as null is gone now, though the packages read the same: there is
     * nothing to tap.
     */
    @Test
    fun the_fallback_tap_needs_a_dialog_still_shown() {
        val decided = setOf(LAUNCHER)

        assertFalse(ForeignAnr.stillForeign(null, decided, nowShown = false, nowTitle = null, nowPackages = decided))
    }

    private companion object {
        const val LAUNCHER = "com.google.android.apps.nexuslauncher"
        const val WINDOWS_LAUNCHER =
            "  Window #2 Window{8f1e2d u0 io.github.egt17baa.egtkorin/io.github.egt17baa.egtkorin.MainActivity}:\n" +
                "  Window #3 Window{1a2b3c u0 Application Not Responding: $LAUNCHER}:\n" +
                "    mOwnerUid=1000 showForAllUsers=true package=android appop=NONE"
        const val PROCESSES_LAUNCHER =
            "  *APP* UID 10140 ProcessRecord{9a5b1c 1745:$LAUNCHER/u0a140}\n" +
                "    user #0 uid=10140 gids={50140, 20140, 9997}\n" +
                "     mCrashing=false null mNotResponding=true null bad=false\n" +
                "  *APP* UID 10190 ProcessRecord{77aa01 3001:io.github.egt17baa.egtkorin/u0a190}\n" +
                "    user #0 uid=10190 gids={50190}\n"
        const val PROCESSES_LAUNCHER_OLD =
            "  *APP* UID 10140 ProcessRecord{9a5b1c 1745:$LAUNCHER/u0a140}\n" +
                "    crashing=false null notResponding=true null bad=false\n"
    }
}
