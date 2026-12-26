// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.files.TestDocumentsProvider
import io.github.egt17baa.egtkorin.filter.E2e
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestName
import org.junit.runner.RunWith
import java.util.concurrent.TimeUnit
import kotlin.math.abs

/**
 * The old side, end to end (Plan 5c Task 24 Step 1b; Invariant 1), in two ways: the same lists dated 8 days back by the
 * store's own pointer, no clock touched, and the same link (it catches a checker wired to a constant «up to date»); and
 * a result left on the screen while the phone's own clock goes 8 days on, which must not still be there as it was. With
 * the clock there, a harmless file shared to the app is not «Sin coincidencias» either.
 */
@RunWith(AndroidJUnit4::class)
class OldListsEndToEndTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val lists = E2eCheckLists((context.applicationContext as EgtKorinApplication).graph)
    private val clock = PhoneClock()
    private val ui by lazy { CheckUi(row.methodName) }

    /** A document was put in the test's provider. */
    private var shared = false

    @get:Rule
    val row = TestName()

    @After
    fun tearDown() {
        try {
            clock.restore()
        } finally {
            try {
                ui.close()
            } finally {
                lists.restore()
                if (shared) documents(TestDocumentsProvider.METHOD_RESET)
            }
        }
    }

    @Test
    fun old_lists_never_show_no_match_end_to_end() {
        assertTrue("libkorin_jni.so did not load", KorinNative.loader.ensureLoaded().isSuccess)
        // The control: with the lists of today the same link has no matches, so what follows is only their age.
        lists.install()
        lists.assertTestListsCurrent()
        assertEquals(ui.string(R.string.check_level_no_match), headingOf(CheckEndToEndTest.CLEAN))
        lists.install(ageDays = OLD_DAYS)
        ui.flow("the same link with old lists") {
            ui.openChecker()
            val texts = ui.check(CheckEndToEndTest.CLEAN)
            ui.assertHeading(R.string.check_level_unchecked, texts)
            assertFalse("never «sin coincidencias»", ui.string(R.string.check_level_no_match) in texts)
            assertTrue("the reason is on screen: $texts", ui.string(R.string.check_lists_old) in texts)
        }
        // «Peligro» does not wait for new lists.
        assertEquals(ui.string(R.string.check_level_danger), headingOf(CheckEndToEndTest.LISTED))
        passed("unchecked with lists of $OLD_DAYS days")
    }

    @Test
    fun a_result_left_on_the_screen_ages_with_its_lists() {
        assertTrue("libkorin_jni.so did not load", KorinNative.loader.ensureLoaded().isSuccess)
        lists.install()
        ui.flow("a result, the screen left, the clock $OLD_DAYS days on, the screen again") {
            clock.restore() // the guard may run this twice
            lists.assertTestListsCurrent()
            ui.openChecker()
            ui.assertHeading(R.string.check_level_no_match, ui.check(CheckEndToEndTest.CLEAN))
            // The control: the same file is «Sin coincidencias» today, so what follows is only the age of the lists.
            assertShared(R.string.files_verdict_no_match, R.string.files_no_match_note)
            ui.leaveChecker()
            clock.forward(OLD_DAYS)
            ui.openCard()
            assertAged(ui.awaitAnswer())
            assertShared(R.string.files_verdict_partial, R.string.check_lists_old)
            // The clock is right again: the doubt stays until the person checks again.
            ui.leaveChecker()
            clock.restore()
            ui.openCard()
            assertAged(ui.awaitAnswer())
        }
        passed("the result kept is unchecked $OLD_DAYS days later, and a file shared then is partial")
    }

    /**
     * A plain text file of the test APK's provider shared to the app, over the screen that is in front: its card says
     * [title] and [note], and of the two titles only that one. Then the share is closed, and that screen is back.
     */
    private fun assertShared(
        title: Int,
        note: Int,
    ) {
        shared = true
        documents(TestDocumentsProvider.METHOD_PUT) {
            putByteArray(TestDocumentsProvider.EXTRA_BYTES, "EgtKorin e2e: plain text".toByteArray())
        }
        documents(TestDocumentsProvider.METHOD_GRANT) {
            putString(TestDocumentsProvider.EXTRA_PACKAGE, context.packageName)
        }
        val stream = TestDocumentsProvider.uriOf(DOCUMENT)
        startActivity(
            "-a android.intent.action.SEND -t application/octet-stream --eu android.intent.extra.STREAM $stream " +
                "-n ${CheckEndToEndTest.SHARE}",
        )
        val titles = listOf(R.string.files_verdict_no_match, R.string.files_verdict_partial).map { ui.string(it) }
        ui.find("the shared file's verdict", CheckUi.ANSWER_MS) { it.text in titles }
        val texts = ui.texts()
        assertEquals("the shared file's verdict: $texts", listOf(ui.string(title)), texts.filter { it in titles })
        assertTrue("what is under it: $texts", ui.string(note) in texts)
        ui.click("the share's way back") { it.text == "‹ " + ui.string(R.string.navigate_back) }
    }

    private fun documents(
        method: String,
        extras: Bundle.() -> Unit = {},
    ) {
        context.contentResolver.call(TestDocumentsProvider.AUTHORITY, method, DOCUMENT, Bundle().apply(extras))
    }

    private fun assertAged(texts: List<String>) {
        ui.assertHeading(R.string.check_level_unchecked, texts)
        assertFalse("never «sin coincidencias»", ui.string(R.string.check_level_no_match) in texts)
        assertTrue("the reason is on screen: $texts", ui.string(R.string.check_lists_old) in texts)
    }

    private fun passed(what: String) {
        E2e.log("OldListsEndToEndTest passed ${row.methodName}: $what${ui.note()} (API $SDK)")
    }

    private fun headingOf(link: String): String? =
        ui.flow("the check of a link") {
            ui.openChecker()
            ui.heading(ui.check(link))
        }

    private companion object {
        const val OLD_DAYS = 8L
        const val DOCUMENT = "doc-old-lists.txt"
        val SDK = Build.VERSION.SDK_INT
    }
}

/**
 * The phone's own clock, moved by the shell with its automatic time off, and put back by the time that went by. The app
 * has no clock of its own to fake: it reads this one. A clock that does not move fails the test, never skips it.
 */
private class PhoneClock {
    /** The wall clock minus the time since the boot, and the automatic time setting, as they were found. */
    private var found: Pair<Long, String>? = null

    fun forward(days: Long) {
        check(found == null) { "the clock is already moved" }
        val offset = System.currentTimeMillis() - SystemClock.elapsedRealtime()
        found = offset to E2e.shell("settings get global auto_time").trim()
        E2e.shell("settings put global auto_time 0")
        set(offset + TimeUnit.DAYS.toMillis(days))
    }

    /** Back to the time it would be now; nothing if it was not moved. */
    fun restore() {
        val (offset, automatic) = found ?: return
        try {
            set(offset)
        } finally {
            val put = if (automatic in setOf("0", "1")) "put global auto_time $automatic" else "delete global auto_time"
            E2e.shell("settings $put")
        }
        found = null
    }

    /** The shell may set the time; where an image refuses it, its root is asked. */
    private fun set(offset: Long) {
        val said = mutableListOf<String>()
        for (root in listOf("", "su 0 ")) {
            val command = "${root}cmd alarm set-time ${offset + SystemClock.elapsedRealtime()}"
            said += "$command: " + runCatching { E2e.shellWithErrors(command).trim() }.getOrElse { "$it" }
            if (abs(System.currentTimeMillis() - SystemClock.elapsedRealtime() - offset) < SLACK_MS) return
        }
        fail("the phone's clock did not move: $said")
    }

    private companion object {
        const val SLACK_MS = 60_000L
    }
}
