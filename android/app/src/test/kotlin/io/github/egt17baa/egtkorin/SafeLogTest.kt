// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.app.Application
import android.system.ErrnoException
import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.files.FsFailure
import io.github.egt17baa.egtkorin.files.QuarantineFsException
import io.github.egt17baa.egtkorin.report.FailureForTests
import io.github.egt17baa.egtkorin.report.ReportData
import io.github.egt17baa.egtkorin.ui.apps.RemovalViewModel
import io.github.egt17baa.egtkorin.ui.help.ContactLine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.nio.file.NoSuchFileException

/** Of a throwable the device's log gets its classes, our constants and its lines, never its text. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class SafeLogTest {
    @Before
    fun clean() = ShadowLog.clear()

    /** All that the last [safeLog] of [e] wrote. */
    private fun logged(e: Throwable?): String {
        ShadowLog.clear()
        safeLog("step failed", e)
        val item = ShadowLog.getLogs().single { it.tag == "EgtKorin" }
        val thrown = generateSequence(item.throwable) { it.cause }.take(20).toList()
        val texts = thrown.flatMap { listOf(it.toString(), it.message, it.localizedMessage) }
        return (listOf(item.msg, item.throwable?.stackTraceToString()) + texts).joinToString("\n")
    }

    /** [e] is logged without [NAME], with each of [said] and the line of this file that threw. */
    private fun assertUnnamed(
        e: Throwable,
        vararg said: String,
    ) {
        val text = logged(e)
        assertFalse(text, NAME in text)
        assertTrue(text, "step failed" in text)
        for (s in listOf(*said, "SafeLogTest.kt:")) assertTrue("$s in $text", s in text)
    }

    @Test
    fun the_text_of_a_failure_is_not_logged() {
        assertUnnamed(NoSuchFileException("/sdcard/$NAME", NAME, NAME), "java.nio.file.NoSuchFileException")
        assertUnnamed(FileNotFoundException("/sdcard/$NAME (Permission denied)"), "java.io.FileNotFoundException")
        assertUnnamed(ErrnoException(NAME, 13), "android.system.ErrnoException", "13")
        assertUnnamed(QuarantineFsException(FsFailure.READ_ONLY, NAME), "QuarantineFsException", "READ_ONLY")
        assertUnnamed(KorinException(NAME, KorinErrorKind.LIMIT), "KorinException", "LIMIT")
    }

    @Test
    fun nor_that_of_a_cause_or_of_a_suppressed_one() {
        val deep = IOException(NAME, IllegalStateException(NAME, ErrnoException(NAME, 2, FileNotFoundException(NAME))))
        val e = SecurityException(NAME, deep)
        e.addSuppressed(IllegalArgumentException(NAME, NoSuchFileException(NAME)))
        assertUnnamed(
            e,
            "java.lang.SecurityException",
            "java.io.IOException",
            "java.lang.IllegalStateException",
            "android.system.ErrnoException",
            "java.io.FileNotFoundException",
            "java.lang.IllegalArgumentException",
            "java.nio.file.NoSuchFileException",
        )
    }

    @Test
    fun nor_that_of_one_that_writes_itself() {
        val e =
            object : IOException(NAME) {
                override val message = NAME

                override fun getLocalizedMessage() = NAME

                override fun toString() = NAME
            }
        assertUnnamed(e, "SafeLogTest")
    }

    @Test
    fun causes_without_end_are_logged_too() {
        val a = IOException(NAME)
        val b = IllegalStateException(NAME, a)
        a.initCause(b)
        a.addSuppressed(b)
        assertUnnamed(a, "java.io.IOException", "java.lang.IllegalStateException")
        val long = (1..5_000).fold<Int, Throwable>(IOException(NAME)) { cause, _ -> IOException(NAME, cause) }
        assertUnnamed(long, "java.io.IOException")
    }

    /** That a report was asked for is said nowhere: the lines of its package are left out, and only those. */
    @Test
    fun the_lines_of_the_report_are_left_out() {
        fun <T : Throwable> T.at(vararg classes: String) =
            apply {
                stackTrace = classes.map { StackTraceElement(it, "step", "Made.kt", 7) }.toTypedArray()
            }
        val app = "io.github.egt17baa.egtkorin"
        val deep = IOException().at("$app.report.Deep", "$app.files.DeepDoor")
        val aside = IOException().at("$app.report.Aside\$Inner", "$app.files.AsideDoor")
        val e =
            IllegalStateException(deep)
                .at("$app.files.Door", "$app.report.First", "$app.reports.Kept", "a.report.B")
        e.addSuppressed(aside)
        val text = logged(e)
        assertFalse(text, "$app.report." in text)
        val kept = listOf("$app.files.Door", "$app.reports.Kept", "a.report.B", "$app.files.DeepDoor")
        for (line in kept + "$app.files.AsideDoor") assertTrue("$line in $text", "at $line.step(Made.kt:7)" in text)
        assertEquals("what was thrown is as it was", 4, e.stackTrace.size)
    }

    /** Nor that someone looked for help to remove an app: what is read for it fails through doors that do log. */
    @Test
    fun the_lines_of_the_help_to_remove_an_app_are_left_out() {
        val app = "io.github.egt17baa.egtkorin"
        val unsaid =
            listOf(
                "$app.ui.apps.RemovalViewModel\$read\$1",
                "$app.ui.apps.RemovalSources\$Companion",
                "$app.ui.apps.RemovalEntryReader",
                "$app.ui.help.ContactsScreenKt",
            )
        val kept = listOf("$app.apps.InstalledApps", "$app.ui.apps.AppDetailViewModel")
        val e = IOException()
        e.stackTrace = (unsaid + kept).map { StackTraceElement(it, "step", "Made.kt", 7) }.toTypedArray()
        val text = logged(e)
        for (line in unsaid) assertFalse(text, line in text)
        for (line in kept) assertTrue(text, "at $line.step(Made.kt:7)" in text)
    }

    /**
     * R8 gives other names to the classes of the published app: those that are left out by their name keep it, and no
     * other rule keeps names of ours.
     */
    @Test
    fun the_names_that_are_left_out_are_the_ones_that_the_published_app_keeps() {
        val rules = File("proguard-rules.pro").readLines().filter { it.startsWith("-keepnames") }
        val kept = rules.map { KEPT.matchEntire(it)?.destructured?.let { (all, some) -> all + some } ?: it }
        assertEquals(UNSAID, kept)
        val named = listOf(ReportData::class, ContactLine::class, RemovalViewModel::class).map { it.java.name }
        for ((prefix, name) in UNSAID.zip(named)) assertTrue("$prefix, $name", name.startsWith(prefix))
    }

    /** One of that package is given the name of what it is a kind of. */
    @Test
    fun an_exception_of_the_report_is_not_named() {
        val own = FailureForTests()
        val text = logged(IllegalStateException(own).apply { addSuppressed(own) })
        assertFalse(text, "FailureForTests" in text || "egtkorin.report" in text)
        assertTrue(text, "Caused by: java.io.IOException" in text)
        assertTrue(text, "java.io.IOException" in logged(own).lines()[1])
    }

    @Test
    fun a_message_alone_is_logged_as_it_is() = assertTrue("step failed" in logged(null))

    private companion object {
        const val NAME = "nomina-de-prueba-7731"

        /** All of a package and those below it, or the classes of one whose name starts so, with those inside them. */
        val KEPT = Regex("""-keepnames class (?:([\w.]+\.)\*\*|([\w.]+\w)\*)""")
    }
}
