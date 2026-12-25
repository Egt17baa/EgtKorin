// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.app.Application
import android.system.ErrnoException
import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.files.FsFailure
import io.github.egt17baa.egtkorin.files.QuarantineFsException
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog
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

    @Test
    fun a_message_alone_is_logged_as_it_is() = assertTrue("step failed" in logged(null))

    private companion object {
        const val NAME = "nomina-de-prueba-7731"
    }
}
