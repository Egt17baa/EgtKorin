// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.content.Context
import android.os.Process
import android.util.Log
import java.io.File
import java.util.concurrent.ConcurrentLinkedQueue

/**
 * Fault points for the emulator tests (Plan 5b Task 7), in the debug build only; release and prueba have an empty
 * object of the same shape. A test arms a point by creating the file `filesDir/test-hooks/<name>`; when the app's
 * main process reaches [point] with that name, the file is deleted (so the point fires once) and the process kills
 * itself, as a crash or a low-memory kill would, between two steps that must survive such a death.
 *
 * A [flag] (Plan 5b Task 28) is a switch instead: armed while its file exists, never used up, and it never kills. The
 * emulator tests use one to watch with a single trigger (`watch-only-file-observer`, `watch-only-media-store`) or to
 * force the watch without real time (`force-no-realtime`); the app reads each where it decides that part.
 *
 * Inert until [install] gives it the app's context, and it never throws: a failed read or delete leaves the point
 * unfired (and the flag off). A name is a plain lowercase name (`after-verdict-write`), never a path.
 */
object TestHooks {
    @Volatile
    private var dir: File? = null

    /** Called once by [EgtKorinApplication] in the main process; never in the isolated analyzer. */
    fun install(context: Context) {
        dir = runCatching { File(context.filesDir, DIR) }.getOrNull()
    }

    /** Kills this process if the point [name] is armed; otherwise does nothing. */
    fun point(name: String) {
        val base = dir ?: return
        if (!NAME.matches(name)) return // Never a path: only a plain name inside the hooks directory.
        val armed = runCatching { File(base, name).delete() }.getOrDefault(false)
        if (armed) Process.killProcess(Process.myPid())
    }

    /** Whether the flag [name] is armed (its file exists); false when it is not, or cannot be read. */
    fun flag(name: String): Boolean {
        val base = dir
        // Never a path: only a plain name inside the hooks directory.
        return base != null && NAME.matches(name) && runCatching { File(base, name).isFile }.getOrDefault(false)
    }

    /**
     * A line for the emulator tests, tag `EgtKorinE2E` (re-review 27+28 N6: the app scan's worker says which work
     * entered the foreground), also kept in this process for [traced] (the last [TRACES_KEPT]). Nothing in release and
     * prueba.
     */
    fun trace(message: String) {
        try {
            Log.i(TRACE_TAG, message)
        } catch (_: RuntimeException) {
            // A JVM test without Robolectric: `Log` is not there, and a trace must never be the thing that fails.
        }
        traces.add(message)
        while (traces.size > TRACES_KEPT) traces.poll()
    }

    /**
     * Whether the watch's detailed trace runs (row 8 of the real-time matrix, director decisions-7 §18.1): true here,
     * a constant false in release and prueba, where R8 drops every `if (TestHooks.TRACING)` branch and its text.
     */
    const val TRACING = true

    /** Whether this process traced [message] (one of the last [TRACES_KEPT]); debug only, for E2eAppScanReceiver. */
    fun traced(message: String): Boolean = message in traces

    private val traces = ConcurrentLinkedQueue<String>()
    private const val TRACES_KEPT = 64
    private const val TRACE_TAG = "EgtKorinE2E"
    private const val DIR = "test-hooks"
    private val NAME = Regex("[a-z0-9][a-z0-9-]{0,63}")
}
