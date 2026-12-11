// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Looper
import java.io.Closeable
import java.io.File
import java.util.concurrent.TimeUnit

/** One hint that the device may be rooted. A hint is never proof, and its absence proves nothing. */
enum class RootSignal { SU_BINARY, ROOT_MANAGER, TEST_KEYS, DEBUGGABLE_BUILD }

/** Where a `su` binary is usually installed. Only looked for; `su` is never run. */
val SU_PATHS: List<String> =
    listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/vendor/bin/su",
        "/su/bin/su",
        "/data/local/xbin/su",
        "/data/local/bin/su",
    )

/** Package names of the root managers: Magisk, KernelSU, APatch and SuperSU (provenance in docs/android.md). */
val ROOT_MANAGERS: List<String> =
    listOf(
        "com.topjohnwu.magisk",
        "me.weishu.kernelsu",
        "me.bmax.apatch",
        "eu.chainfire.supersu",
    )

private const val GETPROP = "/system/bin/getprop"
private const val GETPROP_TIMEOUT_MS = 1_000L
private const val GETPROP_MAX_BYTES = 128

/**
 * Root-suspicion heuristic. The result is a set of hints: empty means "nothing was noticed", never "not rooted".
 * Every probe is contained. A probe that cannot answer (it throws, or `getprop` timed out or could not run) is
 * "unknown" for its signal, and that signal keeps the last answer it gave in this instance (one per process, in
 * `AppGraph`); with no earlier answer it is no signal. So a probe that fails once does not flip the hints between two
 * batches (a full rescan of every system app, and their alerts again). A probe that answers "no" is "no". Probes may
 * block (`getprop`), so call [check] off the main thread.
 */
class RootSignals(
    private val fileExists: (String) -> Boolean,
    private val isInstalled: (String) -> Boolean,
    private val buildTags: () -> String?,
    private val systemProperty: (String) -> String?,
) {
    /** The last answer of each signal that answered; guarded by this. */
    private val last = mutableMapOf<RootSignal, Boolean>()

    @Synchronized
    fun check(): Set<RootSignal> {
        val answers =
            mapOf(
                RootSignal.SU_BINARY to anyOf(SU_PATHS) { fileExists(it) },
                RootSignal.ROOT_MANAGER to anyOf(ROOT_MANAGERS) { isInstalled(it) },
                RootSignal.TEST_KEYS to probe { buildTags()?.contains("test-keys") == true },
                RootSignal.DEBUGGABLE_BUILD to
                    anyOf(listOf("ro.debuggable" to "1", "ro.secure" to "0")) { (name, hint) ->
                        systemProperty(name)?.let { it == hint }
                    },
            )
        return buildSet {
            for ((signal, answer) in answers) {
                if (answer != null) last[signal] = answer
                if (answer ?: last[signal] ?: false) add(signal)
            }
        }
    }

    /** Yes if any probe says yes; no if all say no; otherwise unknown (null). Stops at the first yes. */
    private fun <T> anyOf(
        items: List<T>,
        block: (T) -> Boolean?,
    ): Boolean? {
        var unknown = false
        for (item in items) {
            when (probe { block(item) }) {
                true -> return true
                null -> unknown = true
                false -> Unit
            }
        }
        return if (unknown) null else false
    }

    // A probe is a best-effort read: null (it could not answer) or any failure means "unknown".
    private fun probe(block: () -> Boolean?): Boolean? =
        try {
            block()
        } catch (_: Exception) {
            null
        }
}

fun androidRootSignals(context: Context): RootSignals {
    val pm = context.applicationContext.packageManager
    return RootSignals(
        fileExists = { File(it).exists() },
        isInstalled = { name ->
            try {
                pm.getPackageInfo(name, 0)
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
            }
        },
        buildTags = { Build.TAGS },
        systemProperty = { readSystemProperty(it) },
    )
}

/**
 * Reads [name] with `getprop`: at most 1 s and 128 bytes, never on the main thread. Any failure is null.
 * (`System.getProperty` does not see Android system properties, hence the process.)
 * [onMainThread] and [start] are seams for the tests.
 */
@Suppress("ReturnCount") // The main thread and a timeout each return null at once; nesting would read worse.
internal fun readSystemProperty(
    name: String,
    onMainThread: () -> Boolean = { Looper.getMainLooper()?.thread === Thread.currentThread() },
    start: (String) -> Process = { ProcessBuilder(GETPROP, it).redirectErrorStream(true).start() },
): String? {
    var process: Process? = null
    return try {
        if (onMainThread()) return null
        process = start(name)
        if (!process.waitFor(GETPROP_TIMEOUT_MS, TimeUnit.MILLISECONDS)) return null
        val buffer = ByteArray(GETPROP_MAX_BYTES)
        val read = process.inputStream.read(buffer)
        if (read <= 0) null else String(buffer, 0, read, Charsets.UTF_8).trim()
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        null
    } catch (_: Exception) {
        null
    } finally {
        process?.let { p ->
            p.destroyForcibly()
            closeQuietly(p.outputStream)
            closeQuietly(p.inputStream)
            closeQuietly(p.errorStream)
        }
    }
}

private fun closeQuietly(stream: Closeable) {
    try {
        stream.close()
    } catch (_: Exception) {
        // nothing useful to do with a failed close
    }
}
