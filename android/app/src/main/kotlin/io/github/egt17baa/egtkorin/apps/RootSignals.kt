// SPDX-License-Identifier: Apache-2.0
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
 * Every probe is contained: one that throws drops its own signal and leaves the others. Probes may block
 * (`getprop`), so call [check] off the main thread.
 */
class RootSignals(
    private val fileExists: (String) -> Boolean,
    private val isInstalled: (String) -> Boolean,
    private val buildTags: () -> String?,
    private val systemProperty: (String) -> String?,
) {
    fun check(): Set<RootSignal> =
        buildSet {
            if (SU_PATHS.any { path -> probe { fileExists(path) } }) add(RootSignal.SU_BINARY)
            if (ROOT_MANAGERS.any { pkg -> probe { isInstalled(pkg) } }) add(RootSignal.ROOT_MANAGER)
            if (probe { buildTags()?.contains("test-keys") == true }) add(RootSignal.TEST_KEYS)
            if (probe { systemProperty("ro.debuggable") == "1" } || probe { systemProperty("ro.secure") == "0" }) {
                add(RootSignal.DEBUGGABLE_BUILD)
            }
        }

    // A probe is a best-effort read: any failure means "no signal".
    @Suppress("TooGenericExceptionCaught")
    private fun probe(block: () -> Boolean): Boolean =
        try {
            block()
        } catch (_: Exception) {
            false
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
@Suppress("TooGenericExceptionCaught", "ReturnCount")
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

@Suppress("TooGenericExceptionCaught", "SwallowedException")
private fun closeQuietly(stream: Closeable) {
    try {
        stream.close()
    } catch (_: Exception) {
        // nothing useful to do with a failed close
    }
}
