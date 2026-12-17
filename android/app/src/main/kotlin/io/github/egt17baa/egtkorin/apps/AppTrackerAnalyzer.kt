// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.StructStat
import io.github.egt17baa.egtkorin.analyzer.Analyzer
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.lists.JsonException
import io.github.egt17baa.egtkorin.lists.MiniJson
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

/** The tracker issues the app itself records (the engine's own codes, such as `time_limit`, come in its reply). */
object TrackerIssue {
    /** The analyzer process died during the call. */
    const val ANALYZER_DIED = "analyzer_died"

    /** The analyzer did not answer within the budget and its margin; the client unbound it. */
    const val ANALYZER_TIMEOUT = "analyzer_timeout"

    /** The analyzer could not be used now (or «Pausar» released it): the queue retries the step on a later pass. */
    const val ANALYZER_UNAVAILABLE = "analyzer_unavailable"

    /** The reply did not validate, or claimed more DEX than asked, or a tracker the app's signatures do not have. */
    const val INVALID_REPLY = "invalid_reply"

    /** An APK file could not be opened, or is no longer the file the hash step read. */
    const val UNREADABLE = "unreadable"

    /** No time was left for a call: the step stopped without calling the analyzer [S4]. */
    const val TIME_LIMIT = "time_limit"
}

/** How the tracker step (step 2) of one app ended. It never carries a verdict: step 1 decided it. */
sealed interface TrackerOutcome {
    /** The analyzer answered every call that had time: [trackers] found (sorted), [issues] why it stopped short. */
    data class Done(
        val trackers: List<String>,
        val issues: List<String>,
    ) : TrackerOutcome

    /** No usable answer: [issue] is one of [TrackerIssue] but [TrackerIssue.TIME_LIMIT]. */
    data class Failed(
        val issue: String,
    ) : TrackerOutcome
}

/**
 * The APK files of one app, opened read-only by [AppTrackerAnalyzer.open] **before** the hash step, and held until the
 * tracker step ends: the tracker step reads the very files that were open while step 1 hashed them (see
 * [IsolatedTrackerAnalyzer]). [close] closes every descriptor; closing twice does nothing. Only the analyzer that
 * opened them can use them.
 */
interface AppFiles : AutoCloseable {
    override fun close()
}

/** Step 2 of an app scan: its trackers, outside the app's process (spec Plan 5b §5.2 point 2). */
interface AppTrackerAnalyzer {
    /**
     * Opens [paths] (1 to 256, the app's base and splits) read-only now.
     * Never throws: a failure shows in [analyze].
     */
    fun open(paths: List<String>): AppFiles

    /**
     * The trackers in [files] with what is left of [budget]. Suspends off the main thread; never throws but
     * cancellation. Never calls anything with no time left: that is [TrackerIssue.TIME_LIMIT] in [TrackerOutcome.Done].
     */
    suspend fun analyze(
        files: AppFiles,
        budget: AppBudget,
    ): TrackerOutcome

    /** The queue is idle, or paused: let the analyzer go (it never waits for a call). */
    fun release()
}

/**
 * What names a file's bytes: its device and inode, size, modification time (seconds) and, to the nanosecond, its
 * modification and status-change times ([modifiedNs], [changedNs]; engine M4): a write in place, on the same inode,
 * changes them even within one second.
 */
data class FileIdentity(
    val device: Long,
    val inode: Long,
    val size: Long,
    val modifiedSec: Long,
    val modifiedNs: Long = 0,
    val changedNs: Long = 0,
)

/** Reads [FileIdentity]s; null when it cannot be read. A seam: Robolectric has no `stat`. */
internal interface FileIdentities {
    fun ofPath(path: String): FileIdentity?

    fun ofDescriptor(fd: ParcelFileDescriptor): FileIdentity?
}

/** [FileIdentities] through `Os.stat` and `Os.fstat` (API 21). */
internal object OsFileIdentities : FileIdentities {
    override fun ofPath(path: String): FileIdentity? = read { Os.stat(path) }

    override fun ofDescriptor(fd: ParcelFileDescriptor): FileIdentity? = read { Os.fstat(fd.fileDescriptor) }

    @Suppress("TooGenericExceptionCaught") // Any failure is "not the same file" (fails closed).
    private inline fun read(stat: () -> StructStat): FileIdentity? =
        try {
            stat().let {
                val modifiedNs = it.st_mtim.tv_sec * NANOS + it.st_mtim.tv_nsec
                val changedNs = it.st_ctim.tv_sec * NANOS + it.st_ctim.tv_nsec
                FileIdentity(it.st_dev, it.st_ino, it.st_size, it.st_mtime, modifiedNs, changedNs)
            }
        } catch (e: Exception) {
            safeLog("app scan: file identity unreadable", e)
            null
        }

    private const val NANOS = 1_000_000_000L
}

/**
 * [AppTrackerAnalyzer] over the isolated analyzer (Plan 5b Task 6). [open] opens each APK with
 * `ParcelFileDescriptor.open(MODE_READ_ONLY)`; [analyze] sends them in calls of at most 64, each with what is left of
 * the app's time and DEX, validates each reply in this process with `nativeParseAnalysis(…, "app")`, and refuses a
 * reply ([TrackerIssue.INVALID_REPLY]) whose `dex_bytes` is more than it asked for plus the engine's probe byte, or
 * that names a tracker id not in [trackerIds] (the app's own signatures). The DEX read is subtracted from the budget
 * (never below 0); the time spent is measured by the budget's clock.
 *
 * **One open file for both steps** (TOCTOU between the hash, read by path, and the trackers, read by descriptor;
 * engine M4): the queue opens the files before step 1 and keeps them open until step 2 ends, and [open] records each
 * descriptor's [FileIdentity] then. Before the first call, every path must still name the file its descriptor holds,
 * and the descriptor must still show the identity it had when opened (a write in place keeps the inode but changes
 * the size or the nanosecond times); the open descriptor pins its inode, so no other file can take its number
 * meanwhile. Otherwise the APK changed between the steps, the step is [TrackerIssue.UNREADABLE] and nothing is called
 * (an updated app is analysed again in full by the next pass). The same check after the last call: a file that
 * changed while the analyzer read it gives no trackers, only [TrackerIssue.UNREADABLE].
 *
 * The caller closes the files ([AppFiles.close]), on every outcome.
 */
class IsolatedTrackerAnalyzer internal constructor(
    private val analyzer: Analyzer,
    private val native: KorinNativeApi,
    private val trackerIds: () -> Set<String>,
    private val opener: (String) -> ParcelFileDescriptor,
    private val identities: FileIdentities,
) : AppTrackerAnalyzer {
    constructor(analyzer: Analyzer, native: KorinNativeApi, trackerIds: () -> Set<String>) : this(
        analyzer,
        native,
        trackerIds,
        opener = { ParcelFileDescriptor.open(File(it), ParcelFileDescriptor.MODE_READ_ONLY) },
        identities = OsFileIdentities,
    )

    @Suppress("TooGenericExceptionCaught") // Any file that cannot be opened makes the step unreadable.
    override fun open(paths: List<String>): AppFiles {
        val opened = mutableListOf<ParcelFileDescriptor>()
        return try {
            paths.forEach { opened += opener(it) }
            OpenedApks(paths, opened, opened.map(identities::ofDescriptor))
        } catch (e: Exception) {
            safeLog("app scan: APK not opened for the tracker step", e)
            OpenedApks(paths, opened, emptyList()).close()
            OpenedApks(paths, null, emptyList())
        }
    }

    @Suppress("ReturnCount") // One early exit per outcome that ends the step.
    override suspend fun analyze(
        files: AppFiles,
        budget: AppBudget,
    ): TrackerOutcome {
        val apks = files as? OpenedApks
        val fds = apks?.fds
        if (apks == null || fds.isNullOrEmpty() || apks.closed) return TrackerOutcome.Failed(TrackerIssue.UNREADABLE)
        if (!sameFiles(apks, fds)) return TrackerOutcome.Failed(TrackerIssue.UNREADABLE)
        val known = signatureIds() ?: return TrackerOutcome.Failed(TrackerIssue.INVALID_REPLY)
        val found = sortedSetOf<String>()
        val issues = linkedSetOf<String>()
        for (chunk in fds.chunked(MAX_FDS_PER_CALL)) {
            // [S4]: nothing left ⇒ no call. The analyzer reads what is left again once bound (one clock per app).
            if (budget.remainingMs() <= 0) {
                issues += TrackerIssue.TIME_LIMIT
                break
            }
            val asked = budget.remainingDex()
            val outcome = analyzer.analyzeAppFilesWithin(chunk, budget::remainingMs, asked)
            val reply =
                when (val parsed = replyOf(outcome, asked, known)) {
                    is Parsed.Valid -> parsed.reply
                    is Parsed.Refused -> return TrackerOutcome.Failed(parsed.issue)
                }
            budget.spendDex(reply.dexBytes)
            found += reply.trackers
            issues += reply.issues
        }
        // A file that changed while it was read: its trackers are not this APK's (engine M4).
        if (!sameFiles(apks, fds)) return TrackerOutcome.Failed(TrackerIssue.UNREADABLE)
        return TrackerOutcome.Done(found.toList(), issues.toList())
    }

    override fun release() = analyzer.release()

    /** One call's [outcome]: a reply validated, or the issue that ends the step. */
    private fun replyOf(
        outcome: AnalyzerOutcome,
        asked: Long,
        known: Set<String>,
    ): Parsed =
        when (outcome) {
            is AnalyzerOutcome.Reply -> parse(outcome.bytes, asked, known)
            AnalyzerOutcome.Died -> Parsed.Refused(TrackerIssue.ANALYZER_DIED)
            AnalyzerOutcome.TimedOut -> Parsed.Refused(TrackerIssue.ANALYZER_TIMEOUT)
            AnalyzerOutcome.Unavailable -> Parsed.Refused(TrackerIssue.ANALYZER_UNAVAILABLE)
        }

    /**
     * Every descriptor still shows the identity it had when opened, and its path still names it; an identity that
     * cannot be read is not the same.
     */
    private fun sameFiles(
        apks: OpenedApks,
        fds: List<ParcelFileDescriptor>,
    ): Boolean {
        val same =
            fds.indices.all { i ->
                val held = identities.ofDescriptor(fds[i])
                held != null && held == apks.openedAs.getOrNull(i) && held == identities.ofPath(apks.paths[i])
            }
        if (!same) safeLog("app scan: an APK changed between the hash and the tracker step")
        return same
    }

    @Suppress("TooGenericExceptionCaught") // Signatures that cannot be read validate no reply.
    private fun signatureIds(): Set<String>? =
        try {
            trackerIds()
        } catch (e: Exception) {
            safeLog("app scan: tracker signatures unreadable, no reply can be checked", e)
            null
        }

    private class Reply(
        val trackers: List<String>,
        val issues: List<String>,
        val dexBytes: Long,
    )

    private sealed interface Parsed {
        class Valid(
            val reply: Reply,
        ) : Parsed

        class Refused(
            val issue: String,
        ) : Parsed
    }

    /**
     * [bytes] validated by the engine, then by what only the app knows: `dex_bytes` at most [asked] plus the probe
     * byte, and every tracker id in [known]. Any failure to validate is an invalid reply; a missing engine is not.
     */
    @Suppress("TooGenericExceptionCaught", "ReturnCount") // One early exit per refusal.
    private fun parse(
        bytes: ByteArray,
        asked: Long,
        known: Set<String>,
    ): Parsed {
        val reply =
            try {
                read(native.nativeParseAnalysis(bytes, REPLY_KIND))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                safeLog("app scan: analyzer reply refused", e)
                return Parsed.Refused(TrackerIssue.INVALID_REPLY)
            } catch (e: LinkageError) {
                safeLog("app scan: reply validator not linked", e)
                return Parsed.Refused(TrackerIssue.ANALYZER_UNAVAILABLE)
            }
        if (reply.dexBytes > asked + PROBE_BYTES) {
            safeLog("app scan: analyzer read more DEX than asked, reply refused")
            return Parsed.Refused(TrackerIssue.INVALID_REPLY)
        }
        if (!known.containsAll(reply.trackers)) {
            safeLog("app scan: analyzer named a tracker the app does not know, reply refused")
            return Parsed.Refused(TrackerIssue.INVALID_REPLY)
        }
        return Parsed.Valid(reply)
    }

    /**
     * The canonical JSON `nativeParseAnalysis` returns, read strictly (docs/formats.md, «Respuesta del analizador»).
     */
    private fun read(json: String): Reply {
        val root = MiniJson.parse(json) as? Map<*, *> ?: throw JsonException("reply")
        val dex = (root["dex_bytes"] as? Long)?.takeIf { it >= 0 } ?: throw JsonException("dex_bytes")
        return Reply(strings(root["trackers"], "trackers"), strings(root["issues"], "issues"), dex)
    }

    private fun strings(
        value: Any?,
        what: String,
    ): List<String> {
        val list = value as? List<*> ?: throw JsonException(what)
        return list.map { it as? String ?: throw JsonException(what) }
    }

    /**
     * The descriptors of [paths] (null: one could not be opened, and none is held), and each one's identity when it
     * was opened ([openedAs]; null where it could not be read, which no later identity matches).
     */
    private class OpenedApks(
        val paths: List<String>,
        val fds: List<ParcelFileDescriptor>?,
        val openedAs: List<FileIdentity?>,
    ) : AppFiles {
        private val done = AtomicBoolean(false)

        val closed: Boolean get() = done.get()

        @Suppress("TooGenericExceptionCaught") // Closing must never mask a result or stop the queue.
        override fun close() {
            if (!done.compareAndSet(false, true)) return
            fds?.forEach {
                try {
                    it.close()
                } catch (e: Exception) {
                    safeLog("app scan: APK descriptor not closed", e)
                }
            }
        }
    }

    private companion object {
        /** The most descriptors one `analyzeAppFiles` call takes. */
        const val MAX_FDS_PER_CALL = 64

        /** The engine reads one byte past its DEX budget to tell an entry over it from one that fits exactly. */
        const val PROBE_BYTES = 1L
        const val REPLY_KIND = "app"
    }
}
