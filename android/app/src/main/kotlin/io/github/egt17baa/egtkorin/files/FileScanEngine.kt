// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
import android.os.ParcelFileDescriptor.MODE_READ_ONLY
import android.system.ErrnoException
import android.system.Os
import io.github.egt17baa.egtkorin.analyzer.Analyzer
import io.github.egt17baa.egtkorin.analyzer.AnalyzerDeath
import io.github.egt17baa.egtkorin.analyzer.AnalyzerDeaths
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.analyzer.atLowPriority
import io.github.egt17baa.egtkorin.apps.Risk
import io.github.egt17baa.egtkorin.apps.RiskScorer
import io.github.egt17baa.egtkorin.apps.StalkerwareMatcher
import io.github.egt17baa.egtkorin.apps.sha256SelfCheck
import io.github.egt17baa.egtkorin.core.AnalyzerCodes
import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.data.HASH_ONLY_FORMAT
import io.github.egt17baa.egtkorin.data.LARGE_MEDIA_HASH_ONLY
import io.github.egt17baa.egtkorin.lists.JsonException
import io.github.egt17baa.egtkorin.lists.MiniJson
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException

/**
 * Step 1 of a file scan, in the app's process: what is stored before any analysis of the structure [B3].
 * [hashesLoaded]: the scan context had a `hashes` list (without one, [known] is always false and the scan is partial,
 * `no_hash_list`). [sha256]: the whole file's SHA-256 in lowercase hex, or null, never a made-up one; [size] the bytes
 * hashed (0 without a hash). [hashIssue]: why there is no hash (`unreadable`, `too_large`, `time_limit`, or
 * `engine_unavailable` when the engine could not run). [nameFlags]: `nativeNameFindings` of the display name (bit 0
 * double extension, bit 1 direction characters); [nameRuleRan] false when the rule could not run (then [nameFlags] is
 * 0 and means nothing: the result is never complete, `engine_unavailable`). [nameRuleRan] has no default: whoever
 * builds a [FileHash] says whether the rule ran (review of Task 14, O-1). The queue's HASHED row keeps it as
 * `engine_unavailable` in its issues.
 */
data class FileHash(
    val hashesLoaded: Boolean,
    val sha256: String?,
    val size: Long,
    val hashIssue: String?,
    val known: Boolean,
    val nameFlags: Int,
    val nameRuleRan: Boolean,
    /** The display name was over the engine's bound: the name rule saw its tail only (item 20, `result_limit`). */
    val nameCut: Boolean = false,
)

/**
 * A file's whole scan: its [hash] (step 1), then step 2: the validated [analysis] (null when there is none), or why
 * the analyzer gave none ([analyzerFailure]: `analyzer_died`, `analyzer_timeout`, `analyzer_unavailable`,
 * `invalid_reply` or `engine_unavailable`), the entries whose hash is in the list ([knownEntries], matched in the
 * app's process) and the risk of a top-level APK ([apkRisk], `RiskScorer.scoreApkFile`). [N2]: not `apps.FileScan`.
 */
data class FileScanOutcome(
    val hash: FileHash,
    val analysis: ParsedAnalysis?,
    val analyzerFailure: String?,
    val knownEntries: List<String>,
    val apkRisk: Risk?,
    /** The comparison with the stalkerware list, in the app's process too; null: not compared. */
    val stalkerware: StalkerwareFileAnswer? = null,
    /** The page that a large file waits for (`""`: the first one, or its hash); null: it waits for none. */
    val waiting: String? = null,
    /** With `analyzer_died`: who ended it; null: nobody said. */
    val death: AnalyzerDeath? = null,
)

/**
 * One page of a large file: [scan], what this page alone read (its analysis, or why there is none, and the comparisons
 * of [FileScanOutcome]); [next], the cursor of the page after it, null if there is none or this one failed; [changed]:
 * the file is not the one of the page before, and nothing of this page counts.
 */
data class FilePage(
    val scan: FileScanOutcome,
    val next: String?,
    val changed: Boolean,
)

/**
 * The file scan engine (spec Plan 5b §5.1): it opens a file read-only, hashes it and matches it with `hashes` in the
 * app's process, and has its structure analysed by the isolated analyzer. It never decides a verdict
 * ([FileVerdicts] does) and never throws for anything a file does: a failure is in the result. Every call suspends
 * off the main thread.
 */
@Suppress("TooManyFunctions") // One function per question that the queue asks.
interface FileScanEngine {
    /**
     * Opens the path [source] read-only, with its descriptor's identity. Throws [IOException] if it cannot be opened.
     * The caller closes the file. A picked or shared document is never opened here: `PickedScans` stages it through
     * [ProviderGate], under a deadline, and hands the engine its private copy (final review m1).
     */
    suspend fun open(source: FileSource.Path): OpenedFile

    /**
     * The `fstat` of [file]'s descriptor now (null if it cannot be read, and for an engine that cannot say: never the
     * identity of when it was opened). The queue compares it with [OpenedFile.identity] once the file was read.
     */
    fun identity(file: OpenedFile): FileIdentity? = null

    /** Step 1 [B3]: hash, list match and name rule. Never calls the analyzer; the queue stores its row next. */
    suspend fun hash(file: OpenedFile): FileHash

    /**
     * [hash] of a [file] whose content is known to be the [size] bytes of [sha256], without reading it: matched with
     * the list, and the name rule run. Null when that cannot be said: the file is then read.
     */
    suspend fun hashKept(
        file: OpenedFile,
        sha256: String,
        size: Long,
    ): FileHash? = null

    /**
     * [hash] of a file of any size, never `too_large`: at most 10 minutes, at low priority. Cancelled, it stops at
     * once.
     */
    suspend fun hashLarge(file: OpenedFile): FileHash = hash(file)

    /**
     * What is known of a file of [size] bytes of [sha256] called [name], hashed by who read it: matched with the list,
     * and the name rule run.
     */
    suspend fun hashRead(
        name: String,
        sha256: String,
        size: Long,
    ): FileHash = FileHash(false, null, 0, "engine_unavailable", false, 0, nameRuleRan = false)

    /** The whole scan of a file of which only its [hash] can be known: partial, `structure_too_large`. */
    suspend fun hashOnly(hash: FileHash): FileScanOutcome = notAnalyzed(hash)

    /**
     * One page of the isolated analysis of a large [file], from [cursor] (`""` first), of about [pageMs] and within
     * [budgetMs]. [hash] is the one the file has, or none yet.
     */
    suspend fun page(
        file: OpenedFile,
        hash: FileHash,
        cursor: String,
        pageMs: Long,
        budgetMs: Long,
    ): FilePage = FilePage(notAnalyzed(hash), null, false)

    /** Step 2: the isolated analysis of the same descriptor that [hash] read, validated, and its entries matched. */
    suspend fun analyze(
        file: OpenedFile,
        hash: FileHash,
    ): FileScanOutcome

    /** Both steps, for a scan that stores nothing in between (`PickedScans`). */
    suspend fun scan(file: OpenedFile): FileScanOutcome = analyze(file, hash(file))

    /**
     * The stored SHA-256s [sha256s] (lowercase hex) matched with the current `hashes` list, in order, without reading
     * any file (a new list, spec §5.5). Null when nothing can be said: no list, the engine cannot match, or a value is
     * not a SHA-256; never «not known» for a hash that was not compared.
     */
    suspend fun knownHashes(sha256s: List<String>): List<Boolean>?

    /** Lets the engine's scan contexts (and their hash lists) go: the queue calls it when it goes idle. */
    fun releaseContext() = Unit

    /** The date of the stalkerware list installed now; null: none, or it cannot be read. */
    fun stalkerwareListAt(): Long? = null

    /**
     * The stored SHA-256s [sha256s] matched with that list, as [knownHashes] does with the other one. Null when they
     * were not compared: never «not in it».
     */
    suspend fun stalkerwareMatch(sha256s: List<String>): StalkerwareMatcher.Answer? = null

    /** Lets only the stalkerware list go: for who calls no [releaseContext]. */
    fun releaseStalkerware() = Unit
}

private fun notAnalyzed(hash: FileHash) = FileScanOutcome(hash, null, "analyzer_unavailable", emptyList(), null)

/** How files are opened and read: a seam, so that the engine is tested on the JVM, where `Os` has no `fstat`. */
internal interface FileOpening {
    fun openPath(file: File): ParcelFileDescriptor

    /** `fstat` of [pfd], with the quarantine's mtime formula; null if it cannot be read. */
    fun identity(pfd: ParcelFileDescriptor): FileIdentity?
}

/** [FileOpening] on the device: `ParcelFileDescriptor` and `Os`. */
internal class AndroidFileOpening : FileOpening {
    override fun openPath(file: File): ParcelFileDescriptor =
        if (ByteNames.holds(file.path)) ByteNames.open(file) else ParcelFileDescriptor.open(file, MODE_READ_ONLY)

    override fun identity(pfd: ParcelFileDescriptor): FileIdentity? =
        try {
            // The quarantine's formula (QuarantineFs.identity): equal identities mean the same, unchanged file.
            FileIdentities.of(Os.fstat(pfd.fileDescriptor))
        } catch (e: ErrnoException) {
            safeLog("file scan: fstat failed", e)
            null
        }
}

/**
 * [FileScanEngine] over the Rust engine and the isolated [analyzer] (Plan 5b Task 14).
 *
 * - **Its own scan context** [S6]: opened after [sha256SelfCheck] with `nativeScanOpen(trackersJson(), hashesPath())`,
 *   the list being **optional** (unlike `apps.NativeScanEngine`): without one the file is hashed, `known` is false,
 *   the scan is partial (`no_hash_list`) and the analysis runs all the same. The context is kept while the list path
 *   stays the same and closed once a new list replaces it and no call uses it, or by [releaseContext]. `asking`
 *   runs the call that asks for one: this list goes before the one of `apps.StalkerwareMatcher`.
 * - [hash]: `nativeHashFd` with a budget of 120 s [N6] and the name rule (`nativeNameFindings`) on the display name.
 * - [analyze]: every file of at most 256 MiB goes to `analyzer.analyzeFile(pfd, 60 s)` [S7], whatever it looks like:
 *   the app reads no structure outside the isolated process. The reply is validated by `nativeParseAnalysis(…,
 *   "file")` and read strictly; a tracker id the app's signatures do not have is `invalid_reply`; the entries' hashes
 *   are matched with `nativeMatchHashes` on the same context (not without a list). A larger file is only looked at, for
 *   3 s at most, and waits to be read in pages ([LargeFileLane]); a private copy of one is not
 *   read: `structure_too_large`, as the analyzer itself would answer. However it ends, the hashes it has are then
 *   compared with the stalkerware list by the process's one [stalkerware] matcher, never with this engine's lock held.
 */
@Suppress("TooManyFunctions", "LongParameterList") // The steps, each named; the plan's collaborators and two seams.
class NativeFileScanEngine internal constructor(
    private val native: KorinNativeApi,
    private val trackersJson: () -> String,
    private val hashesPath: () -> String?,
    private val analyzer: Analyzer,
    private val trackerIds: () -> Set<String>,
    private val opening: FileOpening,
    private val structureCap: Long,
    private val asking: (() -> Long) -> Long = { open -> open() },
    private val stalkerware: StalkerwareMatcher? = null,
    private val deaths: AnalyzerDeaths = AnalyzerDeaths { AnalyzerDeath.OTHER },
) : FileScanEngine {
    constructor(
        native: KorinNativeApi,
        trackersJson: () -> String,
        hashesPath: () -> String?,
        analyzer: Analyzer,
        trackerIds: () -> Set<String>,
        asking: (() -> Long) -> Long = { open -> open() },
        stalkerware: StalkerwareMatcher? = null,
        deaths: AnalyzerDeaths = AnalyzerDeaths { AnalyzerDeath.OTHER },
    ) : this(
        native,
        trackersJson,
        hashesPath,
        analyzer,
        trackerIds,
        AndroidFileOpening(),
        STRUCTURE_CAP,
        asking,
        stalkerware,
        deaths,
    )

    // --- Opening ---

    @Suppress("TooGenericExceptionCaught") // Whatever ends the call, a file already open has no other owner.
    override suspend fun open(source: FileSource.Path): OpenedFile {
        // Kept here too: `withContext` throws, and drops the file, if the caller is cancelled while it is opened.
        var opened: OpenedFile? = null
        try {
            return withContext(Dispatchers.IO) {
                val pfd = opening.openPath(source.file)
                OpenedFile(pfd, identityOf(pfd), ByteNames.shown(source.file.name), null).also { opened = it }
            }
        } catch (e: Throwable) {
            try {
                opened?.close()
            } catch (closing: IOException) {
                safeLog("file scan: a file of a cancelled scan was not closed", closing)
            }
            throw e
        }
    }

    override fun identity(file: OpenedFile): FileIdentity? = identityOf(file.pfd)

    @Suppress("TooGenericExceptionCaught") // An identity that cannot be read is null: «not the same file» later.
    private fun identityOf(pfd: ParcelFileDescriptor): FileIdentity? =
        try {
            opening.identity(pfd)
        } catch (e: Exception) {
            safeLog("file scan: identity unreadable", e)
            null
        }

    // --- Step 1: the hash ---

    override suspend fun hash(file: OpenedFile): FileHash =
        hashed(file) { context -> HashJson.parse(native.nativeHashFd(context.handle, file.pfd.fd, HASH_BUDGET_MS)) }

    override suspend fun hashLarge(file: OpenedFile): FileHash {
        val job = currentCoroutineContext()
        return hashed(file) { context ->
            val fd = file.pfd.fileDescriptor
            atLowPriority {
                val read = LargeHash.of(fd, LARGE_HASH_BUDGET_MS) { job.ensureActive() }
                if (read == null) noHash(TIME_LIMIT, context.hashes) else ofLarge(context, read)
            }
        }
    }

    override suspend fun hashRead(
        name: String,
        sha256: String,
        size: Long,
    ): FileHash = hashed(name, null) { context -> ofLarge(context, LargeHash.Read(sha256, size)) }

    override suspend fun hashOnly(hash: FileHash): FileScanOutcome =
        withContext(Dispatchers.IO) { compared(FileScanOutcome(hash, TOO_LARGE, null, emptyList(), null)) }

    /** What the list says of a file [read] whole. */
    private fun ofLarge(
        context: ScanContext,
        read: LargeHash.Read,
    ): FileHash {
        val found = context.hashes && native.nativeMatchHashes(context.handle, arrayOf(hexBytes(read.sha256))).single()
        return FileHash(context.hashes, read.sha256, read.size, null, found, 0, nameRuleRan = false)
    }

    /** Step 1, its hash by [read]. */
    private suspend fun hashed(
        file: OpenedFile,
        read: (ScanContext) -> FileHash,
    ): FileHash = hashed(file.displayName, file.identity, read)

    private suspend fun hashed(
        name: String,
        identity: FileIdentity?,
        read: (ScanContext) -> FileHash,
    ): FileHash =
        withContext(Dispatchers.IO) {
            val context = acquire()
            val hashed =
                if (context == null) {
                    ENGINE_FAILED
                } else {
                    try {
                        hashWith(context, identity, read)
                    } finally {
                        release(context)
                    }
                }
            named(hashed, name)
        }

    /** [hashed] with what the name rule says of [name]. */
    private fun named(
        hashed: FileHash,
        name: String,
    ): FileHash {
        val flags = nameFlags(name)
        val cut = name.length > MAX_NAME_UNITS
        // The name rule could not run: kept apart from the hash's own reason, and never «no name finding».
        return if (flags != null) {
            hashed.copy(nameFlags = flags, nameRuleRan = true, nameCut = cut)
        } else {
            hashed.copy(nameFlags = 0, nameRuleRan = false)
        }
    }

    @Suppress("ReturnCount") // Each doubt leaves the file to be read.
    override suspend fun hashKept(
        file: OpenedFile,
        sha256: String,
        size: Long,
    ): FileHash? {
        if (file.identity?.size != size) return null
        val known = knownHashes(listOf(sha256))?.single() ?: return null
        return named(FileHash(true, sha256, size, null, known, 0, nameRuleRan = false), file.displayName)
    }

    @Suppress("TooGenericExceptionCaught", "ReturnCount") // Any failure: no hash, with its reason.
    private fun hashWith(
        context: ScanContext,
        identity: FileIdentity?,
        read: (ScanContext) -> FileHash,
    ): FileHash {
        val hash =
            try {
                read(context)
            } catch (e: CancellationException) {
                throw e
            } catch (e: KorinException) {
                safeLog("file scan: hash failed", e)
                return noHash(if (e.kind == KorinErrorKind.IO) UNREADABLE else ENGINE_UNAVAILABLE, context.hashes)
            } catch (e: IOException) {
                safeLog("file scan: hash failed", e)
                return noHash(UNREADABLE, context.hashes)
            } catch (e: IllegalStateException) {
                safeLog("file scan: descriptor closed before the hash", e) // `getFd` of a closed descriptor.
                return noHash(UNREADABLE, context.hashes)
            } catch (e: Exception) {
                safeLog("file scan: hash result refused", e)
                return noHash(ENGINE_UNAVAILABLE, context.hashes)
            } catch (e: LinkageError) {
                safeLog("file scan: engine not linked", e)
                return noHash(ENGINE_UNAVAILABLE, context.hashes)
            }
        return when {
            hash.sha256 != null && identity != null && hash.size != identity.size -> notWhole(hash)
            else -> hash
        }
    }

    /**
     * CI cycle 4 (Tasks 27+28): the hash read a different length than the descriptor's `fstat` when it was opened, the
     * size and date the row is stamped with. The bytes read are not the file the stamp names (it was being written,
     * or a cache showed it short), so they are never its hash: no hash (`unreadable`). Kept, such a row would read
     * as «unchanged» on the next pass and the file would never be read whole.
     */
    private fun notWhole(hash: FileHash): FileHash {
        safeLog("file scan: the file was not read at its opened size")
        return hash.copy(sha256 = null, size = 0, hashIssue = UNREADABLE, known = false)
    }

    /**
     * The name rule; null if the engine could not run it. The whole name up to the engine's bound ([MAX_NAME_UNITS]);
     * a longer one keeps its tail, where the extensions are (final wave item 20), never half of a character.
     */
    @Suppress("TooGenericExceptionCaught") // Any failure leaves the rule unknown, never «no finding».
    private fun nameFlags(name: String): Int? {
        var cut = name.takeLast(MAX_NAME_UNITS)
        if (cut.length < name.length && cut.first().isLowSurrogate()) cut = cut.drop(1)
        return try {
            native.nativeNameFindings(cut)
        } catch (e: Exception) {
            safeLog("file scan: name rule failed", e)
            null
        } catch (e: LinkageError) {
            safeLog("file scan: name rule not linked", e)
            null
        }
    }

    // --- Step 2: the analysis ---

    override suspend fun analyze(
        file: OpenedFile,
        hash: FileHash,
    ): FileScanOutcome =
        withContext(Dispatchers.IO) {
            val size = file.identity?.size ?: hash.sha256?.let { hash.size }
            when {
                size == null || size <= structureCap -> {
                    compared(analyzed(file, hash))
                }

                // A private copy of a picked or shared file has no turn to wait for.
                file.temp != null || (hash.sha256 == null && hash.hashIssue != HASH_TOO_LARGE) -> {
                    compared(FileScanOutcome(hash, TOO_LARGE, null, emptyList(), null))
                }

                hash.sha256 == null -> {
                    FileScanOutcome(hash, null, null, emptyList(), null, waiting = "")
                }

                else -> {
                    firstLook(file, hash)
                }
            }
        }

    /**
     * A file over 256 MiB, already hashed, when it is first seen: only its first page, as short as it can be, and at
     * most [LOOK_BUDGET_MS]. Enough for one that ends there (a video, a format that is not opened):
     * that is its result. Any other waits for the rest ([FileScanOutcome.waiting]), from the
     * page after, or from the first if this one was not read.
     */
    private suspend fun firstLook(
        file: OpenedFile,
        hash: FileHash,
    ): FileScanOutcome {
        val page = page(file, hash, "", LOOK_PAGE_MS, LOOK_BUDGET_MS)
        val scan = page.scan
        val again = scan.analyzerFailure in LOOK_AGAIN || TIME_LIMIT in scan.analysis?.issues.orEmpty()
        return when {
            again -> compared(scan.copy(analysis = null, knownEntries = emptyList(), apkRisk = null, waiting = ""))
            scan.analysis == null -> compared(scan)
            else -> scan.copy(waiting = page.next)
        }
    }

    @Suppress("ReturnCount") // No context, or analysed.
    private suspend fun analyzed(
        file: OpenedFile,
        hash: FileHash,
    ): FileScanOutcome {
        val context = acquire() ?: return failed(hash, ENGINE_UNAVAILABLE)
        return try {
            analyzeWith(context, file, hash)
        } finally {
            release(context)
        }
    }

    override suspend fun page(
        file: OpenedFile,
        hash: FileHash,
        cursor: String,
        pageMs: Long,
        budgetMs: Long,
    ): FilePage =
        withContext(Dispatchers.IO) {
            val context = acquire() ?: return@withContext notAPage(hash, ENGINE_UNAVAILABLE)
            val page =
                try {
                    val start = System.currentTimeMillis()
                    val outcome = analyzer.analyzeFilePage(file.pfd, cursor, pageMs, budgetMs)
                    val said = pageWith(context, file, hash, cursor, outcome)
                    said.copy(scan = said.scan.copy(death = deathOf(outcome, start)))
                } finally {
                    release(context)
                }
            // «Not in the list» is an answer only of a file that is whole in one page.
            val whole = cursor.isEmpty() && page.next == null
            if (page.scan.analysis == null) page else page.copy(scan = compared(page.scan, whole))
        }

    private fun notAPage(
        hash: FileHash,
        issue: String,
    ) = FilePage(failed(hash, issue), null, changed = false)

    @Suppress("ReturnCount") // One early exit per page that says nothing.
    private fun pageWith(
        context: ScanContext,
        file: OpenedFile,
        hash: FileHash,
        cursor: String,
        outcome: AnalyzerOutcome,
    ): FilePage {
        val bytes = (outcome as? AnalyzerOutcome.Reply)?.bytes ?: return notAPage(hash, outcome.issue())
        val read =
            validated({ native.nativeParsePage(bytes, cursor) }, { FileReplyJson.readPage(it, cursor) }) { it.analysis }
        val page =
            when (read) {
                is Validated.Valid -> read.reply
                is Validated.Refused -> return notAPage(hash, read.issue)
            }
        if (page.changed) return FilePage(FileScanOutcome(hash, null, null, emptyList(), null), null, changed = true)
        return FilePage(scanned(context, file, hash, page.analysis.ofLarge()), page.next, changed = false)
    }

    /** A large photo, video, sound or font says so, and not only that its format is not opened. */
    private fun ParsedAnalysis.ofLarge(): ParsedAnalysis =
        if (format in FileReplyJson.MEDIA_FORMATS) {
            copy(issues = issues.map { if (it == HASH_ONLY_FORMAT) LARGE_MEDIA_HASH_ONLY else it })
        } else {
            this
        }

    /**
     * [scan] with what the stalkerware list says of its hashes; a read of 0 bytes has nothing to compare. [all]: the
     * analysis is the file's, not a part of it.
     */
    private suspend fun compared(
        scan: FileScanOutcome,
        all: Boolean = true,
    ): FileScanOutcome {
        val own = scan.hash.sha256?.takeIf { scan.hash.size > 0 }
        val entries = scan.analysis?.entries.orEmpty()
        val hashes = listOfNotNull(own) + entries.map { it.second }
        val answer = stalkerware?.match(hashes) ?: return scan
        val inside = answer.known.takeLast(entries.size)
        val listed = entries.filterIndexed { i, _ -> inside[i] }.map { it.first }
        val whole = all && own != null && StalkerwareFileAnswer.readWhole(scan)
        val said = StalkerwareFileAnswer(answer.listAt, own != null && answer.known.first(), listed, whole)
        return scan.copy(stalkerware = said)
    }

    override fun stalkerwareListAt(): Long? = stalkerware?.installedAt()

    override suspend fun stalkerwareMatch(sha256s: List<String>): StalkerwareMatcher.Answer? {
        val second = stalkerware ?: return null
        return second.match(sha256s)
    }

    override fun releaseStalkerware() {
        stalkerware?.release()
    }

    private suspend fun analyzeWith(
        context: ScanContext,
        file: OpenedFile,
        hash: FileHash,
    ): FileScanOutcome {
        val start = System.currentTimeMillis()
        val outcome = analyzer.analyzeFile(file.pfd, ANALYZE_BUDGET_MS)
        val bytes =
            (outcome as? AnalyzerOutcome.Reply)?.bytes
                ?: return failed(hash, outcome.issue()).copy(death = deathOf(outcome, start))
        val read = validated({ native.nativeParseAnalysis(bytes, REPLY_KIND) }, FileReplyJson::read) { it }
        return when (read) {
            is Validated.Valid -> scanned(context, file, hash, read.reply)
            is Validated.Refused -> failed(hash, read.issue)
        }
    }

    /** Who ended the analyzer of a call that began at [start]; null: it did not die. */
    private suspend fun deathOf(
        outcome: AnalyzerOutcome,
        start: Long,
    ): AnalyzerDeath? = if (outcome == AnalyzerOutcome.Died) deaths.since(start) else null

    /** Why an outcome that is not a reply gave no analysis. */
    private fun AnalyzerOutcome.issue(): String =
        when (this) {
            is AnalyzerOutcome.Reply -> INVALID_REPLY
            AnalyzerOutcome.Died -> ANALYZER_DIED
            AnalyzerOutcome.TimedOut -> ANALYZER_TIMEOUT
            AnalyzerOutcome.Unavailable -> ANALYZER_UNAVAILABLE
        }

    /** [parsed] with its entries matched and the risk of its APK. */
    private fun scanned(
        context: ScanContext,
        file: OpenedFile,
        hash: FileHash,
        parsed: ParsedAnalysis,
    ): FileScanOutcome {
        val (analysis, known) = matchEntries(context, parsed)
        val risk = analysis.apk?.let { RiskScorer.scoreApkFile(ApkFileFacts.of(it, file.displayName)) }
        return FileScanOutcome(hash, analysis, null, known, risk)
    }

    private sealed interface Validated<out T> {
        class Valid<T>(
            val reply: T,
        ) : Validated<T>

        class Refused(
            val issue: String,
        ) : Validated<Nothing>
    }

    /**
     * A reply validated by the engine ([parse]: `nativeParseAnalysis`, `nativeParsePage`), [read] strictly, and
     * checked against what only the app knows: every tracker id is one of its signatures. A reply that fails is
     * `invalid_reply`; an engine that failed (memory, I/O, a panic, not linked) is `engine_unavailable`, never a
     * judgement on the reply.
     */
    @Suppress("TooGenericExceptionCaught", "ReturnCount") // One early exit per refusal.
    private fun <T> validated(
        parse: () -> String,
        read: (String) -> T,
        analysisOf: (T) -> ParsedAnalysis,
    ): Validated<T> {
        val json =
            try {
                parse()
            } catch (e: KorinException) {
                safeLog("file scan: analyzer reply refused", e)
                return Validated.Refused(if (e.kind in ENGINE_KINDS) ENGINE_UNAVAILABLE else INVALID_REPLY)
            } catch (e: LinkageError) {
                safeLog("file scan: reply validator not linked", e)
                return Validated.Refused(ENGINE_UNAVAILABLE)
            }
        val reply =
            try {
                read(json)
            } catch (e: JsonException) {
                safeLog("file scan: validated reply unreadable", e)
                return Validated.Refused(INVALID_REPLY)
            }
        val known =
            try {
                trackerIds()
            } catch (e: Exception) {
                safeLog("file scan: tracker signatures unreadable, no reply can be checked", e)
                return Validated.Refused(INVALID_REPLY)
            }
        if (!known.containsAll(analysisOf(reply).apk?.trackers.orEmpty())) {
            safeLog("file scan: analyzer named a tracker the app does not know, reply refused")
            return Validated.Refused(INVALID_REPLY)
        }
        return Validated.Valid(reply)
    }

    /**
     * The entries whose hash is in the list, matched here on [context] (the analyzer never sees the list). Without a
     * list, or if the match fails, the entries are unmatched and the analysis says so (`no_hash_list`,
     * `engine_unavailable`): never «no entry is known».
     */
    @Suppress("TooGenericExceptionCaught", "ReturnCount") // Any failure leaves the entries unmatched, and says so.
    private fun matchEntries(
        context: ScanContext,
        analysis: ParsedAnalysis,
    ): Pair<ParsedAnalysis, List<String>> {
        if (analysis.entries.isEmpty()) return analysis to emptyList()
        if (!context.hashes) return analysis.withIssue(NO_HASH_LIST) to emptyList()
        return try {
            val hashes = analysis.entries.map { (_, hex) -> hexBytes(hex) }.toTypedArray()
            val found = native.nativeMatchHashes(context.handle, hashes)
            if (found.size != hashes.size) throw IOException("match result size")
            analysis to analysis.entries.filterIndexed { i, _ -> found[i] }.map { it.first }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file scan: entry hashes not matched", e)
            analysis.withIssue(ENGINE_UNAVAILABLE) to emptyList()
        } catch (e: LinkageError) {
            safeLog("file scan: entry hashes not matched", e)
            analysis.withIssue(ENGINE_UNAVAILABLE) to emptyList()
        }
    }

    @Suppress("TooGenericExceptionCaught", "ReturnCount") // Any failure: nothing is claimed.
    override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? =
        withContext(Dispatchers.IO) {
            if (sha256s.any { !SHA256_HEX.matches(it) }) return@withContext null
            if (sha256s.isEmpty()) return@withContext emptyList()
            val context = acquire() ?: return@withContext null
            try {
                if (!context.hashes) return@withContext null
                val found = native.nativeMatchHashes(context.handle, sha256s.map(::hexBytes).toTypedArray())
                if (found.size == sha256s.size) found.toList() else null
            } catch (e: Exception) {
                safeLog("file scan: stored hashes not matched", e)
                null
            } catch (e: LinkageError) {
                safeLog("file scan: stored hashes not matched", e)
                null
            } finally {
                release(context)
            }
        }

    private fun ParsedAnalysis.withIssue(issue: String): ParsedAnalysis =
        if (issue in issues) {
            this
        } else {
            copy(issues = issues + issue)
        }

    private fun failed(
        hash: FileHash,
        issue: String,
    ) = FileScanOutcome(hash, null, issue, emptyList(), null)

    // --- The scan context ---

    private class ScanContext(
        val handle: Long,
        val hashesPath: String?,
    ) {
        val hashes: Boolean get() = hashesPath != null
        var users = 0
        var retired = false
    }

    private val contextLock = Any()
    private var current: ScanContext? = null

    /**
     * The context for the current list, opened if needed (one at a time; a replaced one is closed once unused); null
     * if the engine cannot be used. Blocks while it opens (the list is loaded): called on [Dispatchers.IO] only.
     */
    @Suppress("TooGenericExceptionCaught", "ReturnCount") // Any failure: no context, the engine is unavailable.
    private fun acquire(): ScanContext? {
        val path =
            try {
                hashesPath()
            } catch (e: Exception) {
                safeLog("file scan: active lists unreadable", e)
                return null
            }
        synchronized(contextLock) {
            current?.let { held ->
                if (held.hashesPath == path) {
                    held.users++
                    return held
                }
                retireLocked(held)
            }
            val opened = openContext(path) ?: return null
            opened.users = 1
            current = opened
            return opened
        }
    }

    @Suppress("TooGenericExceptionCaught", "ReturnCount") // Any failure: no context, the engine is unavailable.
    private fun openContext(path: String?): ScanContext? =
        try {
            if (!native.isEngineAvailable()) {
                null
            } else if (!sha256SelfCheck(native)) {
                safeLog("file scan: engine SHA-256 self-check failed")
                null
            } else {
                val json = trackersJson()
                ScanContext(asking { native.nativeScanOpen(json, path) }, path)
            }
        } catch (e: Exception) {
            safeLog("file scan: scan context not opened", e)
            null
        } catch (e: LinkageError) {
            safeLog("file scan: engine not linked", e)
            null
        }

    private fun release(context: ScanContext) {
        synchronized(contextLock) {
            context.users--
            if (context.retired && context.users == 0) closeContext(context)
        }
    }

    private fun retireLocked(context: ScanContext) {
        context.retired = true
        if (current === context) current = null
        if (context.users == 0) closeContext(context)
    }

    /**
     * Closes the scan context (and frees its hash list) once no call uses it; the next call opens a new one. For the
     * queue when it goes idle.
     */
    override fun releaseContext() {
        synchronized(contextLock) { current?.let(::retireLocked) }
        releaseStalkerware()
        // The isolated analyzer goes too, unless a call (of the app queue, which shares it) is in progress.
        analyzer.releaseIfIdle()
    }

    @Suppress("TooGenericExceptionCaught") // Closing must never mask a result.
    private fun closeContext(context: ScanContext) {
        try {
            native.nativeScanClose(context.handle)
        } catch (e: Exception) {
            safeLog("file scan: closing scan context failed", e)
        } catch (e: LinkageError) {
            safeLog("file scan: closing scan context failed", e)
        }
    }

    companion object {
        /** `nativeHashFd`'s budget [N6]: 4 GiB on slow storage takes more than 60 s. */
        const val HASH_BUDGET_MS = 120_000L

        /** That of a file of any size. */
        const val LARGE_HASH_BUDGET_MS = 600_000L

        /** The isolated analysis's budget (the engine stops at 60 s itself; the client adds its margin). */
        const val ANALYZE_BUDGET_MS = 60_000L

        /** `FileLimits.max_structure_bytes`: larger files are only hashed. */
        const val STRUCTURE_CAP = 256L * 1024 * 1024

        /** The engine's display-name bound, in UTF-16 units (`nativeNameFindings`, engine lane item 20). */
        private const val MAX_NAME_UNITS = 4096
        private const val REPLY_KIND = "file"

        private const val UNREADABLE = "unreadable"
        private const val NO_HASH_LIST = "no_hash_list"
        private const val ENGINE_UNAVAILABLE = "engine_unavailable"
        private const val INVALID_REPLY = "invalid_reply"
        private const val ANALYZER_DIED = "analyzer_died"
        private const val ANALYZER_TIMEOUT = "analyzer_timeout"
        private const val ANALYZER_UNAVAILABLE = "analyzer_unavailable"

        /** Failures of the engine itself, not of the reply it was checking. */
        private val ENGINE_KINDS = setOf(KorinErrorKind.IO, KorinErrorKind.MEMORY, KorinErrorKind.INTERNAL)

        // The name rule is run (or not) by [hash], which sets [FileHash.nameRuleRan] last.
        private val ENGINE_FAILED = FileHash(false, null, 0, ENGINE_UNAVAILABLE, false, 0, nameRuleRan = false)

        private val SHA256_HEX = Regex("[0-9a-f]{64}")

        /** What the analyzer itself answers for a file over 256 MiB, without reading it. */
        private val TOO_LARGE =
            ParsedAnalysis("other", emptyList(), emptyList(), null, listOf(STRUCTURE_TOO_LARGE))

        private const val STRUCTURE_TOO_LARGE = "structure_too_large"

        /** A hash step that read nothing of a file of over 4 GiB. */
        private const val HASH_TOO_LARGE = "too_large"
        private const val TIME_LIMIT = "time_limit"

        /** The first look at a large file: a page that ends with its first entry, in 3 s. */
        private const val LOOK_PAGE_MS = 1L
        private const val LOOK_BUDGET_MS = 3_000L

        /** A first look that says nothing of the file: its turn will. */
        private val LOOK_AGAIN = setOf(ANALYZER_DIED, ANALYZER_TIMEOUT, ANALYZER_UNAVAILABLE)

        /** No hash, for [issue]; [hashesLoaded]: the context had its list (a failed read says nothing against it). */
        private fun noHash(
            issue: String,
            hashesLoaded: Boolean,
        ) = FileHash(hashesLoaded, null, 0, issue, false, 0, nameRuleRan = false)

        private const val HEX_RADIX = 16

        private fun hexBytes(hex: String): ByteArray =
            ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(HEX_RADIX).toByte() }
    }
}

/**
 * Strict reader of `nativeHashFd`'s JSON (docs/formats.md, «Interfaz JNI»): exact fields and types, and the engine's
 * invariants (no hash exactly when there is an issue; only a hash in a loaded list is known).
 */
private object HashJson {
    private val KEYS = setOf("hashes", "sha256", "size", "known", "issue")
    private val SHA256_HEX = Regex("[0-9a-f]{64}")

    @Suppress("ThrowsCount") // One refusal per field.
    fun parse(json: String): FileHash {
        val root = MiniJson.parse(json)
        ensure(root is Map<*, *> && root.keys == KEYS, "hash fields")
        root as Map<*, *>
        val hashes = root["hashes"] as? Boolean ?: throw JsonException("hashes")
        val sha = root["sha256"]
        ensure(sha == null || (sha is String && SHA256_HEX.matches(sha)), "sha256")
        val size = root["size"] as? Long ?: throw JsonException("size")
        ensure(size >= 0, "size")
        val known = root["known"] as? Boolean ?: throw JsonException("known")
        val issue = root["issue"]
        ensure(issue == null || (issue is String && issue in AnalyzerCodes.ISSUES), "issue")
        ensure((sha == null) == (issue != null), "sha256 and issue disagree")
        ensure(!known || (sha != null && hashes), "known without a hash")
        // The name rule is not part of this reply: [NativeFileScanEngine.hash] sets it.
        return FileHash(hashes, sha as String?, if (sha == null) 0 else size, issue as String?, known, 0, false)
    }

    private fun ensure(
        ok: Boolean,
        what: String,
    ) {
        if (!ok) throw JsonException(what)
    }
}
