// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentResolver
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.os.ParcelFileDescriptor.MODE_READ_ONLY
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import io.github.egt17baa.egtkorin.analyzer.Analyzer
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.apps.Risk
import io.github.egt17baa.egtkorin.apps.RiskScorer
import io.github.egt17baa.egtkorin.apps.sha256SelfCheck
import io.github.egt17baa.egtkorin.core.AnalyzerCodes
import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.lists.JsonException
import io.github.egt17baa.egtkorin.lists.MiniJson
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.UUID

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
)

/**
 * The file scan engine (spec Plan 5b §5.1): it opens a file read-only, hashes it and matches it with `hashes` in the
 * app's process, and has its structure analysed by the isolated analyzer. It never decides a verdict
 * ([FileVerdicts] does) and never throws for anything a file does: a failure is in the result. Every call suspends
 * off the main thread.
 */
interface FileScanEngine {
    /**
     * Opens [source] read-only. A picked document that cannot seek (a pipe) is copied to `cacheDir` first (at most
     * 256 MiB; past that it is opened again and only hashed). Throws [IOException] (or what the provider throws) if it
     * cannot be opened, or if a pipe ended before the size its provider declared. The caller closes the file.
     */
    suspend fun open(source: FileSource): OpenedFile

    /** Step 1 [B3]: hash, list match and name rule. Never calls the analyzer; the queue stores its row next. */
    suspend fun hash(file: OpenedFile): FileHash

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

    /** Lets the engine's scan context (and its hash list) go: the queue calls it when it goes idle. */
    fun releaseContext() = Unit
}

/** How files are opened and read: a seam, so that the engine is tested on the JVM, where `Os` has no `fstat`. */
internal interface FileOpening {
    fun openPath(file: File): ParcelFileDescriptor

    fun openUri(uri: Uri): ParcelFileDescriptor

    /** `fstat` of [pfd], with the quarantine's mtime formula; null if it cannot be read. */
    fun identity(pfd: ParcelFileDescriptor): FileIdentity?

    /** False when `lseek` fails (a pipe). */
    fun seekable(pfd: ParcelFileDescriptor): Boolean

    /** `OpenableColumns.SIZE`, null if the provider gives none. */
    fun declaredSize(uri: Uri): Long?

    /** `OpenableColumns.DISPLAY_NAME`, null if the provider gives none. */
    fun displayName(uri: Uri): String?

    /**
     * Waits at most [timeoutMs] for [pfd] to have data or reach its end (`poll`, `POLLIN`): true then, false if the
     * time ran out (or the wait was interrupted, `EINTR`). A read after true does not block. Any other failure of the
     * wait is an [IOException]: the caller never spins on an error that does not go away.
     */
    fun awaitReadable(
        pfd: ParcelFileDescriptor,
        timeoutMs: Int,
    ): Boolean

    /** `ParcelFileDescriptor.checkError`: throws [IOException] if the other end closed with an error or died. */
    fun checkError(pfd: ParcelFileDescriptor)
}

/** [FileOpening] on the device: `ParcelFileDescriptor`, the `ContentResolver` and `Os` (API 27+). */
internal class AndroidFileOpening(
    private val resolver: ContentResolver,
) : FileOpening {
    override fun openPath(file: File): ParcelFileDescriptor = ParcelFileDescriptor.open(file, MODE_READ_ONLY)

    override fun openUri(uri: Uri): ParcelFileDescriptor =
        resolver.openFileDescriptor(uri, "r") ?: throw FileNotFoundException("the provider gave no descriptor")

    override fun identity(pfd: ParcelFileDescriptor): FileIdentity? =
        try {
            val st = Os.fstat(pfd.fileDescriptor)
            // The quarantine's formula (QuarantineFs.identity): equal identities mean the same, unchanged file.
            val mtimeMs = st.st_mtim.tv_sec * MS_PER_S + st.st_mtim.tv_nsec / NS_PER_MS
            FileIdentity(st.st_dev, st.st_ino, st.st_size, mtimeMs)
        } catch (e: ErrnoException) {
            safeLog("file scan: fstat failed", e)
            null
        }

    override fun seekable(pfd: ParcelFileDescriptor): Boolean =
        try {
            Os.lseek(pfd.fileDescriptor, 0, OsConstants.SEEK_CUR)
            true
        } catch (_: ErrnoException) {
            false
        }

    override fun declaredSize(uri: Uri): Long? {
        val size = column(uri, OpenableColumns.SIZE) { cursor, i -> cursor.getLong(i) }
        return size?.takeIf { it >= 0 }
    }

    override fun displayName(uri: Uri): String? = column(uri, OpenableColumns.DISPLAY_NAME) { c, i -> c.getString(i) }

    override fun awaitReadable(
        pfd: ParcelFileDescriptor,
        timeoutMs: Int,
    ): Boolean =
        try {
            val poll =
                StructPollfd().apply {
                    fd = pfd.fileDescriptor
                    events = OsConstants.POLLIN.toShort()
                }
            Os.poll(arrayOf(poll), timeoutMs) > 0
        } catch (e: ErrnoException) {
            // EINTR: the caller waits again, within its deadline. Anything else would fail again at once.
            if (e.errno != OsConstants.EINTR) throw IOException("waiting for the provider failed", e)
            false
        }

    override fun checkError(pfd: ParcelFileDescriptor) = pfd.checkError()

    @Suppress("TooGenericExceptionCaught") // A provider may throw anything: the column is then unknown.
    private fun <T> column(
        uri: Uri,
        name: String,
        read: (android.database.Cursor, Int) -> T?,
    ): T? =
        try {
            resolver.query(uri, arrayOf(name), null, null, null)?.use { cursor ->
                val i = cursor.getColumnIndex(name)
                if (i >= 0 && cursor.moveToFirst() && !cursor.isNull(i)) read(cursor, i) else null
            }
        } catch (e: Exception) {
            safeLog("file scan: the provider did not say $name", e)
            null
        }

    private companion object {
        const val MS_PER_S = 1_000L
        const val NS_PER_MS = 1_000_000L
    }
}

/**
 * [FileScanEngine] over the Rust engine and the isolated [analyzer] (Plan 5b Task 14).
 *
 * - **Its own scan context** [S6]: opened after [sha256SelfCheck] with `nativeScanOpen(trackersJson(), hashesPath())`,
 *   the list being **optional** (unlike `apps.NativeScanEngine`): without one the file is hashed, `known` is false,
 *   the scan is partial (`no_hash_list`) and the analysis runs all the same. The context is kept while the list path
 *   stays the same and closed once a new list replaces it and no call uses it, or by [releaseContext].
 * - [hash]: `nativeHashFd` with a budget of 120 s [N6] and the name rule (`nativeNameFindings`) on the display name.
 * - [analyze]: every file of at most 256 MiB goes to `analyzer.analyzeFile(pfd, 60 s)` [S7], whatever it looks like:
 *   the app reads no structure outside the isolated process. The reply is validated by `nativeParseAnalysis(…,
 *   "file")` and read strictly; a tracker id the app's signatures do not have is `invalid_reply`; the entries' hashes
 *   are matched with `nativeMatchHashes` on the same context (not without a list). Over 256 MiB, or a pipe that went
 *   past the copy, the analyzer is not called: `structure_too_large`, as the analyzer itself would answer.
 */
@Suppress("TooManyFunctions", "LongParameterList") // The steps, each named; the plan's collaborators and two seams.
class NativeFileScanEngine internal constructor(
    private val native: KorinNativeApi,
    private val trackersJson: () -> String,
    private val hashesPath: () -> String?,
    private val analyzer: Analyzer,
    private val cacheDir: File,
    private val trackerIds: () -> Set<String>,
    private val opening: FileOpening,
    private val structureCap: Long,
    private val copyBudgetMs: Long = COPY_BUDGET_MS,
) : FileScanEngine {
    @Suppress("LongParameterList") // The engine's collaborators, as the plan declares them.
    constructor(
        native: KorinNativeApi,
        trackersJson: () -> String,
        hashesPath: () -> String?,
        analyzer: Analyzer,
        resolver: ContentResolver,
        cacheDir: File,
        trackerIds: () -> Set<String>,
    ) : this(
        native,
        trackersJson,
        hashesPath,
        analyzer,
        cacheDir,
        trackerIds,
        AndroidFileOpening(resolver),
        STRUCTURE_CAP,
    )

    // --- Opening ---

    override suspend fun open(source: FileSource): OpenedFile =
        withContext(Dispatchers.IO) {
            when (source) {
                is FileSource.Path -> {
                    val pfd = opening.openPath(source.file)
                    OpenedFile(pfd, identityOf(pfd), source.file.name, null)
                }

                is FileSource.Picked -> {
                    openPicked(source.uri)
                }
            }
        }

    @Suppress("TooGenericExceptionCaught") // The descriptor is closed on any failure, which goes on to the caller.
    private suspend fun openPicked(uri: Uri): OpenedFile {
        val name = opening.displayName(uri) ?: uri.lastPathSegment.orEmpty()
        val declared = opening.declaredSize(uri)
        val pfd = opening.openUri(uri)
        val seekable =
            try {
                opening.seekable(pfd)
            } catch (e: Throwable) {
                pfd.closeQuietly()
                throw e
            }
        return when {
            seekable -> {
                OpenedFile(pfd, identityOf(pfd), name, null, declaredSize = declared)
            }

            // Declared past the cap: no copy can hold it, hash the pipe as it is.
            declared != null && declared > structureCap -> {
                OpenedFile(pfd, null, name, null, streamOnly = true, declaredSize = declared)
            }

            else -> {
                copyPipe(uri, pfd, name, declared)
            }
        }
    }

    /**
     * Copies the pipe [pipe] to `cacheDir/scan-<uuid>.tmp`, at most [structureCap] bytes, and opens the copy
     * read-only. If the pipe goes on past the cap, the copy is dropped and [uri] is opened again, to be hashed in order
     * and never analysed. A pipe that ends before its declared size is refused: a partial copy is never taken for the
     * file. The copy is deleted on every failure (cancellation included); on success, by [OpenedFile.close].
     */
    @Suppress("TooGenericExceptionCaught", "ThrowsCount") // Any failure deletes the copy, then goes on to the caller.
    private suspend fun copyPipe(
        uri: Uri,
        pipe: ParcelFileDescriptor,
        name: String,
        declared: Long?,
    ): OpenedFile {
        val temp =
            try {
                newTemp()
            } catch (e: Throwable) {
                pipe.closeQuietly()
                throw e
            }
        try {
            val copied =
                ParcelFileDescriptor.AutoCloseInputStream(pipe).use { input ->
                    FileOutputStream(temp).use { output -> copyBounded(pipe, input, output) }
                }
            if (copied > structureCap) {
                temp.delete()
                val again = opening.openUri(uri)
                return OpenedFile(again, null, name, null, streamOnly = true, declaredSize = declared)
            }
            if (declared != null && copied != declared) {
                throw IOException("the provider gave $copied bytes of the $declared it declared")
            }
            return OpenedFile(opening.openPath(temp), null, name, temp, declaredSize = declared)
        } catch (e: Throwable) {
            temp.delete()
            pipe.closeQuietly()
            throw e
        }
    }

    /**
     * Copies up to [structureCap] + 1 bytes of [pipe]: one more than the cap says the source goes on. Every read waits
     * first for data in short slices, so a cancellation stops the copy; a provider that sends nothing for
     * [copyBudgetMs] (an inactivity deadline, restarted by every read that brings data) ends it with an [IOException],
     * never a hang, while a slow provider that keeps sending is copied whole. At the end, a provider that died or
     * closed with an error (`checkError`) is an [IOException]: a cut copy is never taken for the file.
     */
    private suspend fun copyBounded(
        pipe: ParcelFileDescriptor,
        input: InputStream,
        output: OutputStream,
    ): Long {
        val buffer = ByteArray(COPY_BUFFER)
        var total = 0L
        while (total <= structureCap) {
            awaitData(pipe, System.nanoTime() + copyBudgetMs * NS_PER_MS)
            val want = minOf(buffer.size.toLong(), structureCap + 1 - total).toInt()
            val n = input.read(buffer, 0, want)
            if (n < 0) {
                opening.checkError(pipe)
                break
            }
            output.write(buffer, 0, n)
            total += n
        }
        return total
    }

    /** Waits for [pipe] to have data or end, checking cancellation between slices, until [deadline] (nanoTime). */
    private suspend fun awaitData(
        pipe: ParcelFileDescriptor,
        deadline: Long,
    ) {
        while (true) {
            currentCoroutineContext().ensureActive()
            val left = (deadline - System.nanoTime()) / NS_PER_MS
            if (left <= 0) throw IOException("the provider sent nothing for ${copyBudgetMs / MS_PER_S} s")
            if (opening.awaitReadable(pipe, minOf(left, WAIT_SLICE_MS).toInt())) return
        }
    }

    private val tempLock = Any()
    private var tempsPurged = false

    /**
     * A new temp file in `cacheDir`. The first one first deletes the `scan-*.tmp` a dead process left behind (a copy
     * may be 256 MiB); under the lock, so no copy of this process is ever among them.
     */
    private fun newTemp(): File =
        synchronized(tempLock) {
            if (!tempsPurged) {
                tempsPurged = true
                cacheDir
                    .listFiles { f -> f.name.startsWith(TEMP_PREFIX) && f.name.endsWith(TEMP_SUFFIX) }
                    .orEmpty()
                    .forEach { it.delete() }
            }
            if (!cacheDir.isDirectory && !cacheDir.mkdirs()) throw IOException("no cache folder")
            File(cacheDir, TEMP_PREFIX + UUID.randomUUID() + TEMP_SUFFIX).also {
                if (!it.createNewFile()) throw IOException("temp file exists")
            }
        }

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
        withContext(Dispatchers.IO) {
            val context = acquire()
            val hashed =
                if (context == null) {
                    ENGINE_FAILED
                } else {
                    try {
                        hashWith(context, file)
                    } finally {
                        release(context)
                    }
                }
            val flags = nameFlags(file.displayName)
            // The name rule could not run: kept apart from the hash's own reason, and never «no name finding».
            if (flags != null) {
                hashed.copy(nameFlags = flags, nameRuleRan = true)
            } else {
                hashed.copy(nameFlags = 0, nameRuleRan = false)
            }
        }

    @Suppress("TooGenericExceptionCaught", "ReturnCount") // Any failure: no hash, with its reason.
    private fun hashWith(
        context: ScanContext,
        file: OpenedFile,
    ): FileHash {
        val hash =
            try {
                HashJson.parse(native.nativeHashFd(context.handle, file.pfd.fd, HASH_BUDGET_MS))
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
            file.streamOnly && hash.sha256 != null -> streamChecked(file, hash)
            hash.sha256 != null && file.identity != null && hash.size != file.identity.size -> notWhole(hash)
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
     * The hash of a pipe read in order, kept only if it is the whole file: its provider did not die or close with an
     * error (`checkError`, review of Task 14, O-2) and it gave the size it declared (review of Task 11, m2). Else no
     * hash (`unreadable`): what was read is never stored as the file's hash.
     */
    private fun streamChecked(
        file: OpenedFile,
        hash: FileHash,
    ): FileHash {
        val shortOfDeclared = file.declaredSize?.let { hash.size != it } ?: false
        if (shortOfDeclared) safeLog("file scan: the pipe ended before its declared size")
        return if (shortOfDeclared || !providerSound(file)) {
            hash.copy(sha256 = null, size = 0, hashIssue = UNREADABLE, known = false)
        } else {
            hash
        }
    }

    /** `checkError` of a pipe the hash read to its end: false if its provider died or closed with an error. */
    @Suppress("TooGenericExceptionCaught") // Any failure of the check: the provider is not known to be sound.
    private fun providerSound(file: OpenedFile): Boolean =
        try {
            opening.checkError(file.pfd)
            true
        } catch (e: Exception) {
            safeLog("file scan: the pipe's provider failed while it was hashed", e)
            false
        }

    /** The name rule; null if the engine could not run it. The rule reads only the first 255 bytes of the name. */
    @Suppress("TooGenericExceptionCaught") // Any failure leaves the rule unknown, never «no finding».
    private fun nameFlags(name: String): Int? {
        var cut = name.take(MAX_NAME_UNITS)
        if (cut.length < name.length && cut.last().isHighSurrogate()) cut = cut.dropLast(1)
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
            if (file.streamOnly || (size != null && size > structureCap)) {
                return@withContext FileScanOutcome(hash, TOO_LARGE, null, emptyList(), null)
            }
            val context = acquire() ?: return@withContext failed(hash, ENGINE_UNAVAILABLE)
            try {
                analyzeWith(context, file, hash)
            } finally {
                release(context)
            }
        }

    @Suppress("ReturnCount") // One early exit per analyzer outcome that is not a valid reply.
    private suspend fun analyzeWith(
        context: ScanContext,
        file: OpenedFile,
        hash: FileHash,
    ): FileScanOutcome {
        val bytes =
            when (val outcome = analyzer.analyzeFile(file.pfd, ANALYZE_BUDGET_MS)) {
                is AnalyzerOutcome.Reply -> outcome.bytes
                AnalyzerOutcome.Died -> return failed(hash, ANALYZER_DIED)
                AnalyzerOutcome.TimedOut -> return failed(hash, ANALYZER_TIMEOUT)
                AnalyzerOutcome.Unavailable -> return failed(hash, ANALYZER_UNAVAILABLE)
            }
        val parsed =
            when (val read = validate(bytes)) {
                is Validated.Valid -> read.analysis
                is Validated.Refused -> return failed(hash, read.issue)
            }
        val (analysis, known) = matchEntries(context, parsed)
        val risk = analysis.apk?.let { RiskScorer.scoreApkFile(ApkFileFacts.of(it, file.displayName)) }
        return FileScanOutcome(hash, analysis, null, known, risk)
    }

    private sealed interface Validated {
        class Valid(
            val analysis: ParsedAnalysis,
        ) : Validated

        class Refused(
            val issue: String,
        ) : Validated
    }

    /**
     * [bytes] validated by the engine (`nativeParseAnalysis`), read strictly, and checked against what only the app
     * knows: every tracker id is one of its signatures. A reply that fails is `invalid_reply`; an engine that failed
     * (memory, I/O, a panic, not linked) is `engine_unavailable`, never a judgement on the reply.
     */
    @Suppress("TooGenericExceptionCaught", "ReturnCount") // One early exit per refusal.
    private fun validate(bytes: ByteArray): Validated {
        val json =
            try {
                native.nativeParseAnalysis(bytes, REPLY_KIND)
            } catch (e: KorinException) {
                safeLog("file scan: analyzer reply refused", e)
                return Validated.Refused(if (e.kind in ENGINE_KINDS) ENGINE_UNAVAILABLE else INVALID_REPLY)
            } catch (e: LinkageError) {
                safeLog("file scan: reply validator not linked", e)
                return Validated.Refused(ENGINE_UNAVAILABLE)
            }
        val analysis =
            try {
                FileReplyJson.read(json)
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
        if (!known.containsAll(analysis.apk?.trackers.orEmpty())) {
            safeLog("file scan: analyzer named a tracker the app does not know, reply refused")
            return Validated.Refused(INVALID_REPLY)
        }
        return Validated.Valid(analysis)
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
                ScanContext(native.nativeScanOpen(trackersJson(), path), path)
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

        /** The isolated analysis's budget (the engine stops at 60 s itself; the client adds its margin). */
        const val ANALYZE_BUDGET_MS = 60_000L

        /** The most a pipe's copy may take, as `nativeHashFd` on a pipe [N6]: a stalled provider never hangs. */
        const val COPY_BUDGET_MS = 120_000L

        /** `FileLimits.max_structure_bytes`: larger files are only hashed; also the most a pipe is copied. */
        const val STRUCTURE_CAP = 256L * 1024 * 1024

        private const val COPY_BUFFER = 64 * 1024
        private const val WAIT_SLICE_MS = 250L
        private const val NS_PER_MS = 1_000_000L
        private const val MS_PER_S = 1_000L
        private const val MAX_NAME_UNITS = 1024
        private const val TEMP_PREFIX = "scan-"
        private const val TEMP_SUFFIX = ".tmp"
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

        /** No hash, for [issue]; [hashesLoaded]: the context had its list (a failed read says nothing against it). */
        private fun noHash(
            issue: String,
            hashesLoaded: Boolean,
        ) = FileHash(hashesLoaded, null, 0, issue, false, 0, nameRuleRan = false)

        private const val HEX_RADIX = 16

        private fun hexBytes(hex: String): ByteArray =
            ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(HEX_RADIX).toByte() }

        private fun ParcelFileDescriptor.closeQuietly() {
            try {
                close()
            } catch (e: IOException) {
                safeLog("file scan: descriptor not closed", e)
            }
        }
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
