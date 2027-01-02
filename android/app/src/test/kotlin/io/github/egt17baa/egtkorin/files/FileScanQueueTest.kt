// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.NotificationManager
import android.content.Context
import android.os.ParcelFileDescriptor
import io.github.egt17baa.egtkorin.analyzer.AnalyzerDeath
import io.github.egt17baa.egtkorin.apps.AlertSweeper
import io.github.egt17baa.egtkorin.apps.AppAlerts
import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.apps.Risk
import io.github.egt17baa.egtkorin.apps.RiskLevel
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.data.RestoredFileEntity
import io.github.egt17baa.egtkorin.lists.ListWithdrawals
import io.github.egt17baa.egtkorin.lists.without
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File
import java.io.FileNotFoundException
import java.nio.file.Files
import java.security.MessageDigest
import java.util.Collections
import kotlin.coroutines.cancellation.CancellationException

/**
 * The file scan queue (Plan 5b Task 16) over real files in a temporary folder, a double of the file scan engine (its
 * hash is the real SHA-256 of what the descriptor reads; its analysis is scripted per file name), the real
 * [Quarantine] over [FakeQuarantineFs], and in-memory tables.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
@Suppress("LargeClass") // One test per rule of the queue (spec Plan 5b §5.1, §5.2, §5.5, §5.6), with their doubles.
class FileScanQueueTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @get:Rule
    val names = FakeByteNames()

    /** No test of the queue may hang the suite. */
    @get:Rule
    val timeout: Timeout = Timeout.seconds(60)

    private lateinit var shared: File
    private lateinit var privateDir: File
    private lateinit var cutter: Cutter
    private lateinit var fs: FakeQuarantineFs
    private lateinit var qdao: FakeQuarantineDao
    private lateinit var restored: FakeRestoredFileDao
    private lateinit var results: FakeFileScanDao
    private lateinit var engine: FakeEngine

    /** The entry hashes of containers (route S); null: rows only, as before version 6. */
    private var fileRows: FakeFileRows? = null

    /** The paths a committed restore asked the queue to read. */
    private val restoreOffers = Collections.synchronizedList(mutableListOf<String>())

    /** What a committed restore's offer does besides being recorded (a test may drain it at once: review m-A). */
    private var onRestoredHook: (String) -> Unit = {}
    private val settings = MutableStateFlow(Settings(filesEnabled = true))

    /** Set: the settings cannot be read (their flow throws). */
    private var settingsThrow = false
    private var granted = true
    private var listAt: Long? = LIST_AT
    private val withdrawals = ListWithdrawals()
    private var version = 7

    /** Set: the analyzer's version cannot be read (the queue's source throws). */
    private var versionThrows = false
    private var now = NOW
    private var charging = false

    /** The wall clock of the racy window: an hour ahead of real time, so a file written by a test is not racy. */
    private var wall = System.currentTimeMillis() + HOUR_MS

    /** Whether the test's storage counts as an emulated volume (primary shared storage). */
    private var emulatedVolume = true

    /** Off an emulated volume, as far as Android can say: it does not know which one it is. */
    private var unknownVolume = false
    private val published =
        Collections.synchronizedList(mutableListOf<Pair<FileScanResultEntity?, QuarantineEntity?>>())
    private var publishAnswer = Published.POSTED
    private var nextId = 0

    /** Set: the quarantine's id source throws, outside the move's own settling (review F-M3). */
    private var idsThrow = false

    @Before
    fun setUp() {
        shared = tmp.newFolder("storage")
        privateDir = File(shared, "Android/media/io.github.egt17baa.egtkorin").apply { mkdirs() }
        cutter = Cutter()
        fs = FakeQuarantineFs(cutter)
        qdao = FakeQuarantineDao(cutter)
        restored = FakeRestoredFileDao(cutter)
        results = FakeFileScanDao(cutter)
        engine = FakeEngine()
    }

    @After
    fun closeAll() = engine.closeAll()

    // --- Doubles ---

    private inner class FakeEngine : FileScanEngine {
        val known = mutableSetOf<String>()
        var hashesLoaded = true
        var nameRuleRan = true
        val nameFlags = mutableMapOf<String, Int>()
        val opens = Collections.synchronizedList(mutableListOf<String>())
        val hashes = Collections.synchronizedList(mutableListOf<String>())
        val analyses = Collections.synchronizedList(mutableListOf<String>())
        var releases = 0

        /** How many more calls of [knownHashes] fail (null: nothing can be said). */
        var knownFailures = 0

        /** A call of [knownHashes] asking for one of these fails (null), whatever [knownFailures] says. */
        val knownFailsOn = mutableSetOf<String>()

        /** How many hashes each call of [knownHashes] asked for, in order. */
        val knownAsked = Collections.synchronizedList(mutableListOf<Int>())

        /** Per file name, in order: what each analysis of it answers (the last one repeats). */
        val script = mutableMapOf<String, MutableList<Answer>>()

        /** File names whose hash step reads them short: no hash, `unreadable` (a cache that served less). */
        val shortHash = mutableSetOf<String>()

        /** Runs inside [hash] after the hash was compared with the list, by file name (a list that comes meanwhile). */
        val duringHash = mutableMapOf<String, () -> Unit>()

        /** Runs inside [analyze] before it answers, by file name (to change a file, or to wait). */
        val during = mutableMapOf<String, suspend () -> Unit>()
        private val pathOf = mutableMapOf<ParcelFileDescriptor, File>()
        private val open = mutableListOf<OpenedFile>()

        override suspend fun open(source: FileSource.Path): OpenedFile {
            val f = names.behind(source.file.path) ?: source.file
            opens += source.file.path
            if (!f.isFile || f.name in refused) throw FileNotFoundException("${f.path}: EACCES")
            val pfd = ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY)
            pathOf[pfd] = f
            return OpenedFile(pfd, FakeQuarantineFs.identityOf(f), f.name, null).also { open += it }
        }

        /** Names of files that exist but whose open is refused (the same exception as «gone»). */
        val refused = mutableSetOf<String>()

        /** What the re-`fstat` after the read reports instead of the file's real identity, if set. */
        var identityAfter: ((File) -> FileIdentity?)? = null

        /** The re-`fstat` after the read cannot be read. */
        var noIdentityAfter = false

        override fun identity(file: OpenedFile): FileIdentity? {
            val f = pathOf.getValue(file.pfd)
            if (noIdentityAfter) return null
            return identityAfter?.invoke(f) ?: FakeQuarantineFs.identityOf(f)
        }

        override suspend fun hash(file: OpenedFile): FileHash {
            val f = pathOf.getValue(file.pfd)
            hashes += f.path
            if (file.displayName in shortHash) {
                duringHash[file.displayName]?.invoke()
                return FileHash(hashesLoaded, null, 0, "unreadable", false, 0, nameRuleRan)
            }
            val hex = sha(f.readBytes())
            return FileHash(
                hashesLoaded = hashesLoaded,
                sha256 = hex,
                size = f.length(),
                hashIssue = null,
                known = hashesLoaded && hex in known,
                nameFlags = if (nameRuleRan) nameFlags[file.displayName] ?: 0 else 0,
                nameRuleRan = nameRuleRan,
            ).also { duringHash[file.displayName]?.invoke() }
        }

        /** The files whose hash was given without reading them. */
        val kept = Collections.synchronizedList(mutableListOf<String>())

        /** Set: [hashKept] says nothing. */
        var keepsNone = false

        override suspend fun hashKept(
            file: OpenedFile,
            sha256: String,
            size: Long,
        ): FileHash? {
            if (keepsNone || !hashesLoaded) return null
            kept += pathOf.getValue(file.pfd).path
            return FileHash(true, sha256, size, null, sha256 in known, nameFlags[file.displayName] ?: 0, nameRuleRan)
        }

        override suspend fun analyze(
            file: OpenedFile,
            hash: FileHash,
        ): FileScanOutcome {
            analyses += file.displayName
            during[file.displayName]?.invoke()
            val answers = script[file.displayName]
            val answer =
                when {
                    answers == null -> Answer.Clean
                    answers.size > 1 -> answers.removeAt(0)
                    else -> answers[0]
                }
            return when (answer) {
                Answer.Clean -> FileScanOutcome(hash, analysis(), null, emptyList(), null)
                Answer.Risky -> FileScanOutcome(hash, analysis(listOf(EMBEDDED)), null, emptyList(), null)
                Answer.Container -> container(hash, analysis(entries = 2))
                Answer.RiskyContainer -> container(hash, analysis(listOf(EMBEDDED), entries = 2))
                is Answer.ContainerOf -> container(hash, analysis(entries = answer.entries, issues = answer.issues))
                Answer.PartlyUnreadable -> FileScanOutcome(hash, partlyUnreadable(), null, emptyList(), null)
                is Answer.Finds -> FileScanOutcome(hash, analysis(answer.found()), null, emptyList(), null)
                is Answer.Fails -> FileScanOutcome(hash, null, answer.issue, emptyList(), null, death = answer.death)
                is Answer.Apk -> FileScanOutcome(hash, apkAnalysis(answer.trackers), null, emptyList(), answer.risk)
            }
        }

        /** A container's outcome: its entries matched with the list here, as the real engine does. */
        private fun container(
            hash: FileHash,
            analysis: ParsedAnalysis,
        ): FileScanOutcome {
            val knownEntries =
                if (hashesLoaded) analysis.entries.filter { it.second in known }.map { it.first } else emptyList()
            return FileScanOutcome(hash, analysis, null, knownEntries, null)
        }

        override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? {
            knownAsked += sha256s.size
            val fails = knownFailures > 0
            if (fails) knownFailures--
            if (sha256s.any { it in knownFailsOn }) return null
            return if (fails || !hashesLoaded) null else sha256s.map { it in known }
        }

        override fun releaseContext() {
            releases++
        }

        fun closeAll() = open.forEach { it.close() }
    }

    private sealed interface Answer {
        data object Clean : Answer

        data object Risky : Answer

        data object Container : Answer

        /** A container with a rule finding (an embedded executable) and two entries. */
        data object RiskyContainer : Answer

        /** A container of [entries] entries (`%064x` of 1..n), with [issues] (none: a complete analysis). */
        data class ContainerOf(
            val entries: Int,
            val issues: List<String> = emptyList(),
        ) : Answer

        /** A container hashed whole with an entry the analyzer cannot read (encrypted, unsupported). */
        data object PartlyUnreadable : Answer

        /** A risk for these codes, and none else. */
        data class Finds(
            val codes: List<String>,
        ) : Answer {
            fun found() = codes.map { FileFinding(it, null) }
        }

        data class Fails(
            val issue: String,
            val death: AnalyzerDeath? = null,
        ) : Answer

        /** A top-level APK, its trackers and its risk as `RiskScorer.scoreApkFile` gives it. */
        data class Apk(
            val risk: Risk,
            val trackers: List<String>,
        ) : Answer
    }

    private fun analysis(
        findings: List<FileFinding> = emptyList(),
        entries: Int = 0,
        unreadable: Boolean = false,
        issues: List<String> = emptyList(),
    ) = ParsedAnalysis(
        format = if (entries > 0) "zip" else "other",
        findings = findings,
        entries = (1..entries).map { "e$it" to entryHash(it) },
        apk = null,
        issues = if (unreadable) listOf("unreadable") else issues,
    )

    /** The hash of a scripted container's entry [i]. */
    private fun entryHash(i: Int): String = "%064x".format(i)

    private fun partlyUnreadable() = analysis(entries = 2, unreadable = true)

    private fun apkAnalysis(trackers: List<String>) =
        ParsedAnalysis(
            format = "apk",
            findings = emptyList(),
            entries = emptyList(),
            apk =
                ParsedApk("x.y", listOf("android.permission.SYSTEM_ALERT_WINDOW"), false, false, false, true, trackers),
            issues = emptyList(),
        )

    private val settingsRepo =
        object : SettingsRepository {
            override val settings: Flow<Settings> =
                flow {
                    check(!settingsThrow) { "settings unreadable" }
                    emitAll(this@FileScanQueueTest.settings)
                }

            override suspend fun update(transform: (Settings) -> Settings) {
                this@FileScanQueueTest.settings.value = transform(this@FileScanQueueTest.settings.value)
            }
        }

    private fun quarantine() =
        Quarantine(
            dir = File(tmp.root, "nobackup/quarantine"),
            dao = qdao,
            restored = restored,
            fs = fs,
            results = results,
            sharedRoots = { listOf(shared) },
            access = StorageAccess { true },
            notices = QuarantineNotices(File(tmp.root, "nobackup/notices")) {},
            saveAsUnsettled = { false },
            clock = { NOW },
            ids = {
                check(!idsThrow) { "unexpected" }
                "id${++nextId}"
            },
            restoredSuffix = { "restaurado" },
            onRestored = {
                restoreOffers += it
                onRestoredHook(it)
            },
        )

    private fun queue(
        dispatcher: CoroutineDispatcher = Dispatchers.IO,
        alerts: FileAlertSink =
            FileAlertSink { row, q ->
                published += row to q
                publishAnswer
            },
        sweeper: AlertSweeper? = null,
        quarantine: Quarantine = quarantine(),
    ) = FileScanQueue(
        engine = engine,
        results = results,
        rows = fileRows ?: FileRows.rowsOnly(results),
        quarantine = quarantine,
        restored = restored,
        alerts = alerts,
        settings = settingsRepo,
        access = StorageAccess { granted },
        hashesListAt = { listAt },
        analyzerVersion = {
            check(!versionThrows) { "no version" }
            version
        },
        clock = { now },
        charging = { charging },
        dispatcher = dispatcher,
        privateDirs = { listOf(privateDir) },
        sweeper = sweeper,
        emulated = { emulatedVolume },
        numbered = { !emulatedVolume && !unknownVolume },
        wallMs = { wall },
        roots = { listOf(shared) },
        stamp = { stampOf(it) },
        mayLook = { it !in beingWritten },
        withdrawals = withdrawals,
    )

    /** The paths that the gate does not let anybody look at now. */
    private val beingWritten = mutableSetOf<String>()

    /** What a file's `stat` says (null: it cannot be read). */
    private var stampOf: (File) -> FileIdentity? = FakeQuarantineFs::identityOf

    private fun file(
        rel: String,
        content: String = "content of $rel",
    ): File = File(shared, rel).apply { parentFile!!.mkdirs() }.also { it.writeText(content) }

    private fun sha(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun sha(f: File) = sha(f.readBytes())

    private fun scan(
        vararg files: File,
        q: FileScanQueue = queue(),
    ): PassResult = runBlocking { q.scanPaths(files.map { it.path }, ScanCause.WATCH) }

    private fun row(f: File) = results.rows.value[f.path]

    private fun quarantined(): Collection<QuarantineEntity> = qdao.rows.value.values

    private fun knownMalware(rel: String): File = file(rel, "MALWARE $rel").also { engine.known += sha(it) }

    // --- Only the analysis is done again when only the analyzer changed ---

    @Test
    fun a_new_analyzer_analyses_an_unchanged_file_again_without_hashing_it() {
        val f = file("Download/a.pdf")
        scan(f)
        assertEquals(1, engine.hashes.size)
        version = 8
        engine.script[f.name] = mutableListOf(Answer.Risky)
        scan(f)
        assertEquals("read whole again", 1, engine.hashes.size)
        assertEquals(listOf(f.path), engine.kept)
        assertEquals("the new analyzer saw it", 2, engine.analyses.size)
        assertEquals(FileVerdict.RISK, row(f)?.verdict)
        assertEquals(8, row(f)?.analyzerVersion)
        assertEquals(sha(f), row(f)?.sha256)
        scan(f)
        assertEquals("unchanged from then on", 2, engine.analyses.size)
    }

    /** Its content is known only while nothing else is in doubt: otherwise the file is read. */
    @Test
    fun a_file_whose_content_is_in_doubt_is_hashed_again_by_a_new_analyzer() {
        val doubts =
            mapOf<String, (File) -> Unit>(
                "written" to { it.writeText("another content") },
                "off an emulated volume" to { emulatedVolume = false },
                "not skippable" to { f ->
                    runBlocking { results.upsert(row(f)!!.copy(skippable = false)) }
                },
                "no hash" to { f ->
                    runBlocking { results.upsert(row(f)!!.copy(sha256 = null)) }
                },
                "the engine does not say" to { engine.keepsNone = true },
            )
        for ((what, doubt) in doubts) {
            emulatedVolume = true
            engine.keepsNone = false
            version = 7
            val f = file("Download/$what.pdf")
            scan(f)
            doubt(f)
            version = 8
            val before = engine.hashes.size
            scan(f)
            assertEquals(what, before + 1, engine.hashes.size)
            assertEquals(what, sha(f), row(f)?.sha256)
        }
    }

    /** The list that a hash was not compared with yet says it all the same: a match is moved. */
    @Test
    fun a_kept_hash_that_the_list_knows_is_a_match() {
        val f = file("Download/a.apk")
        scan(f)
        engine.known += sha(f)
        version = 8
        scan(f)
        assertEquals(1, quarantined().size)
        assertFalse(f.exists())
    }

    // --- A name that is not text ---

    /** Read and analysed by its bytes, and never moved: the quarantine could not put it back. */
    @Test
    fun a_file_whose_name_is_not_text_is_analysed_and_stays_where_it_is() {
        val content = file("../elsewhere/bad.apk")
        val f = names.file(shared, "ff2e61706b", content)
        scan(f)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
        assertEquals(FileStatus.COMPLETE, row(f)?.status)
        assertEquals(sha(content), row(f)?.sha256)

        // Known: said, and not moved; nor if the person asks for it.
        engine.known += sha(content)
        runBlocking { results.delete(listOf(f.path)) }
        scan(f)
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        assertEquals(MoveFailure.OTHER, row(f)?.moveFailure)
        assertEquals("the quarantine was not asked", 0, nextId)
        assertEquals(1, published.size)
        val asked = runBlocking { queue().moveByUser(f.path, sha(content)) }
        assertEquals(MoveResult.NotMoved(MoveFailure.OTHER), asked)
        assertTrue(content.exists())
        assertTrue(quarantined().isEmpty())

        // One that cannot be opened now is there as long as its bytes are listed.
        engine.known.clear()
        runBlocking { results.delete(listOf(f.path)) }
        engine.refused += content.name
        scan(f)
        assertEquals(listOf("unreadable"), row(f)?.issues)
        runBlocking { results.delete(listOf(f.path)) }
        names.remove(f)
        scan(f)
        assertNull("gone", row(f))
    }

    // --- The gate is asked before a stored path is opened ---

    /** Every way in which the queue opens a path that nobody has just offered after asking the gate. */
    @Test
    fun a_file_being_written_is_not_opened_and_its_row_stays() {
        val ways: Map<String, (File) -> Unit> =
            mapOf(
                "offered" to { f -> scan(f) },
                "retried" to { _ -> idlePassesLater(1) },
                "a new list" to { f ->
                    engine.known += row(f)!!.sha256!!
                    listAt = LIST_AT + 1
                    runBlocking { queue().scanPaths(emptyList(), ScanCause.PERIODIC) }
                },
            )
        for ((what, way) in ways) {
            listAt = LIST_AT
            val f = file("Download/$what.zip")
            engine.script[f.name] = mutableListOf(Answer.Fails("analyzer_unavailable"), Answer.Clean)
            scan(f)
            scan(f)
            runBlocking { results.upsert(row(f)!!.copy(status = FileStatus.HASHED, verdict = FileVerdict.UNSCANNED)) }
            val stored = row(f)
            f.writeText("")
            engine.opens.clear()
            beingWritten += f.path
            way(f)
            assertFalse("$what: opened", f.path in engine.opens)
            assertEquals("$what: its row", stored, row(f))
            beingWritten.clear()
            f.writeText("written at last")
            way(f)
            assertTrue("$what: never again", f.path in engine.opens)
            runBlocking { results.delete(listOf(f.path)) }
        }
    }

    @Test
    fun a_move_asked_by_the_person_does_not_open_a_file_being_written() {
        val f = file("Download/a.docx")
        engine.script[f.name] = mutableListOf(Answer.Risky)
        scan(f)
        val stored = row(f)!!
        engine.opens.clear()
        beingWritten += f.path
        val answer = runBlocking { queue().moveByUser(f.path, stored.sha256!!) }
        assertEquals(MoveResult.NotMoved(MoveFailure.OTHER), answer)
        assertTrue(engine.opens.isEmpty())
        assertEquals(stored, row(f))
        beingWritten.clear()
        assertTrue(runBlocking { queue().moveByUser(f.path, stored.sha256!!) } is MoveResult.Moved)
    }

    /** The full pass does not ask: it is the one look at a name whose writer never said that it ended. */
    @Test
    fun a_full_scan_looks_all_the_same() {
        val f = file("Download/a.txt")
        beingWritten += f.path
        runBlocking { queue().scanPaths(listOf(f.path), ScanCause.FULL) }
        assertEquals(sha(f), row(f)?.sha256)
    }

    // --- Step 1 is stored before step 2 [B3] ---

    @Test
    fun hash_row_stored_before_analysis() {
        val f = file("Download/a.zip")
        val inAnalysis = CompletableDeferred<FileScanResultEntity?>()
        val go = CompletableDeferred<Unit>()
        engine.during["a.zip"] = {
            inAnalysis.complete(results.get(f.path))
            go.await()
        }
        runBlocking {
            val pass = async(Dispatchers.IO) { queue().scanPaths(listOf(f.path), ScanCause.WATCH) }
            val stored = withTimeout(TIMEOUT_MS) { inAnalysis.await() }
            assertNotNull("no row stored before the analysis", stored)
            assertEquals(FileStatus.HASHED, stored!!.status)
            assertEquals(FileVerdict.UNSCANNED, stored.verdict)
            assertEquals(sha(f), stored.sha256)
            go.complete(Unit)
            assertEquals(1, pass.await().written)
        }
        assertEquals(FileStatus.COMPLETE, row(f)?.status)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
    }

    @Test
    fun hashed_row_keeps_a_name_rule_that_did_not_run() {
        // Review of Task 14, O-1: the HASHED row must say the name rule did not run, never «no name finding».
        val f = file("Download/a.pdf")
        engine.nameRuleRan = false
        val inAnalysis = CompletableDeferred<FileScanResultEntity?>()
        engine.during["a.pdf"] = { inAnalysis.complete(results.get(f.path)) }
        scan(f)
        val hashed = runBlocking { withTimeout(TIMEOUT_MS) { inAnalysis.await() } }!!
        assertEquals(FileStatus.HASHED, hashed.status)
        assertTrue(hashed.issues.toString(), "engine_unavailable" in hashed.issues)
        // And the final row is never complete.
        assertEquals(FileStatus.PARTIAL, row(f)?.status)
        assertTrue("engine_unavailable" in row(f)!!.issues)
    }

    @Test
    fun known_hash_row_is_stored_known_before_analysis() {
        val f = knownMalware("Download/evil.apk")
        val inAnalysis = CompletableDeferred<FileScanResultEntity?>()
        engine.during["evil.apk"] = { inAnalysis.complete(results.get(f.path)) }
        scan(f)
        val hashed = runBlocking { withTimeout(TIMEOUT_MS) { inAnalysis.await() } }!!
        assertEquals(FileStatus.HASHED, hashed.status)
        assertEquals(FileVerdict.KNOWN_MALWARE, hashed.verdict)
    }

    @Test
    fun restore_target_of_an_unfinished_restore_is_read_and_never_moved_again() {
        // Task 15 M-e: if `restored.put` fails twice, the restored file's path is missing from `restored_files` until
        // the next start, and its row stays DELETING with that target: the queue must not move it back. It is
        // read like any other file all the same: a pass never leaves it out in silence.
        val target = knownMalware("Download/back.apk")
        unfinishedRestore(target, QuarantineReason.KNOWN_MALWARE)

        scan(target)

        assertTrue("a file the user just restored was moved again", target.exists())
        assertTrue("left out in silence", target.path in engine.opens)
        assertEquals(FileVerdict.KNOWN_MALWARE, row(target)?.verdict)
        assertNull("no failed move is told", row(target)?.moveFailure)
        assertEquals(1, quarantined().size)
    }

    /** The row of a restore into [target] that was committed, and whose end is missing. */
    private fun unfinishedRestore(
        target: File,
        reason: QuarantineReason,
    ) {
        runBlocking {
            qdao.upsert(
                QuarantineEntity(
                    id = "id-restoring",
                    storedName = "id-restoring.q",
                    originalName = "back.apk",
                    originalDir = target.parent,
                    origin = io.github.egt17baa.egtkorin.data.QuarantineOrigin.PATH,
                    addedMs = 1,
                    reason = reason,
                    findings = emptyList(),
                    sha256 = sha(target),
                    size = target.length(),
                    state = QuarantineState.DELETING,
                    restoreTarget = target.path,
                    restoreDev = null,
                    restoreIno = null,
                    alertedKind = null,
                ),
            )
        }
    }

    /** Audit I4: who restored a risk accepted the risk, not a known match, also while the restore's end is missing. */
    @Test
    fun target_of_an_unfinished_restore_of_a_risk_is_moved_as_any_known_match() {
        val target = knownMalware("Download/back.apk")
        unfinishedRestore(target, QuarantineReason.RISK_BY_USER)

        scan(target)

        assertFalse("a known match was left in its place", target.exists())
        assertEquals(1, quarantined().count { it.state == QuarantineState.HELD })
    }

    /** A pass that meets a file being restored now waits for it: read once it is whole, and never moved back. */
    @Test
    fun a_file_being_restored_now_is_waited_for_and_then_read() {
        val f = knownMalware("Download/evil.apk")
        val other = file("Download/z.txt")
        scan(f)
        assertFalse(f.exists())
        engine.opens.clear()
        val quarantine = quarantine()
        val q = queue(quarantine = quarantine)
        // Whole outside, and not recorded as restored yet: what a pass must not take for a file nobody restored.
        cutter.pauseAt = "row ${QuarantineState.DELETING}"
        runBlocking {
            val restore = async(Dispatchers.IO) { quarantine.restore(quarantined().single().id) }
            withTimeout(TIMEOUT_MS) { cutter.paused.await() }
            assertTrue(f.exists())
            q.scanPaths(listOf(f.path, other.path), ScanCause.WATCH)
            assertTrue("read before the restore ended", quarantined().isEmpty())
            assertEquals(RestoreResult.Restored(f.path), restore.await())
        }
        assertTrue("left out", f.path in engine.opens)
        assertTrue("moved back", f.exists())
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        assertTrue(quarantined().isEmpty())
    }

    /** The same when a new list knows a stored hash of that path: the match waits for the restore too. */
    @Test
    fun a_file_being_restored_now_is_waited_for_by_a_new_list_too() {
        val f = knownMalware("Download/evil.apk")
        scan(f)
        assertFalse(f.exists())
        // What the path held before, stored with a hash that the new list knows.
        results.rows.value += f.path to row(f.path, FileVerdict.NO_MATCH, sha256 = quarantined().single().sha256)
        listAt = LIST_AT + 1
        engine.opens.clear()
        val quarantine = quarantine()
        val q = queue(quarantine = quarantine)
        cutter.pauseAt = "row ${QuarantineState.DELETING}"
        runBlocking {
            val restore = async(Dispatchers.IO) { quarantine.restore(quarantined().single().id) }
            withTimeout(TIMEOUT_MS) { cutter.paused.await() }
            assertTrue(f.exists())
            q.rematchStored()
            assertTrue("read before the restore ended", quarantined().isEmpty())
            assertEquals(RestoreResult.Restored(f.path), restore.await())
        }
        assertTrue("left out", f.path in engine.opens)
        assertTrue("moved back", f.exists())
        assertTrue(quarantined().isEmpty())
    }

    @Test
    fun pass_is_one_alert_batch() {
        // Task 17: of one pass's risk alerts only the first sounds, so the whole pass runs inside the sink's batch.
        engine.script["a.pdf"] = mutableListOf(Answer.Risky)
        engine.script["b.pdf"] = mutableListOf(Answer.Risky)
        var batches = 0
        var inside = false
        val seen = Collections.synchronizedList(mutableListOf<Boolean>())
        val sink =
            object : FileAlertSink {
                override suspend fun <T> batch(block: suspend () -> T): T {
                    batches++
                    inside = true
                    try {
                        return block()
                    } finally {
                        inside = false
                    }
                }

                override fun publish(
                    row: FileScanResultEntity?,
                    quarantined: QuarantineEntity?,
                ): Published {
                    seen += inside
                    return Published.POSTED
                }
            }

        scan(file("Download/a.pdf"), file("Download/b.pdf"), q = queue(alerts = sink))

        assertEquals(1, batches)
        assertEquals(listOf(true, true), seen.toList())
    }

    // --- Known matches move on their own; risks never do ---

    @Test
    fun known_path_file_moved_automatically_and_alert_marked() {
        val f = knownMalware("Download/evil.apk")
        val result = scan(f)

        assertFalse("the original is still there", f.exists())
        assertNull("the path's row stays after the move", row(f))
        val q = quarantined().single()
        assertEquals(QuarantineState.HELD, q.state)
        assertEquals(QuarantineReason.KNOWN_MALWARE, q.reason)
        assertEquals(sha("MALWARE Download/evil.apk".toByteArray()), q.sha256)
        assertEquals(f.parent, q.originalDir)
        // The alert goes with the quarantine row, and its mark is written.
        val (alertRow, alertQ) = published.single()
        assertEquals(f.path, alertRow?.path)
        assertEquals(q.id, alertQ?.id)
        assertEquals("MOVED", q.alertedKind)
        assertEquals(PassResult(1, 1, 1, false), result)
    }

    /**
     * The half of «a real trigger ends in quarantine» the real-time matrix
     * cannot show on the emulator (the app's own lists cannot know EICAR there). A path OFFERED as a watcher offers it,
     * not handed to [FileScanQueue.scanPaths], goes through the drain with a matching engine and ends held in
     * quarantine and alerted, with the app's own alert wiring (`AppGraph.kt:242`, `:251-265`, `:383-399`): the real
     * [FileAlerts] on the system's notification manager (Robolectric's), and its [FileAlertLedger] in the real
     * [AlertSweeper], which the queue sweeps at the start of each pass.
     */
    @Test
    fun offered_known_match_is_held_and_alerted_through_the_drain() {
        val context: Context = RuntimeEnvironment.getApplication()
        val fileAlerts = FileAlerts(context).apply { createChannel() }
        val ledger = FileAlertLedger(results, qdao, restored, fileAlerts) { settings.value.filesEnabled }
        val sweeper = AlertSweeper(listOf(ledger), AppAlerts.managerPort(context)) { fileAlerts.canPost() }
        // The app's dispatchers, as in AppGraph: the quarantine moves on its own (Dispatchers.IO).
        val q = queue(alerts = fileAlerts, sweeper = sweeper)
        val f = knownMalware("Download/evil.apk")

        assertTrue("the queue took the offered path", q.offer(f.path))
        // Until the drain is done and the alert marked, or the timeout: then the asserts below say what is missing.
        val marked = { quarantined().any { it.alertedKind != null } }
        runBlocking {
            withTimeoutOrNull(TIMEOUT_MS) {
                while (q.waiting.value > 0 || q.progress.value.running || !marked()) delay(SETTLE_MS)
            }
        }

        assertFalse("the original is still there", f.exists())
        val held = quarantined().single()
        assertEquals(QuarantineState.HELD, held.state)
        assertEquals(QuarantineReason.KNOWN_MALWARE, held.reason)
        assertEquals(sha("MALWARE Download/evil.apk".toByteArray()), held.sha256)
        assertEquals(f.parent, held.originalDir)
        val manager = context.getSystemService(NotificationManager::class.java)
        assertNotNull(
            "the quarantine alert is on the notification manager",
            shadowOf(manager).getNotification(FileAlerts.quarantineTag(held.id), FileAlerts.ID),
        )
        assertEquals("MOVED", held.alertedKind)
        assertEquals("nothing left waiting", 0, q.waiting.value)
        assertEquals(FileScanProgress.IDLE, q.progress.value)
    }

    @Test
    fun moved_alert_not_posted_leaves_no_mark() {
        publishAnswer = Published.NOT_PERMITTED
        scan(knownMalware("Download/evil.apk"))
        assertNull(quarantined().single().alertedKind)
    }

    @Test
    fun restored_path_and_hash_never_moved_again() {
        val f = knownMalware("Download/evil.apk")
        restored.rows[f.path] = RestoredFileEntity(f.path, sha(f), NOW, QuarantineReason.KNOWN_MALWARE)

        scan(f)

        assertTrue(f.exists())
        assertTrue(quarantined().isEmpty())
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        assertNull(row(f)?.moveFailure)
        assertTrue("a restored file was alerted again: $published", published.isEmpty())
        assertNull(row(f)?.alertedKind)
        // And it is not a pending move: the next pass skips it as unchanged.
        engine.analyses.clear()
        scan(f)
        assertTrue(engine.analyses.isEmpty())
    }

    /**
     * AND-P12: the exemption of a restore holds only while the restored file is there. Deleted, then the same bytes
     * dropped again at its path (another inode and ctime): the mark goes and the known match is moved.
     */
    @Test
    fun a_restored_file_deleted_and_dropped_again_is_moved() {
        val f = knownMalware("Download/evil.apk")
        val id = FakeQuarantineFs.identityOf(f)!!
        restored.rows[f.path] =
            RestoredFileEntity(f.path, sha(f), NOW, QuarantineReason.KNOWN_MALWARE)
                .copy(dev = id.dev, ino = id.ino, size = id.size, mtimeNs = id.mtimeNs, ctimeNs = id.ctimeNs)
        scan(f)
        assertTrue("the restored file itself stays", f.exists())
        val bytes = f.readBytes()
        check(f.delete())
        Thread.sleep(SETTLE_MS)
        val again = File(f.parentFile, "again.tmp").apply { writeBytes(bytes) }
        check(again.renameTo(f))
        now += MINUTE_MS

        scan(f)

        assertFalse(f.exists())
        assertEquals(1, quarantined().size)
        assertNull(restored.rows[f.path])
    }

    @Test
    fun restored_path_with_another_hash_is_moved() {
        val f = knownMalware("Download/evil.apk")
        restored.rows[f.path] = RestoredFileEntity(f.path, "00".repeat(32), NOW, QuarantineReason.KNOWN_MALWARE)
        scan(f)
        assertFalse(f.exists())
        assertEquals(1, quarantined().size)
    }

    @Test
    fun same_hash_other_path_is_moved() {
        val kept = knownMalware("Download/evil.apk")
        restored.rows[kept.path] = RestoredFileEntity(kept.path, sha(kept), NOW, QuarantineReason.KNOWN_MALWARE)
        val copy = file("Download/other/evil.apk", kept.readText())

        scan(kept, copy)

        assertTrue(kept.exists())
        assertFalse(copy.exists())
        assertEquals(copy.parent, quarantined().single().originalDir)
    }

    /** Forms, invoices and templates: the file is listed with its reason, and told in no notification. */
    @Test
    fun what_common_documents_hold_is_shown_and_not_notified() {
        val form = file("Download/form.pdf")
        val template = file("Download/template.docm")
        val disguised = file("Download/invoice.pdf.apk")
        engine.script["form.pdf"] = mutableListOf(Answer.Finds(listOf("pdf_javascript")))
        engine.script["template.docm"] = mutableListOf(Answer.Finds(listOf("office_macro")))
        engine.nameFlags["invoice.pdf.apk"] = 1

        scan(form, template, disguised)

        for (f in listOf(form, template, disguised)) assertEquals(f.name, FileVerdict.RISK, row(f)?.verdict)
        assertEquals(listOf("pdf_javascript"), row(form)?.findings?.map { it.code })
        assertEquals(listOf(disguised.path), published.map { it.first?.path })
        assertNull(row(form)?.alertedKind)
        assertNull(row(template)?.alertedKind)
        assertEquals("RISK", row(disguised)?.alertedKind)
    }

    @Test
    fun risk_alerts_and_is_never_moved() {
        val f = file("Download/doc.docm")
        engine.script["doc.docm"] = mutableListOf(Answer.Risky)

        val result = scan(f)

        assertTrue(f.exists())
        assertTrue(quarantined().isEmpty())
        assertEquals(FileVerdict.RISK, row(f)?.verdict)
        assertEquals(listOf(EMBEDDED), row(f)?.findings)
        assertEquals(f.path, published.single().first?.path)
        assertNull(published.single().second)
        assertEquals("RISK", row(f)?.alertedKind)
        assertEquals(PassResult(1, 1, 1, false), result)
    }

    @Test
    fun not_moved_reason_stored_and_alerted() {
        val f = knownMalware("Download/evil.apk")
        fs.free = 0

        scan(f)

        assertTrue(f.exists())
        assertTrue(quarantined().isEmpty())
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        assertEquals(MoveFailure.NO_SPACE, row(f)?.moveFailure)
        assertEquals(MoveFailure.NO_SPACE, published.single().first?.moveFailure)
        assertEquals("NOT_MOVED", row(f)?.alertedKind)
        // Final review I1: a failed move is tried again (bounded, see the tests below), never alerted twice for the
        // same reason: the user was told why.
        scan(f)
        assertEquals(2, engine.hashes.count { it == f.path })
        assertEquals(MoveFailure.NO_SPACE, row(f)?.moveFailure)
        assertEquals(1, published.size)
    }

    // --- A failed move of a known match is tried again (final review I1) ---

    /** Passes about nothing else, a minute apart: what the 15-minute check does when no file changed. */
    private fun idlePassesLater(n: Int) =
        repeat(n) {
            now += MINUTE_MS
            runBlocking { queue().scanPaths(emptyList(), ScanCause.PERIODIC) }
        }

    /** [f] fails its move for [failure]; once [fix] clears the cause, the next pass moves it on its own. */
    private fun failedMoveIsRetried(
        f: File,
        failure: MoveFailure,
        fix: () -> Unit,
    ) {
        scan(f)
        assertTrue(f.exists())
        assertEquals(failure, row(f)?.moveFailure)
        assertEquals("NOT_MOVED", row(f)?.alertedKind)

        // Still failing: tried again at the next pass, the shield stays red (the row is still a known match).
        idlePassesLater(1)
        assertTrue(f.exists())
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        assertEquals(failure, row(f)?.moveFailure)
        assertEquals("the same reason is not alerted again", 1, published.size)

        fix()
        idlePassesLater(1)
        assertFalse("the file was not moved once the cause was gone", f.exists())
        assertNull(row(f))
        val q = quarantined().single()
        assertEquals(QuarantineReason.KNOWN_MALWARE, q.reason)
        assertEquals(QuarantineState.HELD, q.state)
        assertEquals("the moved alert replaces the not-moved one", q.id, published.last().second?.id)
    }

    @Test
    fun failed_move_for_no_space_is_retried() {
        val f = knownMalware("Download/evil.apk")
        fs.free = 0
        failedMoveIsRetried(f, MoveFailure.NO_SPACE) { fs.free = Long.MAX_VALUE }
    }

    @Test
    fun failed_move_for_read_only_storage_is_retried() {
        val f = knownMalware("Download/evil.apk")
        fs.deleteFailures[f.path] = FsFailure.READ_ONLY
        failedMoveIsRetried(f, MoveFailure.SD_READ_ONLY) { fs.deleteFailures.clear() }
    }

    @Test
    fun failed_move_for_an_io_error_is_retried() {
        val f = knownMalware("Download/evil.apk")
        fs.copyFailure = FsFailure.OTHER
        failedMoveIsRetried(f, MoveFailure.OTHER) { fs.copyFailure = null }
    }

    @Test
    fun failed_move_for_no_permission_is_retried() {
        val f = knownMalware("Download/evil.apk")
        fs.deleteFailures[f.path] = FsFailure.NO_PERMISSION
        failedMoveIsRetried(f, MoveFailure.NO_PERMISSION) { fs.deleteFailures.clear() }
    }

    @Test
    fun failed_move_is_retried_on_its_own_a_bounded_number_of_times() {
        val f = knownMalware("Download/evil.apk")
        fs.free = 0
        scan(f)
        val first = engine.hashes.count { it == f.path }

        // Not before a minute: passes that follow each other never loop on it.
        runBlocking { queue().scanPaths(emptyList(), ScanCause.PERIODIC) }
        assertEquals(first, engine.hashes.count { it == f.path })

        idlePassesLater(FileScanRules.MOVE_RETRIES + 3)
        assertEquals(
            "tried again on its own exactly ${FileScanRules.MOVE_RETRIES} times",
            first + FileScanRules.MOVE_RETRIES,
            engine.hashes.count { it == f.path },
        )
        assertTrue(f.exists())
        assertEquals(MoveFailure.NO_SPACE, row(f)?.moveFailure)
        assertEquals(1, published.size)

        // The user's «Reintentar» still works once the bound is reached.
        fs.free = Long.MAX_VALUE
        val moved = runBlocking { queue().moveByUser(f.path, sha(f)) }
        assertTrue(moved.toString(), moved is MoveResult.Moved)
        assertFalse(f.exists())
        assertEquals(QuarantineReason.KNOWN_MALWARE, quarantined().single().reason)
        assertNull(row(f))
    }

    /**
     * Review F-M3: a move that throws (not a failure the quarantine could name: a bug, a recovery that always throws)
     * is tried again, but not for ever without a word: after [FileScanRules.MOVE_RETRIES] more throws at the same
     * content it is a failed move (OTHER), alerted, and no longer tried on its own.
     */
    @Test
    fun a_move_that_keeps_throwing_is_alerted_after_a_bounded_number_of_tries() {
        val f = knownMalware("Download/evil.apk")
        idsThrow = true
        scan(f)
        assertNull("one throw: pending, not alerted yet", row(f)?.moveFailure)
        assertTrue(published.isEmpty())

        idlePassesLater(FileScanRules.MOVE_RETRIES + 3)

        assertTrue(f.exists())
        assertEquals(MoveFailure.OTHER, row(f)?.moveFailure)
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        assertEquals(listOf(MoveFailure.OTHER), published.map { it.first?.moveFailure })
        assertEquals(
            "tried ${FileScanRules.MOVE_RETRIES + 1} times in all, then no more on its own",
            FileScanRules.MOVE_RETRIES + 1,
            engine.hashes.count { it == f.path },
        )
    }

    /** The delete throws and the card goes out, each time: never «moved», and «not moved» once the tries are over. */
    @Test
    fun a_match_whose_original_cannot_be_seen_after_the_delete_is_never_said_to_be_moved() {
        val f = knownMalware("Download/evil.apk")
        val out = File(tmp.root, "out")
        val q = queue()
        fs.deleteFailsAfter[f.path] = { assertTrue(shared.renameTo(out)) }
        scan(f, q = q)
        assertTrue(out.renameTo(shared))
        assertEquals(listOf(QuarantineState.MOVING), quarantined().map { it.state })
        assertTrue("$published", published.isEmpty())
        assertNull("pending", row(f)?.moveFailure)

        // By hand it has no answer either.
        val stored = checkNotNull(row(f))
        results.rows.value += f.path to stored.copy(moveFailure = MoveFailure.OTHER)
        assertTrue(runCatching { runBlocking { q.moveByUser(f.path, sha(f)) } }.isFailure)
        assertTrue(out.renameTo(shared))
        results.rows.value += f.path to stored

        repeat(FileScanRules.MOVE_RETRIES + 1) {
            now += HOUR_MS * 24
            scan(f, q = q)
            if (!shared.exists()) assertTrue(out.renameTo(shared))
        }
        assertTrue(f.exists())
        assertEquals(MoveFailure.OTHER, row(f)?.moveFailure)
        assertEquals(listOf(MoveFailure.OTHER), published.map { it.first?.moveFailure })
        assertTrue("never told as held", published.all { it.second == null })
        assertEquals("one row", listOf(QuarantineState.MOVING), quarantined().map { it.state })
    }

    @Test
    fun failed_move_with_another_reason_is_alerted_again() {
        val f = knownMalware("Download/evil.apk")
        fs.free = 0
        scan(f)
        fs.free = Long.MAX_VALUE
        fs.copyFailure = FsFailure.OTHER

        idlePassesLater(1)

        assertEquals(MoveFailure.OTHER, row(f)?.moveFailure)
        assertEquals(listOf(MoveFailure.NO_SPACE, MoveFailure.OTHER), published.map { it.first?.moveFailure })
    }

    @Test
    fun failed_move_of_a_changed_file_starts_its_count_again() {
        val f = knownMalware("Download/evil.apk")
        fs.free = 0
        scan(f)
        idlePassesLater(FileScanRules.MOVE_RETRIES)
        assertEquals(FileScanRules.MOVE_RETRIES + 1, row(f)?.shortReads)

        // Another known content at the same path: its own failed moves, its own retries.
        f.writeText("MALWARE again")
        engine.known += sha(f)
        scan(f)
        assertEquals(1, row(f)?.shortReads)
    }

    @Test
    fun user_retry_moves_only_a_known_match_whose_move_failed() {
        val f = knownMalware("Download/evil.apk")
        fs.free = 0
        scan(f)
        val q = queue()

        // Another hash than the stored one, or a file changed since: nothing moves.
        assertNull(runBlocking { q.moveByUser(f.path, "00".repeat(32)) })
        // Still no space: not moved, and said why.
        val again = runBlocking { q.moveByUser(f.path, sha(f)) }
        assertEquals(MoveResult.NotMoved(MoveFailure.NO_SPACE), again)
        assertTrue(f.exists())

        // A pending move (no failure yet) is the queue's, never the user's.
        val stored = row(f)!!
        results.rows.value += f.path to stored.copy(moveFailure = null)
        fs.free = Long.MAX_VALUE
        assertNull(runBlocking { q.moveByUser(f.path, sha(f)) })
        assertTrue(f.exists())

        // A path and hash the user restored: never moved again by EgtKorin.
        results.rows.value += f.path to stored
        restored.rows[f.path] = RestoredFileEntity(f.path, sha(f), NOW, QuarantineReason.KNOWN_MALWARE)
        assertNull(runBlocking { q.moveByUser(f.path, sha(f)) })
        assertTrue(f.exists())
        restored.rows.remove(f.path)

        val moved = runBlocking { q.moveByUser(f.path, sha(f)) }
        assertTrue(moved.toString(), moved is MoveResult.Moved)
        assertFalse(f.exists())
        assertEquals(QuarantineReason.KNOWN_MALWARE, quarantined().single().reason)
    }

    @Test
    fun changed_before_move_is_rescanned_once() {
        val f = knownMalware("Download/evil.apk")
        // The file changes in place while it is analysed: the quarantine's copy no longer has the analysed hash.
        engine.during["evil.apk"] = {
            engine.during.remove("evil.apk")
            f.writeText("harmless now")
        }

        scan(f)

        assertTrue(f.exists())
        assertTrue(quarantined().isEmpty())
        assertEquals(2, engine.hashes.count { it == f.path })
        assertEquals(sha("harmless now".toByteArray()), row(f)?.sha256)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
        assertTrue("a changed file was alerted: $published", published.isEmpty())
    }

    /**
     * Audit C1: a known match that changed again when it was scanned once more is not left pending without a word (an
     * attacker's file that changes at every move would never be moved nor alerted): it fails its move as `OTHER`
     * («No se pudo mover. Puede que el archivo siga donde estaba.») and is alerted; the next pass tries again and
     * moves it.
     */
    @Test
    fun changed_twice_is_alerted_and_tried_again_next_pass() {
        val f = knownMalware("Download/evil.apk")
        var n = 0
        // Changes in place every time, to content that is known each time.
        engine.during["evil.apk"] = {
            n++
            val next = "MALWARE v$n"
            engine.known += sha(next.toByteArray())
            f.writeText(next)
        }
        scan(f)
        assertEquals(2, engine.analyses.size)
        assertTrue(f.exists())
        assertTrue(quarantined().isEmpty())
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        assertEquals(MoveFailure.OTHER, row(f)?.moveFailure)
        assertEquals(MoveFailure.OTHER, published.single().first?.moveFailure)
        assertEquals("NOT_MOVED", row(f)?.alertedKind)
        engine.during.remove("evil.apk")
        scan(f)
        assertFalse(f.exists())
        assertEquals(1, quarantined().size)
    }

    /** Audit C1: a known match that keeps changing is alerted at each pass it could not be moved, never silent. */
    @Test
    fun a_known_match_that_always_changes_is_never_left_without_an_alert() {
        val f = knownMalware("Download/evil.apk")
        var n = 0
        engine.during["evil.apk"] = {
            n++
            val next = "MALWARE v$n"
            engine.known += sha(next.toByteArray())
            f.writeText(next)
        }
        repeat(3) { pass ->
            now += MINUTE_MS
            scan(f)
            assertTrue(f.exists())
            assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
            assertEquals(MoveFailure.OTHER, row(f)?.moveFailure)
            assertEquals("pass $pass", pass + 1, published.size)
        }
    }

    /**
     * Audit C1: an attacker's `setLastModified` loop changes only the file's times, never its bytes: the same file
     * (device and inode) with the analysed content is moved.
     */
    @Test
    fun a_known_match_whose_times_change_in_a_loop_is_moved() {
        val f = knownMalware("Download/evil.apk")
        var t = f.lastModified()
        engine.during["evil.apk"] = {
            t -= 10 * MINUTE_MS
            check(f.setLastModified(t))
        }
        scan(f)
        assertFalse(f.exists())
        assertEquals(1, quarantined().size)
        assertNull(row(f))
    }

    // --- The analyzer's deaths ---

    private fun killed(death: AnalyzerDeath) = Answer.Fails("analyzer_died", death)

    /** Android ended the analyzer, and not the file: read again with the waits of a short read, six times at most. */
    @Test
    fun a_file_whose_analyzer_was_killed_is_read_again_with_backoff_and_stops_after_the_cap() {
        val f = file("Download/a.zip")
        engine.script["a.zip"] = mutableListOf(killed(AnalyzerDeath.KILLED))
        scan(f)
        assertEquals(FileVerdict.UNSCANNED to FileStatus.FAILED, row(f)?.verdict to row(f)?.status)
        val waits = listOf(MINUTE_MS, 15 * MINUTE_MS, HOUR_MS, 4 * HOUR_MS, 16 * HOUR_MS)
        for ((i, wait) in waits.withIndex()) {
            assertEquals(listOf("analyzer_killed_retry"), row(f)?.issues)
            assertEquals(i + 1, row(f)?.shortReads)
            if (i > 0) {
                now += wait - 1
                scan()
                scan(f)
                assertEquals("read before its wait ($wait ms) was over", i + 1, engine.analyses.size)
                now += 1
            } else {
                now += wait
            }
            scan()
            assertEquals(i + 2, engine.analyses.size)
        }
        assertEquals(listOf("analyzer_killed"), row(f)?.issues)
        assertEquals(FileScanRules.MAX_SHORT_READS, row(f)?.shortReads)
        now += 30 * DAY_MS
        charging = true
        scan()
        scan(f)
        assertEquals(FileScanRules.MAX_SHORT_READS, engine.analyses.size)
        assertEquals(FileVerdict.UNSCANNED to FileStatus.FAILED, row(f)?.verdict to row(f)?.status)

        f.writeText("another content")
        scan(f)
        assertEquals("the count is of its content", 1, row(f)?.shortReads)
    }

    @Test
    fun a_file_whose_analyzer_was_killed_ends_complete_once_it_is_not() {
        val f = file("Download/a.zip")
        engine.script["a.zip"] = mutableListOf(killed(AnalyzerDeath.KILLED), Answer.Clean)
        scan(f)
        now += MINUTE_MS
        scan()
        assertEquals(FileVerdict.NO_MATCH to FileStatus.COMPLETE, row(f)?.verdict to row(f)?.status)
        assertEquals(0, row(f)?.shortReads)
    }

    /** Android said nothing of that death: once for each day on the charger, and no more than as many. */
    @Test
    fun a_death_with_no_reason_known_is_tried_again_once_a_day_while_charging() {
        val f = file("Download/a.zip")
        engine.script["a.zip"] = mutableListOf(killed(AnalyzerDeath.UNKNOWN))
        scan(f)
        now += 3 * DAY_MS
        scan()
        scan(f)
        assertEquals("not on battery", 1, engine.analyses.size)
        charging = true
        for (i in 2..FileScanRules.MAX_SHORT_READS) {
            scan()
            scan()
            assertEquals(i, engine.analyses.size)
            assertEquals(listOf("analyzer_died"), row(f)?.issues)
            now += DAY_MS - 1
            scan()
            scan(f)
            assertEquals("less than a day", i, engine.analyses.size)
            now += 1
        }
        now += DAY_MS
        scan()
        scan(f)
        assertEquals(FileScanRules.MAX_SHORT_READS, engine.analyses.size)
    }

    /** The engine fell on it: never again, however many times it was killed before. */
    @Test
    fun a_file_that_made_the_analyzer_fall_is_not_read_again() {
        val f = file("Download/a.zip")
        engine.script["a.zip"] = mutableListOf(killed(AnalyzerDeath.KILLED), killed(AnalyzerDeath.OTHER))
        charging = true
        scan(f)
        now += MINUTE_MS
        scan()
        assertEquals(listOf("analyzer_died"), row(f)?.issues)
        assertEquals(0, row(f)?.shortReads)
        now += 30 * DAY_MS
        scan()
        scan(f)
        assertEquals(2, engine.analyses.size)
    }

    /** Those counts share a column with the failed moves of a known match, and never meet them. */
    @Test
    fun what_was_killed_before_is_not_a_failed_move() {
        val f = file("Download/a.zip")
        val died = killed(AnalyzerDeath.KILLED)
        engine.script["a.zip"] = mutableListOf(died, died, Answer.ContainerOf(3))
        scan(f)
        now += MINUTE_MS
        scan()
        assertEquals(2, row(f)?.shortReads)
        engine.known += entryHash(2)
        fs.copyFailure = FsFailure.NO_SPACE
        now += 15 * MINUTE_MS
        scan()
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        assertEquals("one failed move", 1, row(f)?.shortReads)
    }

    /** The app died too, with the file half read: what was counted stays counted. */
    @Test
    fun a_cut_scan_keeps_the_count_of_the_deaths() {
        val f = file("Download/a.zip")
        engine.script["a.zip"] = mutableListOf(killed(AnalyzerDeath.KILLED))
        scan(f)
        now += MINUTE_MS
        scan()
        var half: FileScanResultEntity? = null
        engine.during["a.zip"] = { half = row(f) }
        now += 15 * MINUTE_MS
        scan()
        assertEquals(FileStatus.HASHED to 2, half?.status to half?.shortReads)
        assertEquals(3, row(f)?.shortReads)
    }

    @Test
    fun analyzer_death_not_retried_until_changed() {
        val f = file("Download/crash.zip")
        engine.script["crash.zip"] = mutableListOf(Answer.Fails("analyzer_died"))

        scan(f)
        assertEquals(FileStatus.FAILED, row(f)?.status)
        assertEquals(listOf("analyzer_died"), row(f)?.issues)
        assertEquals(sha(f), row(f)?.sha256)

        scan(f)
        assertEquals("a file that killed the analyzer was analysed again", 1, engine.analyses.size)

        f.writeText("another content")
        scan(f)
        assertEquals(2, engine.analyses.size)

        // A new analyzer version retries it too.
        version = 8
        scan(f)
        assertEquals(3, engine.analyses.size)
    }

    @Test
    fun three_deaths_in_a_row_stop_the_pass() {
        val files = (1..5).map { file("Download/c$it.zip") }
        files.forEach { engine.script[it.name] = mutableListOf(Answer.Fails("analyzer_died")) }
        val q = queue()

        val result = runBlocking { q.scanPaths(files.map { it.path }, ScanCause.FULL) }

        assertTrue(result.stoppedForCrashes)
        assertEquals(3, engine.analyses.size)
        assertEquals(3, result.written)
        assertNull("the pass went on after the third death", row(files[3]))
        assertTrue(q.analyzerUnstable.value)
        // Until the next pass.
        engine.script.clear()
        runBlocking { q.scanPaths(listOf(files[3].path), ScanCause.FULL) }
        assertFalse(q.analyzerUnstable.value)
    }

    @Test
    fun death_then_success_resets_counter() {
        val files = (1..5).map { file("Download/c$it.zip") }
        listOf(0, 1, 3, 4).forEach { engine.script[files[it].name] = mutableListOf(Answer.Fails("analyzer_died")) }
        val q = queue()

        val result = runBlocking { q.scanPaths(files.map { it.path }, ScanCause.FULL) }

        assertFalse(result.stoppedForCrashes)
        assertEquals(5, engine.analyses.size)
        assertFalse(q.analyzerUnstable.value)
    }

    // --- What is skipped ---

    /**
     * Round 4 of Tasks 27+28 (I-R3-1): a file hashed whole whose analysis says `unreadable` (an entry it cannot read)
     * keeps its «Análisis parcial» and is not read again while unchanged, by an offer or by the stored retries.
     */
    @Test
    fun whole_hash_with_an_unreadable_entry_is_not_read_again() {
        val f = file("Download/locked.zip")
        engine.script["locked.zip"] = mutableListOf(Answer.PartlyUnreadable)
        scan(f)
        assertEquals(FileStatus.PARTIAL, row(f)?.status)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)

        now += 2 * DAY_MS
        scan(f)
        scan()

        assertEquals(1, engine.hashes.size)
        assertEquals(1, engine.analyses.size)
        assertEquals(FileStatus.PARTIAL, row(f)?.status)
        assertEquals(0, row(f)?.shortReads)
    }

    /**
     * Round 4 of Tasks 27+28 (I-R3-1, m-R3-1): a file whose hash step read it short is «No se pudo analizar», and is
     * read again at the same size and date on the next pass, then after 15 min, 1 h, 4 h and 16 h, and no more after
     * six reads; a change of the file starts again.
     */
    @Test
    fun short_hash_is_read_again_with_backoff_and_stops_after_the_cap() {
        val f = file("Download/short.bin")
        engine.shortHash += "short.bin"
        scan(f)
        assertEquals(FileVerdict.UNSCANNED, row(f)?.verdict)
        assertEquals(FileStatus.FAILED, row(f)?.status)
        assertEquals(1, row(f)?.shortReads)

        // The next pass that takes up what is stored, once the row is a minute old.
        now += MINUTE_MS
        scan()
        assertEquals(2, engine.hashes.size)
        assertEquals(2, row(f)?.shortReads)

        // Then each wait in turn: nothing before it is over, one read once it is.
        val waits = listOf(15 * MINUTE_MS, HOUR_MS, 4 * HOUR_MS, 16 * HOUR_MS)
        for ((i, wait) in waits.withIndex()) {
            now += wait - MINUTE_MS
            scan()
            scan(f)
            assertEquals("read before its wait ($wait ms) was over", 2 + i, engine.hashes.size)
            now += MINUTE_MS
            scan()
            assertEquals(3 + i, engine.hashes.size)
            assertEquals(3 + i, row(f)?.shortReads)
        }

        // Six reads: no more on its own nor when offered, and it stays «No se pudo analizar».
        assertEquals(FileScanRules.MAX_SHORT_READS, row(f)?.shortReads)
        now += 30 * DAY_MS
        scan()
        scan(f)
        assertEquals(FileScanRules.MAX_SHORT_READS, engine.hashes.size)
        assertEquals(FileVerdict.UNSCANNED, row(f)?.verdict)

        // A new size and date: read again, and the count starts again.
        engine.shortHash.clear()
        f.writeText("the whole file now")
        f.setLastModified(f.lastModified() + 10_000)
        scan(f)
        assertEquals(FileStatus.COMPLETE, row(f)?.status)
        assertEquals(0, row(f)?.shortReads)
    }

    /**
     * Audit §4.3: the short-read count is of one file. Another file at the path (another inode and ctime) at the same
     * size and date starts the count again.
     */
    @Test
    fun another_file_with_the_same_size_and_date_starts_the_short_read_count_again() {
        val f = file("Download/short.bin")
        engine.shortHash += "short.bin"
        scan(f)
        now += MINUTE_MS
        scan()
        assertEquals(2, row(f)?.shortReads)
        val bytes = f.readBytes()
        val date = f.lastModified()
        check(f.delete())
        Thread.sleep(SETTLE_MS)
        val again = File(f.parentFile, "again.tmp").apply { writeBytes(bytes) }
        check(again.setLastModified(date))
        check(again.renameTo(f))

        scan(f)

        assertEquals(1, row(f)?.shortReads)
    }

    /** A short read at one size and date that comes out whole on a later read is complete, its count back at 0. */
    @Test
    fun short_hash_read_whole_later_is_complete() {
        val f = file("Download/short.bin")
        engine.shortHash += "short.bin"
        scan(f)
        engine.shortHash.clear()
        now += MINUTE_MS

        scan()

        assertEquals(2, engine.hashes.size)
        assertEquals(FileStatus.COMPLETE, row(f)?.status)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
        assertEquals(0, row(f)?.shortReads)
    }

    /**
     * Round 4 of Tasks 27+28 (I-R3-1, Task 16 m-N1/m-N4): a watcher's path offered while the stored retries run is
     * scanned right after the file being read now, before the other retries, which wait for the next pass that takes
     * up what is stored.
     */
    @Test
    fun new_file_offered_during_the_retries_goes_before_them() {
        val a = file("Download/a.bin")
        val b = file("Download/b.bin")
        engine.shortHash += setOf("a.bin", "b.bin")
        scan(a, b)
        assertEquals(listOf(a.path, b.path), engine.hashes)
        now += MINUTE_MS
        val x = file("Download/x.pdf")
        val c = file("Download/c.pdf")
        val scheduler = TestCoroutineScheduler()
        val q = queue(StandardTestDispatcher(scheduler))
        engine.duringHash["a.bin"] = { assertTrue(q.offer(c.path)) }

        assertTrue(q.offer(x.path))
        scheduler.advanceUntilIdle()

        assertEquals(listOf(a.path, b.path, x.path, a.path, c.path), engine.hashes)
        assertEquals(FileStatus.COMPLETE, row(c)?.status)
        assertEquals(1, row(b)?.shortReads)

        // The next pass that takes up what is stored reads it.
        engine.duringHash.clear()
        scan()
        assertEquals(b.path, engine.hashes.last())
        assertEquals(2, row(b)?.shortReads)
    }

    @Test
    fun unchanged_file_skipped() {
        val f = file("Download/a.pdf")
        scan(f)
        val result = scan(f)
        assertEquals(1, engine.analyses.size)
        assertEquals(1, engine.hashes.size)
        assertEquals(PassResult(1, 0, 0, false), result)
    }

    // --- What «unchanged» means (CRY-024: device, inode, size, mtime and ctime in ns, emulated volume only) ---

    /** Rewrites [f] in place with [content] (same size) and sets its mtime back: only ctime says it changed. */
    private fun rewriteKeepingMtime(
        f: File,
        content: String,
    ) {
        val mtime = Files.getLastModifiedTime(f.toPath())
        Thread.sleep(SETTLE_MS) // So that the new ctime differs from the old one even on a coarse clock.
        f.writeText(content)
        Files.setLastModifiedTime(f.toPath(), mtime)
    }

    @Test
    fun same_size_and_restored_mtime_with_a_new_ctime_is_read_again() {
        val f = file("Download/a.pdf", "first content")
        scan(f)
        val before = row(f)!!
        assertNotNull("a clean read stores the identity", before.ctimeNs)

        rewriteKeepingMtime(f, "other content")
        assertEquals(before.mtimeNs, FakeQuarantineFs.identityOf(f)?.mtimeNs)
        assertEquals(before.size, f.length())
        scan(f)

        assertEquals(2, engine.analyses.size)
        assertEquals(sha("other content".toByteArray()), row(f)?.sha256)
    }

    @Test
    fun another_inode_is_read_again_and_another_device_number_is_not() {
        val f = file("Download/a.pdf")
        scan(f)
        val stored = row(f)!!
        results.rows.value += f.path to stored.copy(ino = stored.ino!! + 1)
        engine.analyses.clear()
        scan(f)
        assertEquals("not read again", 1, engine.analyses.size)
        // All equal, and with the number that the storage may have had before a reboot: skipped.
        val now = row(f)!!
        for (same in listOf(now, now.copy(dev = now.dev!! + 1))) {
            results.rows.value += f.path to same
            engine.hashes.clear()
            scan(f)
            assertTrue("read again: $same", engine.hashes.isEmpty())
        }
    }

    /**
     * A reboot may give the phone's storage another number: a file that is read again then (a new analyzer) is still
     * the one of its alert, and off an emulated volume it is another one, as before.
     */
    @Test
    fun another_device_number_repeats_no_alert_on_the_phone_s_storage() {
        val f = file("Download/doc.docm")
        engine.script[f.name] = MutableList(3) { Answer.Risky }
        scan(f)
        assertEquals(1, published.size)
        for (emulated in listOf(true, false)) {
            emulatedVolume = emulated
            published.clear()
            val stored = row(f)!!
            results.rows.value += f.path to stored.copy(dev = stored.dev!! + 1, analyzerVersion = 1)
            engine.kept.clear()
            scan(f)
            assertEquals("its bytes read again, emulated=$emulated", !emulated, engine.kept.isEmpty())
            assertEquals("emulated=$emulated: $published", if (emulated) 0 else 1, published.size)
        }
    }

    /**
     * As the phone starts, Android may not know yet which volume a path is on: the file is read again, and what is
     * known of it is not lost for a number. Another inode is another file there too.
     */
    @Test
    fun on_a_volume_not_known_the_device_number_alone_is_not_another_file() {
        emulatedVolume = false
        unknownVolume = true
        val f = file("Download/doc.docm")
        engine.script[f.name] = MutableList(3) { Answer.Risky }
        scan(f)
        val stored = row(f)!!
        val id = FakeQuarantineFs.identityOf(f)!!
        val back =
            RestoredFileEntity(f.path, sha(f), NOW, QuarantineReason.KNOWN_MALWARE)
                .copy(dev = id.dev + 1, ino = id.ino, size = id.size, mtimeNs = id.mtimeNs, ctimeNs = id.ctimeNs)
        for (same in listOf(true, false)) {
            val ino = if (same) id.ino else id.ino + 1
            results.rows.value += f.path to stored.copy(dev = id.dev + 1, ino = ino, analyzerVersion = 1)
            restored.rows[f.path] = back.copy(ino = ino)
            published.clear()
            engine.hashes.clear()
            scan(f)
            assertEquals("read again", 1, engine.hashes.size)
            assertEquals("its alert, same=$same", if (same) 0 else 1, published.size)
            assertEquals("its restore, same=$same", same, f.path in restored.rows)
        }
    }

    /** What the user restored stays restored after a reboot that gives the phone's storage another number. */
    @Test
    fun another_device_number_ends_no_restore_on_the_phone_s_storage() {
        for (emulated in listOf(true, false)) {
            emulatedVolume = emulated
            val f = file("Download/evil-$emulated.apk")
            val id = FakeQuarantineFs.identityOf(f)!!
            restored.rows[f.path] =
                RestoredFileEntity(f.path, sha(f), NOW, QuarantineReason.KNOWN_MALWARE)
                    .copy(dev = id.dev + 1, ino = id.ino, size = id.size, mtimeNs = id.mtimeNs, ctimeNs = id.ctimeNs)
            scan(f)
            assertEquals("emulated=$emulated", emulated, f.path in restored.rows)
        }
    }

    @Test
    fun a_row_without_identity_is_read_again_once() {
        // A version-4 row (no dev, inode, mtime or ctime), as the 4 to 5 migration leaves it.
        val f = file("Download/a.pdf")
        scan(f)
        results.rows.value += f.path to row(f)!!.copy(dev = null, ino = null, mtimeNs = null, ctimeNs = null)
        engine.analyses.clear()

        scan(f)
        assertEquals(1, engine.analyses.size)
        assertNotNull(row(f)?.ctimeNs)
        scan(f)
        assertEquals("read again once only", 1, engine.analyses.size)
    }

    @Test
    fun a_file_written_just_before_its_read_is_read_again_next_pass() {
        // The racy window: the read starts within 2 s of the file's ctime (the wall clock is now real time).
        wall = System.currentTimeMillis()
        val f = file("Download/a.pdf")
        scan(f)
        assertFalse("a racy row was stored as skippable", row(f)!!.skippable)
        scan(f)
        assertEquals(2, engine.analyses.size)
    }

    @Test
    fun a_file_that_changed_while_it_was_read_is_not_skippable() {
        val f = file("Download/a.pdf")
        // The re-fstat after the read differs from the one before it (the file was touched meanwhile).
        engine.identityAfter = { FakeQuarantineFs.identityOf(it)?.let { id -> id.copy(ctimeNs = id.ctimeNs!! + 1) } }
        scan(f)
        assertFalse(row(f)!!.skippable)
        // Seam I3: read once more in the pass, still changing; left HASHED (never complete).
        assertEquals(2, engine.analyses.size)
        engine.identityAfter = null
        scan(f)
        assertEquals(3, engine.analyses.size)
    }

    /**
     * Audit verdict seam I3: the hash and the analysis must be of one content. A file whose `fstat` after the analysis
     * is not the one before (rewritten in place during the analysis: same dev and inode, another ctime) is never
     * stored complete: read once more in the pass, and still changing it keeps its HASHED row, retried later.
     */
    @Test
    fun a_file_that_keeps_changing_while_it_is_read_is_never_complete() {
        val f = file("Download/a.zip")
        engine.identityAfter = { FakeQuarantineFs.identityOf(it)?.let { id -> id.copy(ctimeNs = id.ctimeNs!! + 1) } }

        scan(f)

        assertEquals(2, engine.analyses.size)
        assertEquals(FileStatus.HASHED, row(f)?.status)
        assertEquals(FileVerdict.UNSCANNED, row(f)?.verdict)
        assertTrue(published.isEmpty())
        // Steady again: the next pass that takes up what is stored completes it.
        engine.identityAfter = null
        now += MINUTE_MS
        scan()
        assertEquals(FileStatus.COMPLETE, row(f)?.status)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
    }

    /**
     * Review F-I3 (the one-byte rewrite loop): a RISK file rewritten with the same bytes while it is read never reads
     * steady, but its hash is the stored final row's: that row and its alert stay, never replaced by a HASHED row.
     */
    @Test
    fun a_risk_file_rewritten_with_the_same_bytes_while_read_keeps_its_risk_and_alert() {
        val f = file("Download/doc.docm")
        engine.script["doc.docm"] = mutableListOf(Answer.Risky, Answer.Risky, Answer.Risky)
        scan(f)
        assertEquals("RISK", row(f)?.alertedKind)
        val final = row(f)!!

        engine.identityAfter = { FakeQuarantineFs.identityOf(it)?.let { id -> id.copy(ctimeNs = id.ctimeNs!! + 1) } }
        // A new analyzer reads it again (a touch would do too, but then it is another file and alerted again).
        version += 1
        now += MINUTE_MS
        scan(f)

        assertEquals(FileVerdict.RISK, row(f)?.verdict)
        assertEquals(final.status, row(f)?.status)
        assertEquals("RISK", row(f)?.alertedKind)
        assertEquals("nothing retracted, nothing posted again", 1, published.size)

        // The touch: the same bytes with a new ctime. The risk and its mark stay (alerted again as another file).
        check(f.setLastModified(f.lastModified() + 1_000))
        now += MINUTE_MS
        scan(f)
        assertEquals(FileVerdict.RISK, row(f)?.verdict)
        assertEquals("RISK", row(f)?.alertedKind)
    }

    // --- R14 GAP-1: bad news is never erased by a read of the same content that is not COMPLETE ---

    /**
     * [f]'s row after a read of its same bytes that was not complete: still the risk of the first read (its verdict,
     * its finding, its alert mark), PARTIAL with this read's [issue], and nothing retracted or posted again.
     */
    private fun assertRiskKept(
        f: File,
        issue: String,
    ) {
        val r = row(f)!!
        assertEquals(FileVerdict.RISK, r.verdict)
        assertEquals(FileStatus.PARTIAL, r.status)
        assertEquals(listOf(EMBEDDED), r.findings)
        assertTrue(r.issues.toString(), issue in r.issues)
        assertEquals("RISK", r.alertedKind)
        assertEquals("nothing retracted, nothing posted again: $published", 1, published.size)
    }

    /** [f] analysed as a risk (alerted), whose later reads answer [then]. */
    private fun riskThen(
        rel: String,
        vararg then: Answer,
    ): File {
        val f = file(rel)
        engine.script[f.name] = mutableListOf(Answer.Risky, *then)
        scan(f)
        assertEquals(FileVerdict.RISK, row(f)?.verdict)
        assertEquals("RISK", row(f)?.alertedKind)
        return f
    }

    /** GAP-1 (a): a risk read in the racy window is read again; the analyzer dies on the same bytes. */
    @Test
    fun gap1_a_racy_re_read_whose_analyzer_dies_keeps_the_risk_and_its_alert() {
        wall = System.currentTimeMillis()
        val f = riskThen("Download/doc.docm", Answer.Fails("analyzer_died"))
        assertFalse(row(f)!!.skippable)

        now += MINUTE_MS
        scan(f)

        assertEquals(2, engine.analyses.size)
        assertRiskKept(f, "analyzer_died")
    }

    /** GAP-1 (b): a new analyzer version reads every risk again; that read fails on the same bytes. */
    @Test
    fun gap1_a_re_read_at_a_new_analyzer_version_that_fails_keeps_the_risk() {
        val f = riskThen("Download/doc.docm", Answer.Fails("analyzer_died"))

        version += 1
        now += MINUTE_MS
        scan(f)

        assertRiskKept(f, "analyzer_died")
        assertEquals(version, row(f)?.analyzerVersion)
        // Within the limits that exist: a death is not read again until the file changes.
        scan(f)
        assertEquals(2, engine.analyses.size)
    }

    /** GAP-1 (c): a time limit with nothing found on the same bytes is no all-clear. */
    @Test
    fun gap1_a_time_limit_with_no_findings_on_the_same_content_keeps_the_risk() {
        val f = riskThen("Download/doc.docm", Answer.ContainerOf(2, listOf("time_limit")))

        version += 1
        now += MINUTE_MS
        scan(f)

        assertRiskKept(f, "time_limit")
    }

    /** GAP-1: an APK of high risk keeps its level, reasons and trackers through a read that fails. */
    @Test
    fun gap1_a_high_risk_apk_keeps_its_level_through_a_read_that_fails() {
        val f = file("Download/app.apk")
        val risk = Risk(RiskLevel.HIGH, "H1", listOf(RiskReason.OVERLAY))
        val apk = Answer.Apk(risk, listOf("com.example.ads"))
        engine.script["app.apk"] = mutableListOf(apk, Answer.Fails("analyzer_died"))
        scan(f)
        assertEquals(FileVerdict.RISK, row(f)?.verdict)

        version += 1
        now += MINUTE_MS
        scan(f)

        val r = row(f)!!
        assertEquals(FileVerdict.RISK, r.verdict)
        assertEquals(FileStatus.PARTIAL, r.status)
        assertEquals(listOf(FileFinding("apk_high_risk", null)), r.findings)
        assertEquals("HIGH", r.apkRisk)
        assertEquals(listOf("OVERLAY"), r.apkReasons)
        assertEquals(listOf("com.example.ads"), r.apkTrackers)
        assertEquals("RISK", r.alertedKind)
        assertEquals(1, published.size)
    }

    /**
     * GAP-1, across a process death: the process dies between step 1 and the final row (step 1's row stored), then a
     * new queue reads the same bytes and the analysis fails. Neither the stored step-1 row nor the final row says less.
     */
    @Test
    fun gap1_a_death_between_step_one_and_the_final_row_then_a_failed_analysis_keeps_the_risk() {
        val f = riskThen("Download/doc.docm")
        version += 1
        now += MINUTE_MS
        engine.during[f.name] = { throw Cut("analysis") }
        try {
            scan(f)
            fail("the cut did not happen")
        } catch (_: Cut) {
            // The process "died".
        }
        val stepOne = row(f)!!
        assertEquals(FileStatus.HASHED, stepOne.status)
        assertEquals("step 1 wrote over the risk", FileVerdict.RISK, stepOne.verdict)
        assertEquals(listOf(EMBEDDED), stepOne.findings)
        assertEquals("RISK", stepOne.alertedKind)

        engine.during.remove(f.name)
        engine.script[f.name] = mutableListOf(Answer.Fails("analyzer_died"))
        now += MINUTE_MS
        scan(f, q = queue())

        assertRiskKept(f, "analyzer_died")
    }

    /**
     * GAP-1 and the API 34 case (H-E): a freshly written risk read again in the racy window kills
     * the analyzer, and once more outside it (two deaths at most); the row is skippable then, and no third read comes.
     */
    @Test
    fun gap1_two_deaths_for_a_fresh_risk_lose_no_bad_news_and_bring_no_third() {
        wall = System.currentTimeMillis()
        val f = riskThen("Download/doc.docm", Answer.Fails("analyzer_died"))

        now += MINUTE_MS
        scan(f)
        assertRiskKept(f, "analyzer_died")
        assertFalse(row(f)!!.skippable)

        wall = System.currentTimeMillis() + HOUR_MS
        now += MINUTE_MS
        scan(f)
        assertRiskKept(f, "analyzer_died")
        assertTrue(row(f)!!.skippable)

        now += MINUTE_MS
        scan(f)
        assertEquals("one risky read and two deaths, no third", 3, engine.analyses.size)
        assertRiskKept(f, "analyzer_died")
    }

    /** GAP-1: a COMPLETE read of the same bytes with nothing found does withdraw the risk, and its alert retires. */
    @Test
    fun gap1_a_complete_re_read_with_no_findings_withdraws_the_risk_and_retires_its_alert() {
        val f = riskThen("Download/doc.docm", Answer.Clean)
        // The sink answers a withdrawal as one.
        publishAnswer = Published.RETIRED

        version += 1
        now += MINUTE_MS
        scan(f)

        val r = row(f)!!
        assertEquals(FileVerdict.NO_MATCH, r.verdict)
        assertEquals(FileStatus.COMPLETE, r.status)
        assertTrue(r.findings.isEmpty())
        assertNull("the alert was not retired", r.alertedKind)
        assertEquals(2, published.size)
        assertEquals(FileVerdict.NO_MATCH, published.last().first?.verdict)
    }

    /** GAP-1: other bytes at the path are other content: a failed read of them is what it is, as before. */
    @Test
    fun gap1_other_content_after_a_risk_is_read_as_before() {
        val f = riskThen("Download/doc.docm", Answer.Fails("analyzer_died"))
        f.writeText("other bytes")
        publishAnswer = Published.RETIRED
        var stepOne: FileScanResultEntity? = null
        engine.during[f.name] = { stepOne = results.get(f.path) }

        now += MINUTE_MS
        scan(f)

        assertEquals(FileVerdict.UNSCANNED, stepOne?.verdict)
        assertTrue(stepOne!!.findings.isEmpty())
        val r = row(f)!!
        assertEquals(sha(f), r.sha256)
        assertEquals(FileVerdict.UNSCANNED, r.verdict)
        assertEquals(FileStatus.FAILED, r.status)
        assertTrue(r.findings.isEmpty())
        assertNull("the alert of other content stayed", r.alertedKind)
    }

    /** GAP-1 (review-ra M-4): the analyzer away after step 1 (put back) leaves step 1's row with the risk. */
    @Test
    fun gap1_a_read_put_back_for_the_analyzer_away_keeps_the_risk_in_its_step_one_row() {
        // Put back once in the pass, then left with step 1's row for the next pass.
        val away = Answer.Fails("analyzer_unavailable")
        val f = riskThen("Download/doc.docm", away, away, Answer.Risky)

        version += 1
        now += MINUTE_MS
        scan(f)

        val r = row(f)!!
        assertEquals(FileStatus.HASHED, r.status)
        assertEquals(FileVerdict.RISK, r.verdict)
        assertEquals(listOf(EMBEDDED), r.findings)
        assertEquals("RISK", r.alertedKind)
        assertEquals(1, published.size)
        assertTrue("a HASHED row is retried", FileScanRules.mustRetry(r, listNow = true, now))

        // The analyzer back: read again, the risk stays a risk, nothing retracted.
        now += MINUTE_MS
        scan(f)
        assertEquals(FileStatus.COMPLETE, row(f)?.status)
        assertEquals(FileVerdict.RISK, row(f)?.verdict)
        assertEquals(1, published.size)
    }

    /**
     * GAP-1 (review-ra M-4): a known match with a finding whose move failed keeps both through step 1 of its retry, and
     * its failed moves are still counted there.
     */
    @Test
    fun gap1_step_one_of_a_known_match_with_findings_keeps_them_and_counts_its_failed_moves() {
        val f = knownMalware("Download/evil.docm")
        engine.script[f.name] = mutableListOf(Answer.Risky)
        fs.free = 0
        scan(f)
        assertEquals(MoveFailure.NO_SPACE, row(f)?.moveFailure)
        assertEquals(1, row(f)?.shortReads)
        var stepOne: FileScanResultEntity? = null
        engine.during[f.name] = { stepOne = results.get(f.path) }

        now += MINUTE_MS
        scan(f)

        assertEquals(FileStatus.HASHED, stepOne?.status)
        assertEquals(FileVerdict.KNOWN_MALWARE, stepOne?.verdict)
        assertEquals(listOf(EMBEDDED), stepOne?.findings)
        assertEquals("the failed moves at this content", 1, stepOne?.shortReads)
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        assertEquals(2, row(f)?.shortReads)
    }

    // --- Review-ra M-1: a known match is the list's word, only when the list was asked ---

    /** [rel], a known match whose move fails (NOT_MOVED, alerted), whose later analyses die. */
    private fun notMovedMatch(rel: String): File {
        val f = knownMalware(rel)
        engine.script[f.name] = mutableListOf(Answer.Clean, Answer.Fails("analyzer_died"))
        fs.free = 0
        scan(f)
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        assertEquals(MoveFailure.NO_SPACE, row(f)?.moveFailure)
        assertEquals("NOT_MOVED", row(f)?.alertedKind)
        assertEquals(1, published.size)
        return f
    }

    /** [f]'s row and alert after a retry whose hash step did not ask the list that gave the match: as they were. */
    private fun assertMatchKept(f: File) {
        val r = row(f)!!
        assertEquals(FileVerdict.KNOWN_MALWARE, r.verdict)
        assertEquals(MoveFailure.NO_SPACE, r.moveFailure)
        assertEquals("NOT_MOVED", r.alertedKind)
        assertEquals("nothing retracted, nothing posted again: $published", 1, published.size)
        assertTrue(f.exists())
    }

    /** A loaded list, not older than the one that matched, does not know the hash: the match is withdrawn. */
    @Test
    fun m1_a_list_asked_that_no_longer_knows_the_hash_withdraws_the_match() {
        val f = notMovedMatch("Download/evil.apk")
        publishAnswer = Published.RETIRED
        engine.known.clear()
        listAt = LIST_AT + DAY_MS / 1000

        now += MINUTE_MS
        scan(f)

        val r = row(f)!!
        assertEquals(FileVerdict.UNSCANNED, r.verdict)
        assertEquals(FileStatus.FAILED, r.status)
        assertNull(r.moveFailure)
        assertNull("the alert was not retired", r.alertedKind)
        assertEquals(LIST_AT + DAY_MS / 1000, r.hashesListAtUnix)
    }

    /**
     * A retry with the list unavailable (the hash step compared with no list) and a read that is not COMPLETE:
     * «not known» is no answer. Step 1's row and the final row stay the known match, its move failure and its alert.
     */
    @Test
    fun m1_a_retry_with_the_list_unavailable_keeps_the_not_moved_match_and_its_alert() {
        val f = notMovedMatch("Download/evil.apk")
        engine.hashesLoaded = false
        var stepOne: FileScanResultEntity? = null
        engine.during[f.name] = { stepOne = results.get(f.path) }

        now += MINUTE_MS
        scan(f)

        assertEquals("step 1 dropped the match", FileVerdict.KNOWN_MALWARE, stepOne?.verdict)
        assertEquals("NOT_MOVED", stepOne?.alertedKind)
        assertMatchKept(f)
        assertTrue("no_hash_list" in row(f)!!.issues)
        assertNotEquals(FileStatus.COMPLETE, row(f)?.status)
    }

    /** While the list cannot be asked, the match that is kept is not copied again once its retries are used up. */
    @Test
    fun a_kept_match_with_its_retries_used_up_is_not_moved_at_every_pass() {
        val f = notMovedMatch("Download/evil.apk")
        runBlocking { results.upsert(row(f)!!.copy(shortReads = FileScanRules.MOVE_RETRIES + 1)) }
        val before = row(f)!!
        engine.hashesLoaded = false
        listAt = LIST_AT + 1 // installed, and it cannot be loaded: the row is never «compared with the list of now»
        cutter.steps.clear()
        val alerts = published.size
        repeat(3) {
            now += MINUTE_MS
            scan(f)
        }
        assertFalse("copied again", "row MOVING" in cutter.steps)
        assertMatchKept(f)
        assertEquals(before.moveFailure, row(f)?.moveFailure)
        assertEquals(before.shortReads, row(f)?.shortReads)
        assertEquals("nothing new to say", alerts, published.size)
    }

    /** A list older than the one that gave the match is not asked either: the match stays. */
    @Test
    fun m1_a_read_against_an_older_list_keeps_the_not_moved_match_and_its_alert() {
        val f = notMovedMatch("Download/evil.apk")
        engine.known.clear()
        listAt = LIST_AT - DAY_MS / 1000

        now += MINUTE_MS
        scan(f)

        assertMatchKept(f)
        assertNotEquals(FileStatus.COMPLETE, row(f)?.status)
    }

    /**
     * A COMPLETE read against a loaded list older than the one that gave the match, which does not know
     * the hash: that list was not asked. The known match stays (PARTIAL, its move failure and mark), never «Sin
     * coincidencias».
     */
    @Test
    fun m1_a_complete_read_against_an_older_list_keeps_the_not_moved_match_never_a_no_match() {
        val f = notMovedMatch("Download/evil.apk")
        engine.script[f.name] = mutableListOf(Answer.Clean)
        engine.known.clear()
        listAt = LIST_AT - DAY_MS / 1000

        now += MINUTE_MS
        scan(f)

        assertEquals(2, engine.analyses.size)
        assertMatchKept(f)
        assertEquals(FileStatus.PARTIAL, row(f)?.status)
        // With the older list's date, its next read would take the match back.
        assertEquals("the date of the list that matched", LIST_AT, row(f)?.hashesListAtUnix)

        now += MINUTE_MS
        engine.script[f.name] = mutableListOf(Answer.Clean)
        // Its moves are spent: nothing but the list could ask for another read.
        runBlocking { results.upsert(row(f)!!.copy(shortReads = FileScanRules.MOVE_RETRIES + 1)) }
        scan(f)
        assertMatchKept(f)
        assertEquals("and nothing is read again for that list", 2, engine.analyses.size)

        listAt = LIST_AT
        runBlocking { results.upsert(row(f)!!.copy(hashesListAtUnix = LIST_AT - 1)) }
        engine.script[f.name] = mutableListOf(Answer.Clean)
        now += MINUTE_MS
        scan(f)
        assertEquals("one that is not older does", FileVerdict.NO_MATCH, row(f)?.verdict)
    }

    /** A restored known match (its row has no list date) yields to a loaded list that does not know it. */
    @Test
    fun m1_a_restored_match_without_a_list_date_yields_to_a_loaded_list() {
        val f = knownMalware("Download/evil.apk")
        scan(f)
        val held = quarantined().single()
        runBlocking { quarantine().restore(held.id) } as RestoreResult.Restored
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        assertNull("a restored row has no list date", row(f)?.hashesListAtUnix)
        engine.known.clear()
        engine.script[f.name] = mutableListOf(Answer.Fails("analyzer_died"))

        now += MINUTE_MS
        scan(f)

        val r = row(f)!!
        assertEquals(FileVerdict.UNSCANNED, r.verdict)
        assertEquals(FileStatus.FAILED, r.status)
        assertEquals(LIST_AT, r.hashesListAtUnix)
        assertTrue(f.exists())
        assertTrue(quarantined().isEmpty())
    }

    /** Seam I3: changed once while it was read, it is read again in the same pass and stored complete then. */
    @Test
    fun a_file_changed_once_while_it_was_read_is_read_again() {
        val f = file("Download/a.zip")
        var changes = 1
        engine.identityAfter = { f2 ->
            val id = FakeQuarantineFs.identityOf(f2)!!
            if (changes-- > 0) id.copy(ctimeNs = id.ctimeNs!! + 1) else id
        }

        scan(f)

        assertEquals(2, engine.analyses.size)
        assertEquals(FileStatus.COMPLETE, row(f)?.status)
    }

    // --- Not opened is silent only when the file is gone ---

    /** A failure row of a file that is there and was not read: the existing unreadable class, never «unchanged». */
    private fun assertNotRead(f: File) {
        val r = row(f)!!
        assertEquals(FileVerdict.UNSCANNED, r.verdict)
        assertEquals(FileStatus.FAILED, r.status)
        assertEquals(listOf("unreadable"), r.issues)
        assertNull(r.sha256)
        assertTrue("retried", FileScanRules.mustRetry(r, listNow = true, NOW))
    }

    @Test
    fun an_open_refused_with_an_older_no_match_row_leaves_a_failure_row() {
        val f = file("Download/a.pdf")
        scan(f)
        assertEquals(FileStatus.COMPLETE, row(f)?.status)
        engine.refused += f.name

        scan(f)

        assertNotRead(f)
    }

    @Test
    fun an_open_refused_with_no_row_leaves_a_failure_row() {
        val f = file("Download/a.pdf")
        engine.refused += f.name

        scan(f)

        assertNotRead(f)
    }

    /** The open threw because the file is gone (its folder listed again without it): silent, no row. */
    @Test
    fun a_file_gone_between_the_listing_and_the_open_leaves_no_row() {
        val f = file("Download/a.pdf")
        f.delete()

        scan(f)

        assertNull(row(f))
        assertTrue(published.isEmpty())
    }

    /**
     * Re-review-3 m-1 (its probe): the file went with its folder. The folder cannot be listed, so its absence is
     * established climbing up to the root, as the full scan's forgetting does: silent, no row.
     */
    @Test
    fun a_file_gone_with_its_folder_leaves_no_row() {
        val f = file("Download/sub/a.pdf")
        f.parentFile!!.deleteRecursively()

        scan(f)

        assertNull(row(f))
        assertTrue(published.isEmpty())
    }

    /** Bad news is kept: an older risk row whose file cannot be opened stays a risk. */
    @Test
    fun an_open_refused_keeps_an_older_risk_row() {
        val f = file("Download/doc.docm")
        engine.script[f.name] = mutableListOf(Answer.Risky)
        scan(f)
        val risk = row(f)!!
        assertEquals(FileVerdict.RISK, risk.verdict)
        engine.refused += f.name

        scan(f)

        assertEquals(risk, row(f))
    }

    /** The second open (a file changed while it was read) refused: a failure row too, not the first try's HASHED. */
    @Test
    fun a_second_open_refused_leaves_a_failure_row() {
        val f = file("Download/a.zip")
        var changes = 1
        engine.identityAfter = { f2 ->
            val id = FakeQuarantineFs.identityOf(f2)!!
            if (changes-- > 0) {
                engine.refused += f2.name
                id.copy(ctimeNs = id.ctimeNs!! + 1)
            } else {
                id
            }
        }

        scan(f)

        assertNotRead(f)
    }

    /**
     * Re-review-3 m-2: a new list knows the stored hash of a file that cannot be opened now. Bad
     * news may be old: it ends as a known match not moved (the existing state, its text «No se pudo mover. Puede
     * que el archivo siga donde estaba.» and its retry limits), its hash kept, never a generic failure without it.
     */
    @Test
    fun a_new_list_that_knows_the_hash_of_a_file_that_cannot_be_opened_keeps_it_a_known_match_not_moved() {
        val f = file("Download/evil.apk", "MALWARE")
        scan(f)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
        engine.known += sha(f)
        engine.refused += f.name
        listAt = LIST_AT + 1

        runBlocking { queue().rematchStored() }

        val kept = row(f)!!
        assertEquals(FileVerdict.KNOWN_MALWARE, kept.verdict)
        assertEquals("the hash the list knows is kept", sha(f), kept.sha256)
        assertEquals(MoveFailure.OTHER, kept.moveFailure)
        assertEquals(LIST_AT + 1, kept.hashesListAtUnix)
        assertTrue(f.exists())
        val alerted = published.map { it.first?.verdict }
        assertEquals("alerted once, as a match not moved", listOf(FileVerdict.KNOWN_MALWARE), alerted)
    }

    /** Route S: an entry the new list knows, in a container that cannot be opened now; its entries are kept. */
    @Test
    fun route_s_an_entry_the_new_list_knows_in_a_container_that_cannot_be_opened_keeps_it_a_known_match() {
        val stored = FakeFileRows(results)
        fileRows = stored
        val f = containerThenNewList("Documents/a.zip")
        val sha = row(f)!!.sha256!!
        engine.known += entryHash(2)
        engine.refused += f.name

        runBlocking { queue().rematchStored() }

        val kept = row(f)!!
        assertEquals(FileVerdict.KNOWN_MALWARE, kept.verdict)
        assertEquals(sha, kept.sha256)
        assertEquals(MoveFailure.OTHER, kept.moveFailure)
        assertEquals("its entry hashes are written again with it", 2, stored.storedFor(f.path, sha)?.size)
    }

    /** Such a match is tried again on its own within the existing bound of failed moves, then waits. */
    @Test
    fun a_known_match_that_cannot_be_opened_is_tried_again_within_the_move_bound() {
        val f = file("Download/evil.apk", "MALWARE")
        scan(f)
        engine.known += sha(f)
        engine.refused += f.name
        listAt = LIST_AT + 1
        runBlocking { queue().rematchStored() }
        engine.opens.clear()

        idlePassesLater(FileScanRules.MOVE_RETRIES + 3)

        assertEquals(
            "tried again on its own exactly ${FileScanRules.MOVE_RETRIES} times",
            FileScanRules.MOVE_RETRIES,
            engine.opens.count { it == f.path },
        )
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        assertEquals("one alert, the reason did not change", 1, published.size)
    }

    /** Seam I3: the `fstat` after the analysis could not be read: not verifiable, so never stored complete. */
    @Test
    fun a_file_whose_identity_cannot_be_read_after_it_is_never_complete() {
        val f = file("Download/a.zip")
        engine.noIdentityAfter = true

        scan(f)

        assertEquals(FileStatus.HASHED, row(f)?.status)
        assertTrue(published.isEmpty())
    }

    @Test
    fun off_an_emulated_volume_a_changed_file_is_hashed_and_analysed_again() {
        emulatedVolume = false
        val f = file("Download/a.pdf", "first content")
        scan(f)
        // All five stored values would still match a forged file on vfat: never trusted there.
        rewriteKeepingMtime(f, "other content")
        val forged = FakeQuarantineFs.identityOf(f)!!
        val stored = row(f)!!.copy(dev = forged.dev, ino = forged.ino, mtimeNs = forged.mtimeNs)
        results.rows.value += f.path to stored.copy(ctimeNs = forged.ctimeNs)

        scan(f)

        assertEquals(2, engine.hashes.size)
        assertEquals(2, engine.analyses.size)
        assertEquals(sha("other content".toByteArray()), row(f)?.sha256)
    }

    @Test
    fun off_an_emulated_volume_the_same_content_is_hashed_but_not_analysed_again() {
        emulatedVolume = false
        val f = file("Download/a.pdf")
        scan(f)
        val result = scan(f)
        assertEquals("the hash is always computed again", 2, engine.hashes.size)
        assertEquals("the analysis of the same content is not", 1, engine.analyses.size)
        assertEquals(PassResult(1, 0, 0, false), result)
    }

    @Test
    fun an_unknown_volume_counts_as_not_emulated() {
        val f = File("/storage/1234-5678/Download/a.pdf")
        assertFalse(FileIdentities.emulated(f) { null })
        assertFalse(FileIdentities.emulated(f) { error("no StorageManager") })
        assertFalse(FileIdentities.emulated(f) { false })
        assertTrue(FileIdentities.emulated(f) { true })
        // Neither is a volume not known one of a card.
        assertEquals(null, FileIdentities.volume(f) { null })
        assertEquals(null, FileIdentities.volume(f) { error("no StorageManager") })
        assertEquals(false, FileIdentities.volume(f) { false })
    }

    @Test
    fun reading_a_row_again_never_moves_a_restored_file_nor_repeats_an_alert() {
        // The migration's forced read: a restored known match and an alerted (or dismissed) risk.
        val match = knownMalware("Download/evil.apk")
        restored.rows[match.path] = RestoredFileEntity(match.path, sha(match), NOW, QuarantineReason.KNOWN_MALWARE)
        val risk = file("Download/doc.docm")
        engine.script["doc.docm"] = mutableListOf(Answer.Risky)
        scan(match, risk)
        assertEquals("RISK", row(risk)?.alertedKind)
        published.clear()
        for (f in listOf(match, risk)) {
            results.rows.value += f.path to row(f)!!.copy(dev = null, ino = null, mtimeNs = null, ctimeNs = null)
        }
        engine.analyses.clear()

        scan(match, risk)

        assertEquals("both read again", 2, engine.analyses.size)
        assertTrue(match.exists())
        assertTrue(quarantined().isEmpty())
        assertTrue("an alert was posted again: $published", published.isEmpty())
        assertEquals("RISK", row(risk)?.alertedKind)
    }

    @Test
    fun container_rescanned_after_new_list() {
        val zip = file("Download/a.zip")
        val plain = file("Download/b.pdf")
        engine.script["a.zip"] = mutableListOf(Answer.Container)
        scan(zip, plain)
        assertEquals(2, row(zip)?.entries)
        assertEquals(LIST_AT, row(zip)?.hashesListAtUnix)

        listAt = LIST_AT + 1
        scan(zip, plain)

        assertEquals(listOf("a.zip", "b.pdf", "a.zip"), engine.analyses)
        assertEquals(LIST_AT + 1, row(zip)?.hashesListAtUnix)
    }

    @Test
    fun failed_row_with_empty_issues_is_retried() {
        val f = file("Download/a.pdf")
        scan(f)
        // A status this version does not know reads as FAILED, and a known one never has no issue [N19].
        results.rows.value += f.path to row(f)!!.copy(status = FileStatus.FAILED, verdict = FileVerdict.UNSCANNED)
        scan(f)
        assertEquals(2, engine.analyses.size)
    }

    @Test
    fun unknown_verdict_with_known_status_is_rescanned() {
        // Task 4 review, M3: an unknown verdict reads as UNSCANNED; with a COMPLETE status the row must be redone.
        val f = file("Download/a.pdf")
        scan(f)
        results.rows.value += f.path to row(f)!!.copy(verdict = FileVerdict.UNSCANNED)
        scan(f)
        assertEquals(2, engine.analyses.size)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
    }

    @Test
    fun retryable_failures_are_retried_without_changes() {
        val f = file("Download/a.pdf")
        engine.script["a.pdf"] = mutableListOf(Answer.Fails("engine_unavailable"))
        scan(f)
        engine.script.clear()
        scan(f)
        assertEquals(2, engine.analyses.size)
        assertEquals(FileStatus.COMPLETE, row(f)?.status)
        // A row without a list is retried only once there is one.
        engine.hashesLoaded = false
        listAt = null
        f.writeText("changed")
        scan(f)
        assertEquals(PARTIAL_NO_LIST, row(f)!!.status to row(f)!!.issues)
        scan(f)
        assertEquals("retried with no list to use", 3, engine.analyses.size)
        engine.hashesLoaded = true
        listAt = LIST_AT
        scan(f)
        assertEquals(4, engine.analyses.size)
    }

    @Test
    fun analyzer_timeout_not_retried_until_changed() {
        val f = file("Download/slow.zip")
        engine.script["slow.zip"] = mutableListOf(Answer.Fails("analyzer_timeout"))
        scan(f)
        scan(f)
        assertEquals(1, engine.analyses.size)
    }

    @Test
    fun browser_temp_names_skipped() {
        val temps =
            listOf("a.crdownload", "b.part", "c.partial", "d.download", "e.tmp", ".pending-1-f.apk", ".trashed-1-g")
                .map { file("Download/$it") } + file("Download/H.TMP")
        val real = file("Download/real.apk")

        val result = scan(*(temps + real).toTypedArray())

        assertEquals(listOf(real.path), engine.opens)
        assertEquals(1, result.examined)
        assertEquals(setOf(real.path), results.rows.value.keys)
    }

    private val temporaryNames =
        listOf("a.crdownload", "b.part", "c.partial", "d.download", "e.tmp", ".pending-1-f.apk", "H.TMP")

    private fun full(
        vararg files: File,
        q: FileScanQueue = queue(),
    ): PassResult = runBlocking { q.scanPaths(files.map { it.path }, ScanCause.FULL) }

    /** A temporary name unchanged for a day is an abandoned or a disguised file: the full scan reads it. */
    @Test
    fun a_temporary_name_unchanged_for_a_day_is_read_by_the_full_scan() {
        val temps = temporaryNames.map { file("Download/$it") }
        val evil = knownMalware("Download/evil.tmp")
        wall = System.currentTimeMillis() + 25 * HOUR_MS

        val result = full(*(temps + evil).toTypedArray())

        assertEquals((temps + evil).map { it.path }, engine.opens)
        assertEquals(temps.size + 1, result.examined)
        assertFalse("a known match was left in its place", evil.exists())
        assertEquals(QuarantineState.HELD, quarantined().single().state)
    }

    /** One that changed within the day is a download in progress; only the full scan reads the old ones. */
    @Test
    fun a_temporary_name_is_left_alone_while_recent_and_by_the_watch() {
        val temps = temporaryNames.map { file("Download/$it") }.toTypedArray()
        wall = System.currentTimeMillis() + 23 * HOUR_MS
        assertEquals(0, full(*temps).examined)
        wall = System.currentTimeMillis() + 25 * HOUR_MS
        for (cause in listOf(ScanCause.WATCH, ScanCause.RECOVERY, ScanCause.PERIODIC)) {
            assertEquals(0, runBlocking { queue().scanPaths(temps.map { it.path }, cause) }.examined)
        }
        assertTrue(engine.opens.isEmpty())
        assertTrue(results.rows.value.isEmpty())
    }

    /** What is in Android's trash stays out, however old. */
    @Test
    fun the_trash_is_never_read_by_the_full_scan() {
        val trashed = arrayOf(file("Download/.trashed-1-g.apk"), file("Download/.Trashed-2-h.part"))
        wall = System.currentTimeMillis() + 1_000 * HOUR_MS
        assertEquals(0, full(*trashed).examined)
        assertTrue(engine.opens.isEmpty())
    }

    /** A date that cannot be read, or that is days ahead, never keeps a temporary name out of the full scan. */
    @Test
    fun a_temporary_name_with_no_date_to_trust_is_read_by_the_full_scan() {
        val f = file("Download/a.part")
        stampOf = { null }
        assertEquals(1, full(f).examined)
        stampOf = FakeQuarantineFs::identityOf
        wall = System.currentTimeMillis() - 48 * HOUR_MS
        assertEquals(1, full(f).examined)
    }

    /** Both dates must be of the last day for it to be left: a change of permissions moves only one of them. */
    @Test
    fun a_temporary_name_is_left_only_while_both_its_dates_are_recent() {
        val f = file("Download/a.part")
        val now = 1_790_000_000_000L
        wall = now
        val day = 24 * HOUR_MS
        // How long ago: the ctime (null: none), the mtime; and whether the full scan reads it.
        val cases =
            listOf(
                Triple(0L, 3 * day, true),
                Triple(3 * day, 0L, true),
                Triple(HOUR_MS, HOUR_MS, false),
                Triple(0L, -2 * day, true),
                Triple(-2 * day, 0L, true),
                Triple(0L, -HOUR_MS, false),
                Triple(null, HOUR_MS, false),
                Triple(null, 3 * day, true),
            )
        for ((ctime, mtime, read) in cases) {
            results.rows.value = emptyMap()
            stampOf = {
                FakeQuarantineFs.identityOf(it)?.copy(
                    ctimeNs = ctime?.let { ago -> (now - ago) * 1_000_000 },
                    mtimeMs = now - mtime,
                )
            }
            assertEquals("$ctime, $mtime", if (read) 1 else 0, full(f).examined)
        }
    }

    /** A stored temporary name is taken up again as any other row, and its good result goes once it changes. */
    @Test
    fun a_stored_temporary_name_follows_its_file() {
        val f = file("Download/a.part")
        wall = System.currentTimeMillis() + 25 * HOUR_MS
        full(f)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
        // A new list knows its stored hash: the match is moved, though nobody offers its path.
        engine.known += sha(f)
        listAt = LIST_AT + 1
        runBlocking { queue().rematchStored() }
        assertFalse("a stored match was left in its place", f.exists())

        val g = file("Download/b.part")
        wall = System.currentTimeMillis() + 25 * HOUR_MS
        full(g)
        assertEquals(FileVerdict.NO_MATCH, row(g)?.verdict)
        g.writeText("the download goes on")
        wall = System.currentTimeMillis() + HOUR_MS
        scan(g)
        assertNull("an old result speaks for new bytes", row(g))
    }

    /** Another device number alone is not another file, on the phone's storage. */
    @Test
    fun a_stored_temporary_name_outlives_another_device_number_on_the_phone_s_storage() {
        for (emulated in listOf(true, false)) {
            emulatedVolume = emulated
            val f = file("Download/$emulated.part")
            wall = System.currentTimeMillis() + 25 * HOUR_MS
            full(f)
            val stored = row(f)!!
            results.rows.value += f.path to stored.copy(dev = stored.dev!! + 1)
            wall = System.currentTimeMillis() + HOUR_MS
            scan(f)
            assertEquals("emulated=$emulated", emulated, row(f) != null)
        }
    }

    /** A file EgtKorin put back is whole: it is read, whatever its name and however recent. */
    @Test
    fun a_restored_temporary_name_is_read_at_once() {
        val f = file("Download/back.part")
        val read = row(f.path, FileVerdict.UNSCANNED, sha256 = sha(f))
        results.rows.value +=
            f.path to read.copy(status = FileStatus.HASHED, analyzerVersion = FileScanRules.NO_ANALYZER)
        scan(f)
        assertEquals(listOf(f.path), engine.opens)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
    }

    /** Bad news about a temporary name is not lowered because the file changed: the next full scan decides. */
    @Test
    fun a_stored_risk_of_a_temporary_name_stays_when_the_file_changes() {
        val f = file("Download/a.part")
        engine.script["a.part"] = mutableListOf(Answer.Risky)
        wall = System.currentTimeMillis() + 25 * HOUR_MS
        full(f)
        f.writeText("changed")
        wall = System.currentTimeMillis() + HOUR_MS
        scan(f)
        assertEquals(FileVerdict.RISK, row(f)?.verdict)
    }

    @Test
    fun own_private_dir_never_scanned() {
        val own = File(privateDir, "files/report.apk").apply { parentFile!!.mkdirs() }.also { it.writeText("x") }
        engine.known += sha(own)
        val sneaky = File(shared, "Download/../Android/media/io.github.egt17baa.egtkorin/files/report.apk")

        val result = scan(own, sneaky)

        assertTrue(engine.opens.isEmpty())
        assertEquals(0, result.examined)
        assertTrue(own.exists())
        assertTrue(results.rows.value.isEmpty())
    }

    @Test
    fun module_off_or_no_access_does_nothing() {
        val f = knownMalware("Download/evil.apk")
        results.rows.value += "/old" to row("/old", FileVerdict.RISK, sha256 = "11".repeat(32))
        engine.known += "11".repeat(32)
        for (setup in listOf({ settings.value = Settings(filesEnabled = false) }, { granted = false })) {
            settings.value = Settings(filesEnabled = true)
            granted = true
            setup()
            val q = queue()
            assertEquals(PassResult(0, 0, 0, false, ran = false), scan(f, q = q))
            assertEquals(0, runBlocking { q.rematchStored() })
            assertNull(runBlocking { q.moveByUser("/old", "11".repeat(32)) })
        }
        assertTrue(engine.opens.isEmpty())
        assertTrue(f.exists())
        assertEquals(setOf("/old"), results.rows.value.keys)
        assertTrue(quarantined().isEmpty())
        assertTrue(published.isEmpty())
    }

    @Test
    fun cancel_between_files_keeps_written_rows() {
        val a = file("Download/a.pdf")
        val b = file("Download/b.pdf")
        val c = file("Download/c.pdf")
        val inB = CompletableDeferred<Unit>()
        engine.during["b.pdf"] = {
            inB.complete(Unit)
            kotlinx.coroutines.awaitCancellation()
        }
        runBlocking {
            val pass = async(Dispatchers.IO) { queue().scanPaths(listOf(a, b, c).map { it.path }, ScanCause.FULL) }
            withTimeout(TIMEOUT_MS) { inB.await() }
            pass.cancel()
            try {
                pass.await()
                fail("the pass was not cancelled")
            } catch (_: CancellationException) {
                // Expected.
            }
        }
        assertEquals(FileStatus.COMPLETE, row(a)?.status)
        // b keeps its hash row (step 1); c was never started.
        assertEquals(FileStatus.HASHED, row(b)?.status)
        assertNull(row(c))
        assertFalse(c.path in engine.opens)
    }

    @Test
    fun killed_before_move_is_moved_on_next_pass() {
        val f = knownMalware("Download/evil.apk")
        // The process dies as the move starts: the final row is stored, nothing is in the quarantine.
        cutter.cutAt = "mkdirs"
        try {
            scan(f)
            fail("the cut did not happen")
        } catch (_: Cut) {
            // The process "died".
        }
        cutter.disarm()
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        assertNull(row(f)?.moveFailure)
        assertTrue(f.exists())

        scan(f)

        assertFalse(f.exists())
        assertEquals(1, quarantined().size)
        assertNull(row(f))
    }

    // --- The watchers' queue ---

    @Test
    fun burst_over_10000_falls_back_to_recovery() {
        val scheduler = TestCoroutineScheduler()
        val q = queue(StandardTestDispatcher(scheduler))
        repeat(10_000) { assertTrue(q.offer("/storage/Download/f$it")) }
        // Already pending: still accepted, nothing added.
        assertTrue(q.offer("/storage/Download/f9999"))
        assertFalse("a full queue said it took the path", q.offer("/storage/Download/one-more"))
    }

    @Test
    fun offer_deduplicates_by_path_and_drains() {
        val a = file("Download/a.pdf")
        val b = file("Download/b.pdf")
        val scheduler = TestCoroutineScheduler()
        val q = queue(StandardTestDispatcher(scheduler))
        assertTrue(q.offer(a.path))
        assertTrue(q.offer(a.path))
        assertTrue(q.offer(b.path))
        scheduler.advanceUntilIdle()
        assertEquals(listOf(a.path, b.path), engine.opens)
        assertEquals(setOf(a.path, b.path), results.rows.value.keys)
        assertTrue("the idle queue kept the engine's context", engine.releases > 0)
    }

    // --- «Pausar» of the app queue [D5-M6] ---

    @Test
    fun file_call_stopped_by_app_release_is_put_back() {
        val f = file("Download/a.zip")
        // The app queue's «Pausar» releases the shared analyzer: this file's call ends as analyzer_unavailable.
        engine.script["a.zip"] = mutableListOf(Answer.Fails("analyzer_unavailable"), Answer.Clean)

        val result = scan(f)

        assertEquals(2, engine.analyses.size)
        assertEquals(FileStatus.COMPLETE, row(f)?.status)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
        assertEquals(1, result.written)
    }

    @Test
    fun analyzer_still_unavailable_is_never_stored_as_failed() {
        val f = file("Download/a.zip")
        engine.script["a.zip"] = mutableListOf(Answer.Fails("analyzer_unavailable"))

        val result = scan(f)

        // Put back once, then left with its hash row for the next pass: never «No se pudo analizar».
        assertEquals(2, engine.analyses.size)
        assertEquals(FileStatus.HASHED, row(f)?.status)
        assertEquals(0, result.written)
        engine.script.clear()
        scan(f)
        assertEquals(FileStatus.COMPLETE, row(f)?.status)
    }

    @Test
    fun known_match_moves_even_when_the_analyzer_is_unavailable() {
        val f = knownMalware("Download/evil.apk")
        engine.script["evil.apk"] = mutableListOf(Answer.Fails("analyzer_unavailable"))
        scan(f)
        assertFalse(f.exists())
        assertEquals(1, quarantined().size)
    }

    // --- A new list ---

    @Test
    fun new_list_rematch_rehashes_before_moving() {
        val f = file("Download/evil.apk", "MALWARE")
        scan(f)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
        engine.hashes.clear()
        engine.known += sha(f)
        listAt = LIST_AT + 1

        val n = runBlocking { queue().rematchStored() }

        assertEquals(1, n)
        assertEquals("the file was moved without hashing it again", listOf(f.path), engine.hashes)
        assertFalse(f.exists())
        assertEquals(sha("MALWARE".toByteArray()), quarantined().single().sha256)
        assertNull(row(f))
    }

    /** Each write waits for the disk: a new list over many rows is written in groups, and none is left out. */
    @Test
    fun a_new_list_stamps_many_rows_in_few_writes() {
        val old = file("Download/one.txt")
        scan(old)
        val like = row(old)!!
        val paths = (1..450).map { "/x/$it.txt" }
        results.rows.value = paths.associateWith { like.copy(path = it) }
        listAt = LIST_AT + 1

        runBlocking { queue().rematchStored() }

        assertEquals(listOf(200, 200, 50), results.stamped.map { it.size })
        assertEquals(paths.toSet(), results.stamped.flatten().toSet())
        val now = runBlocking { results.all() }
        assertEquals(setOf(LIST_AT + 1), now.map { it.hashesListAtUnix }.toSet())
    }

    /** The key of the lists of now is withdrawn: what is stored is forgotten as Room does it. */
    private fun withdrawLists() =
        withdrawals.withdraw(LIST_AT) { at ->
            results.rows.value = results.rows.value.mapValues { (_, r) -> r.without(at) }
            listAt = null
            engine.hashesLoaded = false
        }

    /** The look read the match's row before the lists were withdrawn, and writes it after. */
    @Test
    fun a_look_under_way_does_not_bring_back_the_date_of_withdrawn_lists_to_a_match() {
        val f = file("Download/evil.txt")
        scan(f)
        val match = row(f)!!.copy(verdict = FileVerdict.KNOWN_MALWARE, mtimeMs = 1)
        // It cannot be moved: its row stays.
        idsThrow = true
        results.rows.value = mapOf(f.path to match)
        engine.hashesLoaded = false
        listAt = null
        engine.duringHash[f.name] = ::withdrawLists

        scan(f)

        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        assertEquals(LIST_AT - 1, row(f)?.hashesListAtUnix)
    }

    /** A look that compared with the lists before they were withdrawn leaves «no match» compared with none. */
    @Test
    fun no_match_of_a_look_under_way_is_not_compared_with_withdrawn_lists() {
        val f = file("Download/plain.txt")
        engine.duringHash[f.name] = ::withdrawLists

        scan(f)

        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
        assertNull(row(f)?.hashesListAtUnix)
        // A list of that very date, of another key, is still to be asked.
        assertEquals(1, runBlocking { results.countNotComparedWith(LIST_AT) })
        engine.duringHash.clear()
        engine.hashesLoaded = true
        listAt = LIST_AT
        runBlocking { queue().rematchStored() }
        assertEquals("the next call stamps again", LIST_AT, row(f)?.hashesListAtUnix)
    }

    /** What a match of stored hashes compared with withdrawn lists is not stamped as compared. */
    @Test
    fun stored_rows_compared_with_withdrawn_lists_are_not_stamped() {
        val evil = file("Download/evil.apk", "MALWARE")
        scan(evil)
        val after = row(evil)!!.copy(path = "/x/after.txt", sha256 = "cd".repeat(32), hashesListAtUnix = LIST_AT - 9)
        results.rows.value = listOf(row(evil)!!.copy(hashesListAtUnix = LIST_AT - 9), after).associateBy { it.path }
        engine.known += sha(evil)
        engine.duringHash[evil.name] = ::withdrawLists

        runBlocking { queue().rematchStored() }

        assertNull(
            results.rows.value
                .getValue(after.path)
                .hashesListAtUnix,
        )
    }

    /** What was compared is written before a file is scanned again, which may take long or end the process. */
    @Test
    fun a_new_list_stamps_what_it_compared_before_it_scans_a_match() {
        val evil = file("Download/evil.apk", "MALWARE")
        scan(evil)
        val like = row(evil)!!
        val before = like.copy(path = "/a/before.txt", sha256 = "ab".repeat(32))
        val after = like.copy(path = "/x/after.txt", sha256 = "cd".repeat(32))
        results.rows.value = listOf(before, like, after).associateBy { it.path }
        engine.known += sha(evil)
        listAt = LIST_AT + 1
        var stampedAtScan: List<List<String>>? = null
        engine.duringHash[evil.name] = { if (stampedAtScan == null) stampedAtScan = results.stamped.toList() }

        runBlocking { queue().rematchStored() }

        assertEquals(listOf(listOf(before.path)), stampedAtScan)
        assertEquals(listOf(listOf(before.path), listOf(after.path)), results.stamped)
        assertFalse(evil.exists())
    }

    /**
     * Audit I4: a file the user restored as a risk (they accepted its findings) whose hash a new list knows is moved
     * like any other known match: the acceptance of a risk is not one of a known match.
     */
    @Test
    fun a_file_restored_as_a_risk_that_becomes_a_known_match_is_moved() {
        val f = file("Download/doc.docm")
        engine.script["doc.docm"] = mutableListOf(Answer.Risky)
        scan(f)
        restored.rows[f.path] = RestoredFileEntity(f.path, sha(f), NOW, QuarantineReason.RISK_BY_USER)
        engine.known += sha(f)
        listAt = LIST_AT + 1

        runBlocking { queue().rematchStored() }

        assertFalse(f.exists())
        assertEquals(1, quarantined().size)
    }

    /** Audit I4, control: a file the user restored as a known match is not touched by a list that knows it. */
    @Test
    fun a_file_restored_as_a_known_match_is_untouched_by_a_new_list() {
        val f = file("Download/doc.docm")
        engine.script["doc.docm"] = mutableListOf(Answer.Risky)
        scan(f)
        restored.rows[f.path] = RestoredFileEntity(f.path, sha(f), NOW, QuarantineReason.KNOWN_MALWARE)
        engine.known += sha(f)
        listAt = LIST_AT + 1

        runBlocking { queue().rematchStored() }

        assertTrue(f.exists())
        assertTrue(quarantined().isEmpty())
    }

    /** Audit I4: a restore whose reason is not known (version 4) exempts no known match. */
    @Test
    fun a_restore_of_unknown_reason_exempts_no_known_match() {
        val f = knownMalware("Download/evil.apk")
        restored.rows[f.path] = RestoredFileEntity(f.path, sha(f), NOW, reason = null)

        scan(f)

        assertFalse(f.exists())
        assertEquals(1, quarantined().size)
    }

    @Test
    fun rematch_changed_file_is_rescanned_not_moved() {
        val f = file("Download/evil.apk", "MALWARE")
        scan(f)
        engine.known += sha(f)
        listAt = LIST_AT + 1
        // Changed on disk since it was stored: the stored hash matches the new list, the file no longer does.
        f.writeText("now harmless")

        val n = runBlocking { queue().rematchStored() }

        assertEquals(1, n)
        assertTrue(f.exists())
        assertTrue(quarantined().isEmpty())
        assertEquals(sha("now harmless".toByteArray()), row(f)?.sha256)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
    }

    @Test
    fun rematch_reads_no_file_without_a_new_match() {
        val f = file("Download/a.pdf")
        scan(f)
        engine.opens.clear()
        assertEquals(0, runBlocking { queue().rematchStored() })
        assertTrue(engine.opens.isEmpty())
    }

    // --- N-2 route S: a new list matched with a container's stored entries, without a read ---

    /** A container scanned with [answer] while the list of [LIST_AT] is installed, then a new list comes. */
    private fun containerThenNewList(
        rel: String,
        answer: Answer = Answer.Container,
    ): File {
        val f = file(rel)
        engine.script[f.name] = mutableListOf(answer)
        scan(f)
        listAt = LIST_AT + 1
        engine.opens.clear()
        engine.hashes.clear()
        engine.analyses.clear()
        return f
    }

    @Test
    fun route_s_a_container_with_stored_entries_is_stamped_by_a_new_list_without_a_read() {
        fileRows = FakeFileRows(results)
        val f = containerThenNewList("Documents/a.zip")
        assertNotNull("a complete analysis stores its entries", fileRows!!.storedFor(f.path, sha(f)))

        runBlocking { queue().rematchStored() }

        assertTrue("the container was read: ${engine.opens}", engine.opens.isEmpty())
        assertEquals(LIST_AT + 1, row(f)?.hashesListAtUnix)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
        assertEquals(FileStatus.COMPLETE, row(f)?.status)
        assertNotNull("the stamp is an update: the list stays", fileRows!!.storedFor(f.path, sha(f)))
        // Compared with the list of now: the next pass skips it as unchanged.
        scan(f)
        assertTrue(engine.analyses.isEmpty())
    }

    @Test
    fun route_s_an_entry_the_new_list_knows_rescans_the_container_and_moves_it() {
        fileRows = FakeFileRows(results)
        val f = containerThenNewList("Documents/a.zip")
        engine.known += entryHash(2)

        runBlocking { queue().rematchStored() }

        assertEquals("hashed and analysed again before any move", listOf(f.path), engine.hashes)
        assertFalse(f.exists())
        assertEquals(QuarantineReason.KNOWN_MALWARE, quarantined().single().reason)
        assertNull(row(f))
    }

    @Test
    fun route_s_a_container_without_stored_entries_is_never_stamped_without_a_read() {
        // Rows only (no entry table): the container is not stamped by the match; it is offered for a read at once.
        val f = containerThenNewList("Documents/a.zip")

        runBlocking { queue().rematchStored() }

        assertEquals("offered for a read", listOf(f.path), engine.hashes)
        assertEquals(LIST_AT + 1, row(f)?.hashesListAtUnix)

        // The read cannot happen (the file is not there now): the row stays on the old list, a gap (NOT_REMATCHED).
        listAt = LIST_AT
        val g = containerThenNewList("Documents/b.zip")
        check(g.delete())
        runBlocking { queue().rematchStored() }
        assertEquals(LIST_AT, row(g)?.hashesListAtUnix)
        assertTrue(engine.opens.toString(), g.path in engine.opens)
    }

    @Test
    fun route_s_an_incomplete_entry_list_is_not_stored_and_the_container_is_read() {
        fileRows = FakeFileRows(results)
        for ((i, issue) in listOf("result_limit", "time_limit", "a_code_this_app_does_not_know").withIndex()) {
            listAt = LIST_AT
            val f = containerThenNewList("Documents/c$i.zip", Answer.ContainerOf(2, listOf(issue)))
            assertNull(issue, fileRows!!.storedFor(f.path, sha(f)))
            val g = file("Documents/gone$i.zip")
            engine.script[g.name] = mutableListOf(Answer.ContainerOf(2, listOf(issue)))
            listAt = LIST_AT
            scan(g)
            check(g.delete())
            listAt = LIST_AT + 1
            engine.hashes.clear()

            runBlocking { queue().rematchStored() }

            assertTrue(issue, f.path in engine.hashes)
            assertEquals("never stamped without a read: $issue", LIST_AT, row(g)?.hashesListAtUnix)
        }
    }

    @Test
    fun route_s_a_declared_limit_container_is_stamped_without_a_read_and_stays_partial() {
        // An APK with a `.gz` asset: every entry hashed, the `.gz` only by its hash.
        fileRows = FakeFileRows(results)
        val f = containerThenNewList("Download/app.apk", Answer.ContainerOf(3, listOf("hash_only_format")))

        runBlocking { queue().rematchStored() }

        assertTrue(engine.opens.isEmpty())
        assertEquals(LIST_AT + 1, row(f)?.hashesListAtUnix)
        assertEquals(FileStatus.PARTIAL, row(f)?.status)
        assertEquals(listOf("hash_only_format"), row(f)?.issues)
    }

    @Test
    fun route_s_entries_not_matched_leave_the_container_unstamped_and_offered_for_a_read() {
        fileRows = FakeFileRows(results)
        val f = file("Documents/a.zip")
        val g = file("Documents/b.zip")
        listOf(f, g).forEach { engine.script[it.name] = mutableListOf(Answer.Container) }
        scan(f, g)
        listAt = LIST_AT + 1
        check(g.delete())
        engine.knownFailsOn += entryHash(1)
        engine.hashes.clear()

        runBlocking { queue().rematchStored() }

        assertTrue(f.path in engine.hashes)
        assertEquals("never stamped on a match that could not run", LIST_AT, row(g)?.hashesListAtUnix)
    }

    /**
     * F7: archives of 3 000, 5 000 and 9 000 entries analysed complete. Up to the cap the
     * entries are stored (96 000 bytes) and the new list needs no read; over it nothing is stored and the file is
     * read, never stamped without one.
     */
    @Test
    fun route_s_f7_3000_entries_are_rematched_and_5000_or_9000_are_read() {
        fileRows = FakeFileRows(results)
        val files = listOf(3_000, 5_000, 9_000).associateWith { n -> file("Download/a$n.zip") }
        files.forEach { (n, f) -> engine.script[f.name] = mutableListOf(Answer.ContainerOf(n)) }
        scan(*files.values.toTypedArray())
        assertEquals(3_000L * 32, fileRows!!.bytes())
        listAt = LIST_AT + 1
        engine.hashes.clear()

        runBlocking { queue().rematchStored() }

        assertEquals(listOf(files.getValue(5_000).path, files.getValue(9_000).path), engine.hashes.sorted())
        assertTrue(files.values.all { row(it)?.hashesListAtUnix == LIST_AT + 1 })
    }

    /** Concern 1 of step 0: a row written again with the analysis it had (review F-I3) keeps its entry list. */
    @Test
    fun route_s_a_container_kept_after_an_unsteady_read_keeps_its_entries() {
        fileRows = FakeFileRows(results)
        val f = file("Documents/a.zip")
        engine.script[f.name] = mutableListOf(Answer.Container)
        scan(f)
        engine.identityAfter = { FakeQuarantineFs.identityOf(it)?.let { id -> id.copy(ctimeNs = id.ctimeNs!! + 1) } }
        version += 1
        now += MINUTE_MS
        scan(f)
        assertEquals(FileStatus.COMPLETE, row(f)?.status)
        assertNotNull("kept row lost its entries", fileRows!!.storedFor(f.path, sha(f)))

        engine.identityAfter = null
        version -= 1
        listAt = LIST_AT + 1
        engine.opens.clear()
        runBlocking { queue().rematchStored() }
        assertTrue(engine.opens.isEmpty())
        assertEquals(LIST_AT + 1, row(f)?.hashesListAtUnix)
    }

    /** Every write of a known match's row keeps the list of its analysis; HASHED (step 1) never keeps one. */
    @Test
    fun route_s_step_one_drops_the_list_and_the_final_row_stores_it_again() {
        fileRows = FakeFileRows(results)
        val f = file("Documents/a.zip")
        engine.script[f.name] = mutableListOf(Answer.Container)
        scan(f)
        val inAnalysis = CompletableDeferred<Boolean>()
        engine.during[f.name] = { inAnalysis.complete(fileRows!!.storedFor(f.path, sha(f)) == null) }
        version += 1
        scan(f)
        assertTrue("the HASHED row kept an old list", runBlocking { inAnalysis.await() })
        assertNotNull(fileRows!!.storedFor(f.path, sha(f)))
    }

    // --- A restore writes only what it knows, and every restored file is read once ---

    /**
     * [rel] scanned with [answer] (a risk), moved by the user and restored: the file back at its path. The offer the
     * restore asked for is recorded, not drained (the test drives the read).
     */
    private fun restoredRisk(
        rel: String,
        answer: Answer = Answer.RiskyContainer,
    ): File {
        val f = file(rel)
        engine.script[f.name] = mutableListOf(answer)
        scan(f)
        assertEquals(FileVerdict.RISK, row(f)?.verdict)
        val moved = runBlocking { queue().moveByUser(f.path, sha(f)) } as MoveResult.Moved
        val back = runBlocking { quarantine().restore(moved.id) } as RestoreResult.Restored
        engine.opens.clear()
        engine.hashes.clear()
        engine.analyses.clear()
        published.clear()
        return File(back.path)
    }

    /** What a restore writes: the old verdict, findings and mark; no list stamp, no analyzer, not analysed. */
    private fun assertRestoredUnread(f: File) {
        val r = row(f)!!
        assertEquals(FileStatus.HASHED, r.status)
        assertNull("a restore claims no list", r.hashesListAtUnix)
        assertEquals("a restore claims no analyzer", -1, r.analyzerVersion)
        assertEquals(sha(f), r.sha256)
        assertTrue("a restored row is never unchanged", FileScanRules.mustRetry(r, listNow = listAt != null, NOW))
        assertEquals("the read is asked for at commit", listOf(f.path), restoreOffers.toList())
    }

    private fun restoredContainerThenEntryListed(emulated: Boolean) {
        emulatedVolume = emulated
        val f = restoredRisk("Documents/a.zip")
        assertRestoredUnread(f)
        engine.known += entryHash(1)
        listAt = LIST_AT + 1

        runBlocking { queue().rematchStored() }

        assertTrue("read once: ${engine.hashes}", f.path in engine.hashes)
        assertFalse("a restored risk now known is moved", f.exists())
        assertEquals(QuarantineReason.KNOWN_MALWARE, quarantined().single().reason)
        assertTrue("and alerted: $published", published.any { it.second?.reason == QuarantineReason.KNOWN_MALWARE })
    }

    /** Review-dfiles Important: the reviewer's scenario off an emulated volume (an SD card). */
    @Test
    fun restored_risk_container_off_emulated_is_read_and_moved_when_the_list_learns_an_entry() =
        restoredContainerThenEntryListed(emulated = false)

    @Test
    fun restored_risk_container_on_emulated_is_read_and_moved_when_the_list_learns_an_entry() =
        restoredContainerThenEntryListed(emulated = true)

    /** The file's own hash was listed while it sat in the quarantine: the read the restore asks for moves it. */
    @Test
    fun restored_risk_whose_own_hash_is_listed_at_restore_time_is_moved_by_its_read() {
        emulatedVolume = false
        val f = restoredRisk("Download/doc.docm", Answer.Risky)
        engine.known += sha(f)
        assertRestoredUnread(f)

        scan(f) // the offer the restore asked for, drained

        assertFalse(f.exists())
        assertEquals(QuarantineReason.KNOWN_MALWARE, quarantined().single().reason)
    }

    /** Analyzer away at the read: never stamped by a later list, still a gap and retried, moved when it answers. */
    @Test
    fun restored_risk_container_read_with_the_analyzer_away_stays_unstamped_and_is_retried() {
        emulatedVolume = false
        val f = restoredRisk("Documents/a.zip")
        val away = Answer.Fails("analyzer_unavailable")
        engine.script[f.name] = mutableListOf(away, away, Answer.RiskyContainer)
        scan(f)
        assertEquals(FileStatus.HASHED, row(f)?.status)
        val atRead = row(f)?.hashesListAtUnix

        engine.known += entryHash(2)
        listAt = LIST_AT + 1
        runBlocking { queue().rematchStored() }
        assertEquals("a HASHED row is never stamped by a list", atRead, row(f)?.hashesListAtUnix)
        assertTrue(f.exists())
        assertTrue(FileScanRules.mustRetry(row(f)!!, listNow = true, NOW))

        now += HOUR_MS
        runBlocking { queue().scanPaths(emptyList(), ScanCause.PERIODIC) }
        assertFalse("read again once the analyzer answers, and moved", f.exists())
    }

    /** The app killed between the restore and its read: the row alone carries the need; the next start reads it. */
    @Test
    fun restored_file_is_read_by_the_next_start_when_its_offer_was_lost() {
        emulatedVolume = false
        val f = restoredRisk("Documents/a.zip")
        engine.known += entryHash(1)

        // A new process (a new queue), its first pass with nothing offered, a few seconds after the restore.
        runBlocking { queue().scanPaths(emptyList(), ScanCause.PERIODIC) }

        assertTrue(f.path in engine.hashes)
        assertFalse(f.exists())
    }

    /**
     * Re-review m-A: the read is offered once the restore is done (its row gone), so a drain that runs at once, before
     * anything else, reads the restored file instead of skipping it as still being restored.
     */
    @Test
    fun a_restore_offer_drained_at_once_reads_the_restored_file() {
        emulatedVolume = false
        val f = file("Download/doc.docm")
        engine.script[f.name] = mutableListOf(Answer.Risky, Answer.Risky)
        scan(f)
        val q = queue()
        val moved = runBlocking { q.moveByUser(f.path, sha(f)) } as MoveResult.Moved
        engine.analyses.clear()
        val quarantine = quarantine()
        var restoringAtOffer: Boolean? = null
        onRestoredHook = { path ->
            restoringAtOffer = quarantine.isRestoring(path)
            runBlocking { q.scanPaths(listOf(path), ScanCause.WATCH) }
        }

        runBlocking { quarantine.restore(moved.id) } as RestoreResult.Restored

        assertEquals("read once by the offer", listOf(f.name), engine.analyses.toList())
        assertEquals("still being restored when offered", false, restoringAtOffer)
        assertNotEquals(FileStatus.HASHED, row(f)?.status)
    }

    /**
     * Re-review m-B: with no list installed (no rematch), a restored row the offer of which was lost is read by the
     * first pass of the next start through the retry of stored rows ([FileScanRules.unread]), not after an hour.
     */
    @Test
    fun restored_file_with_no_list_is_read_by_the_next_start_when_its_offer_was_lost() {
        emulatedVolume = false
        listAt = null
        engine.hashesLoaded = false
        val f = restoredRisk("Download/doc.docm", Answer.Risky)

        runBlocking { queue().scanPaths(emptyList(), ScanCause.PERIODIC) }

        assertEquals(listOf(f.name), engine.analyses.toList())
        assertNotEquals("read, no longer a restore's row", FileStatus.HASHED, row(f)?.status)
    }

    /** No list installed: the restored row is still never unchanged (off an emulated volume too). */
    @Test
    fun restored_file_with_no_list_installed_is_read_once() {
        emulatedVolume = false
        listAt = null
        engine.hashesLoaded = false
        val f = restoredRisk("Download/doc.docm", Answer.Risky)
        assertRestoredUnread(f)

        scan(f)

        assertEquals(listOf(f.name), engine.analyses)
        assertEquals(FileVerdict.RISK, row(f)?.verdict)
        assertTrue("a risk still a risk is not alerted again: $published", published.isEmpty())
    }

    /** A restored known match is read once, stays where the user put it, and gets no new alert. */
    @Test
    fun restored_known_match_is_read_once_and_neither_moved_nor_alerted_again() {
        emulatedVolume = false
        val f = knownMalware("Download/evil.apk")
        scan(f)
        val held = quarantined().single()
        val back = runBlocking { quarantine().restore(held.id) } as RestoreResult.Restored
        assertEquals(f.path, back.path)
        published.clear()
        engine.analyses.clear()
        assertRestoredUnread(f)
        listAt = LIST_AT + 1

        runBlocking { queue().rematchStored() }
        scan(f)

        assertTrue("read once: ${engine.analyses}", engine.analyses.count { it == f.name } >= 1)
        assertTrue(f.exists())
        assertTrue(quarantined().isEmpty())
        assertTrue(
            "a new alert: $published",
            published.none { (r, q) -> q != null || (r != null && FileAlertKind.of(r) != null) },
        )
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
    }

    /**
     * Review m1: an entry list walked by another analyzer version never stamps the container: it
     * goes to a read, and the read (at the current version) stamps it.
     */
    @Test
    fun route_s_never_stamps_from_an_entry_list_of_another_analyzer_version() {
        fileRows = FakeFileRows(results)
        val f = containerThenNewList("Documents/a.zip")
        assertNotNull(fileRows!!.storedFor(f.path, sha(f)))
        version += 1

        runBlocking { queue().rematchStored() }

        assertEquals("read at the new version", listOf(f.path), engine.hashes)
        assertEquals(version, row(f)?.analyzerVersion)
        assertEquals(LIST_AT + 1, row(f)?.hashesListAtUnix)
    }

    /**
     * V3/V5: an unchanged complete «Sin coincidencias» is read again when a pass reaches it at a new
     * analyzer version (on an emulated volume and off one), and only once: a second pass at that version reads nothing.
     */
    @Test
    fun an_unchanged_complete_row_is_read_again_at_a_new_analyzer_version_and_only_once() {
        for (emulated in listOf(true, false)) {
            emulatedVolume = emulated
            val f = file("Documents/a$emulated.pdf")
            scan(f)
            engine.analyses.clear()
            scan(f)
            assertTrue("same version: not read again", engine.analyses.isEmpty())

            version += 1
            scan(f)
            assertEquals(listOf(f.name), engine.analyses.toList())
            assertEquals(version, row(f)?.analyzerVersion)
            scan(f)
            assertEquals("V5: read once", listOf(f.name), engine.analyses.toList())
            engine.analyses.clear()
        }
    }

    /** Re-review m-C: a version that cannot be read is not the current one; the stored entry list is not trusted. */
    @Test
    fun route_s_never_stamps_from_an_entry_list_when_the_analyzer_version_cannot_be_read() {
        fileRows = FakeFileRows(results)
        val f = containerThenNewList("Documents/a.zip")
        assertNotNull(fileRows!!.storedFor(f.path, sha(f)))
        versionThrows = true

        runBlocking { queue().rematchStored() }

        assertEquals("read, not stamped from the list", listOf(f.path), engine.hashes)
    }

    /** Review-dfiles m2: a recovery pass reads the containers the rematch could not match without a read. */
    @Test
    fun a_recovery_pass_reads_a_stale_container_it_was_not_offered() {
        val f = containerThenNewList("Documents/a.zip")
        val other = file("Download/new.pdf")

        runBlocking { queue().scanPaths(listOf(other.path), ScanCause.RECOVERY) }

        assertTrue(engine.hashes.toString(), f.path in engine.hashes)
        assertEquals(LIST_AT + 1, row(f)?.hashesListAtUnix)
    }

    /**
     * Review-dfiles m4 (no code change, R14 row): a failure row with no entry (`entries == 0`) is stamped by a new
     * list (`rematchOne`, its own hash compared), and stays a failure: retried, never «Sin coincidencias».
     */
    @Test
    fun a_failure_row_without_entries_is_stamped_but_stays_a_failure_and_retried() {
        val f = file("Documents/a.zip")
        engine.script[f.name] = mutableListOf(Answer.Fails("engine_unavailable"))
        scan(f)
        listAt = LIST_AT + 1

        runBlocking { queue().rematchStored() }

        val r = row(f)!!
        assertEquals(LIST_AT + 1, r.hashesListAtUnix)
        assertEquals(FileStatus.FAILED, r.status)
        assertEquals(FileVerdict.UNSCANNED, r.verdict)
        assertTrue(FileScanRules.mustRetry(r, listNow = true, NOW))
    }

    // --- «Mover a cuarentena» of a risk [S21] ---

    /**
     * Audit I3: a risk file the user deleted, dropped again with the same bytes at the same path (another file: another
     * inode and ctime, even with its date set back), is alerted again, on an emulated volume and off one.
     */
    @Test
    fun a_risk_file_deleted_and_dropped_again_identical_is_alerted_again() {
        for (emulated in listOf(true, false)) {
            emulatedVolume = emulated
            published.clear()
            val f = file("Download/doc$emulated.docm")
            engine.script[f.name] = mutableListOf(Answer.Risky)
            scan(f)
            assertEquals(1, published.size)
            val bytes = f.readBytes()
            val date = f.lastModified()
            check(f.delete())
            Thread.sleep(SETTLE_MS)
            val again = File(f.parentFile, "again.tmp").apply { writeBytes(bytes) }
            check(again.renameTo(f))
            check(f.setLastModified(date))

            scan(f)

            assertEquals("emulated=$emulated", 2, published.size)
            assertEquals(f.path, published.last().first?.path)
            assertEquals("RISK", row(f)?.alertedKind)
        }
    }

    /** Deletes [f] and drops the same bytes again at its path: another inode, the same date. */
    private fun dropAgain(f: File) {
        val bytes = f.readBytes()
        val date = f.lastModified()
        check(f.delete())
        Thread.sleep(SETTLE_MS)
        val again = File(f.parentFile, "again.tmp").apply { writeBytes(bytes) }
        check(again.renameTo(f))
        check(f.setLastModified(date))
    }

    /**
     * Review F-I1 (the 1 Hz touch-loop attack): a dropper touches its alerted file so that every read is racy, which
     * used to store the row with no identity; the user deletes it and the same bytes come back. The row keeps the
     * opened file's identity whatever its racy state, so the new file is another one and is alerted again.
     */
    @Test
    fun a_touched_risk_file_deleted_and_dropped_again_is_alerted_again() {
        for (emulated in listOf(true, false)) {
            emulatedVolume = emulated
            published.clear()
            wall = System.currentTimeMillis() + HOUR_MS
            val f = file("Download/touch$emulated.docm")
            engine.script[f.name] = mutableListOf(Answer.Risky, Answer.Risky, Answer.Risky)
            scan(f)
            assertEquals(1, published.size)

            // The touch loop: the read starts within 2 s of a touch.
            wall = System.currentTimeMillis()
            check(f.setLastModified(System.currentTimeMillis()))
            scan(f)
            assertFalse("a racy row may not be skipped", row(f)!!.skippable)
            assertNotNull("a racy row keeps the opened file's identity", row(f)?.ino)
            val beforeDrop = published.size

            dropAgain(f)
            scan(f)

            assertEquals("emulated=$emulated", beforeDrop + 1, published.size)
            assertEquals("RISK", row(f)?.alertedKind)
        }
    }

    /** Review F-I1: a known match whose move failed, with its retries spent, dropped again: alerted and tried again. */
    @Test
    fun a_racy_not_moved_match_dropped_again_is_alerted_and_moved_again() {
        wall = System.currentTimeMillis()
        val f = knownMalware("Download/evil.apk")
        fs.free = 0
        scan(f)
        assertEquals(1, published.size)
        runBlocking { results.upsert(row(f)!!.copy(shortReads = FileScanRules.MOVE_RETRIES + 1)) }

        dropAgain(f)
        scan(f)

        assertEquals("the new file is alerted", 2, published.size)
        assertEquals("its move was tried, counted afresh", 1, row(f)?.shortReads)
        fs.free = Long.MAX_VALUE
        idlePassesLater(1)
        assertFalse("tried again on its own", f.exists())
    }

    /** Audit I3, control: the same file read again (same inode and ctime) is not alerted again. */
    @Test
    fun a_risk_file_read_again_unchanged_is_not_alerted_again() {
        emulatedVolume = false
        val f = file("Download/doc.docm")
        engine.script["doc.docm"] = mutableListOf(Answer.Risky)
        scan(f)
        now += MINUTE_MS
        scan(f)

        assertEquals(2, engine.hashes.count { it == f.path })
        assertEquals(1, published.size)
    }

    /**
     * Audit verdict seam I2 (spec §5.3: «medio o bajo solo se ven en la ficha»): an APK file's medium or low risk, its
     * reasons and its trackers are stored with its row; it stays «Sin coincidencias» (only a high risk is a risk).
     */
    @Test
    fun an_apk_files_medium_risk_reasons_and_trackers_are_stored() {
        val f = file("Download/app.apk")
        val risk = Risk(RiskLevel.MEDIUM, "M3", listOf(RiskReason.OVERLAY, RiskReason.UNKNOWN_SOURCE))
        engine.script["app.apk"] = mutableListOf(Answer.Apk(risk, listOf("com.example.ads")))

        scan(f)

        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
        assertEquals(FileStatus.COMPLETE, row(f)?.status)
        assertEquals("MEDIUM", row(f)?.apkRisk)
        assertEquals(listOf("OVERLAY", "UNKNOWN_SOURCE"), row(f)?.apkReasons)
        assertEquals(listOf("com.example.ads"), row(f)?.apkTrackers)
        assertTrue("a medium risk is never alerted: $published", published.isEmpty())
    }

    /** Seam I2: a file that is not an APK has none of them. */
    @Test
    fun a_file_that_is_not_an_apk_has_no_apk_risk() {
        val f = file("Download/a.pdf")
        scan(f)
        assertNull(row(f)?.apkRisk)
        assertTrue(row(f)!!.apkReasons.isEmpty() && row(f)!!.apkTrackers.isEmpty())
    }

    @Test
    fun move_by_user_rechecks_risk_and_hash() {
        val f = file("Download/doc.docm")
        engine.script["doc.docm"] = mutableListOf(Answer.Risky)
        scan(f)
        val stored = row(f)!!
        val q = queue()
        published.clear()

        // Another hash than the stored one: nothing moves.
        assertNull(runBlocking { q.moveByUser(f.path, "00".repeat(32)) })
        // The file changed since: its hash is not the stored one any more.
        f.writeText("edited")
        assertNull(runBlocking { q.moveByUser(f.path, stored.sha256!!) })
        assertTrue(f.exists())
        f.writeText("content of Download/doc.docm")
        // The row is no longer a risk.
        results.rows.value += f.path to stored.copy(verdict = FileVerdict.NO_MATCH)
        assertNull(runBlocking { q.moveByUser(f.path, stored.sha256!!) })
        assertTrue(f.exists())
        assertTrue(quarantined().isEmpty())
        assertTrue(published.isEmpty())

        // The same risk with the same hash: moved, its alert retired, no new one.
        results.rows.value += f.path to stored
        publishAnswer = Published.RETIRED
        val moved = runBlocking { q.moveByUser(f.path, stored.sha256!!) }
        assertTrue(moved.toString(), moved is MoveResult.Moved)
        assertFalse(f.exists())
        val held = quarantined().single()
        assertEquals(QuarantineReason.RISK_BY_USER, held.reason)
        assertEquals(listOf(EMBEDDED), held.findings)
        assertNull(held.alertedKind)
        assertNull(row(f))
        assertEquals(f.path, published.single().first?.path)
        assertEquals(held.id, published.single().second?.id)
    }

    /** The sheet closes while its file is being moved: the file is not left in the list, nor its alert. */
    @Test
    fun a_move_by_user_whose_sheet_closed_still_takes_its_row_away() {
        val f = file("Download/doc.docm")
        engine.script["doc.docm"] = mutableListOf(Answer.Risky)
        scan(f)
        val sha = row(f)!!.sha256!!
        val q = queue()
        published.clear()
        cutter.pauseAt = "row HELD"
        runBlocking {
            val move = async(Dispatchers.IO) { q.moveByUser(f.path, sha) }
            withTimeout(TIMEOUT_MS) { cutter.paused.await() }
            move.cancel()
            withTimeout(TIMEOUT_MS) { move.join() }
        }
        assertFalse(f.exists())
        assertEquals(QuarantineState.HELD, quarantined().single().state)
        assertNull("still listed", row(f))
        assertEquals("its alert is retired", f.path, published.single().first?.path)
    }

    // --- The analyzer's version [N8] ---

    @Test
    fun queue_uses_native_analyzer_version() {
        version = 7
        val f = file("Download/a.pdf")
        scan(f)
        assertEquals(7, row(f)?.analyzerVersion)
    }

    @Test
    fun analyzer_version_unreadable_is_never_unchanged() {
        val f = file("Download/a.pdf")
        val q =
            FileScanQueue(
                engine = engine,
                results = results,
                quarantine = quarantine(),
                restored = restored,
                alerts = { _, _ -> Published.NOTHING },
                settings = settingsRepo,
                access = StorageAccess { true },
                hashesListAt = { listAt },
                analyzerVersion = { error("engine not loaded") },
                clock = { NOW },
            )
        runBlocking {
            q.scanPaths(listOf(f.path), ScanCause.WATCH)
            q.scanPaths(listOf(f.path), ScanCause.WATCH)
        }
        assertEquals(2, engine.analyses.size)
    }

    // --- Fix round 1: what the queue leaves for later is taken up again (review C1, I1, I2) ---

    /** A stored, unchanged NO_MATCH file whose hash a new list (LIST_AT + 1) knows. */
    private fun newlyListed(rel: String): File {
        val f = file(rel, "MALWARE $rel")
        scan(f)
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
        engine.known += sha(f)
        listAt = LIST_AT + 1
        return f
    }

    @Test
    fun rematch_after_module_was_off_still_matches() {
        val f = newlyListed("Download/evil.apk")
        settings.value = Settings(filesEnabled = false)
        // The list arrives while the module is off: nothing is touched.
        assertEquals(0, runBlocking { queue().rematchStored() })
        assertTrue(f.exists())
        settings.value = Settings(filesEnabled = true)

        // The next pass, about another file, compares the stored hashes with the list first.
        scan(file("Download/other.pdf"))

        assertFalse("a newly listed file stayed in place", f.exists())
        assertEquals(1, quarantined().size)
    }

    @Test
    fun list_switched_during_hash_is_rematched() {
        val f = file("Download/evil.apk", "MALWARE B")
        // The hash is compared with list A; list B, which knows it, becomes active before the row is stored.
        engine.duringHash["evil.apk"] = {
            engine.known += sha(f)
            listAt = LIST_AT + 1
        }
        scan(f)
        engine.duringHash.clear()
        assertEquals(FileVerdict.NO_MATCH, row(f)?.verdict)
        assertEquals("stamped with the list it was compared with", LIST_AT, row(f)?.hashesListAtUnix)

        // List B's rematch (onListsChanged) must not skip it.
        runBlocking { queue().rematchStored() }

        assertFalse("a file list B knows stayed in place", f.exists())
        assertEquals(1, quarantined().size)
    }

    @Test
    fun rematch_failed_is_retried_next_pass() {
        val f = newlyListed("Download/evil.apk")
        engine.knownFailures = 1
        assertEquals(0, runBlocking { queue().rematchStored() })
        assertTrue(f.exists())
        // Nothing was recorded as compared: the next pass matches it.
        assertEquals(LIST_AT, row(f)?.hashesListAtUnix)
        scan(file("Download/other.pdf"))
        assertFalse(f.exists())
        assertEquals(1, quarantined().size)
    }

    @Test
    fun row_compared_with_an_older_list_is_never_unchanged() {
        val f = newlyListed("Download/evil.apk")
        // The stored hashes cannot be matched at all in this pass: the file itself is read again.
        engine.knownFailures = 10
        scan(f)
        assertFalse(f.exists())
        assertEquals(1, quarantined().size)
    }

    @Test
    fun killed_during_rematch_resumes() {
        val clean = (1..3).map { newlyListedClean("Download/c$it.pdf") }
        val evil = newlyListed("Download/evil.apk")
        // The process dies while the stored hashes are compared: after the first stamp.
        cutter.cutAt = "result list stamp"
        try {
            runBlocking { queue().rematchStored() }
            fail("the cut did not happen")
        } catch (_: Cut) {
            // The process "died".
        }
        cutter.disarm()
        assertTrue(evil.exists())

        runBlocking { queue().rematchStored() }

        assertFalse("the rematch did not resume after the death", evil.exists())
        assertTrue(clean.all { it.exists() && row(it)?.hashesListAtUnix == LIST_AT + 1 })
    }

    /** A stored file that the new list does not know. */
    private fun newlyListedClean(rel: String): File = file(rel).also { scan(it) }

    @Test
    fun rematch_stamps_rows_it_compared_and_reads_no_file() {
        val f = file("Download/a.pdf")
        scan(f)
        listAt = LIST_AT + 1
        engine.opens.clear()
        runBlocking { queue().rematchStored() }
        assertTrue(engine.opens.isEmpty())
        assertEquals(LIST_AT + 1, row(f)?.hashesListAtUnix)
        // Compared with the list of now: unchanged again.
        scan(f)
        assertEquals(1, engine.analyses.size)
    }

    @Test
    fun drain_stopped_for_crashes_keeps_the_rest_pending() {
        val files = (1..5).map { file("Download/c$it.zip") }
        files.take(3).forEach { engine.script[it.name] = mutableListOf(Answer.Fails("analyzer_died")) }
        val scheduler = TestCoroutineScheduler()
        val q = queue(StandardTestDispatcher(scheduler))
        files.forEach { assertTrue(q.offer(it.path)) }
        scheduler.advanceUntilIdle()
        assertEquals(3, engine.analyses.size)
        assertTrue(q.analyzerUnstable.value)

        // The next offer drains what the stopped pass did not reach, with it.
        val later = file("Download/later.pdf")
        assertTrue(q.offer(later.path))
        scheduler.advanceUntilIdle()

        assertTrue(files.drop(3).all { row(it)?.status == FileStatus.COMPLETE })
        assertEquals(FileStatus.COMPLETE, row(later)?.status)
    }

    /**
     * Review I-1 of lane 2: a pass [FileScanQueue.scanPaths] could not run (the access unreadable, or the module off,
     * at that moment) says so ([PassResult.ran] false); its caller never reads it as «ran, 0 files».
     */
    @Test
    fun scan_paths_that_could_not_run_says_it_did_not_run() {
        val a = file("Download/a.pdf")
        granted = false
        val noAccess = runBlocking { queue().scanPaths(listOf(a.path), ScanCause.PERIODIC) }
        assertFalse(noAccess.ran)
        granted = true
        settings.value = Settings(filesEnabled = false)
        val off = runBlocking { queue().scanPaths(listOf(a.path), ScanCause.PERIODIC) }
        assertFalse(off.ran)
        assertNull(row(a))
        settings.value = Settings(filesEnabled = true)
        assertTrue(runBlocking { queue().scanPaths(listOf(a.path), ScanCause.PERIODIC) }.ran)
    }

    /**
     * A batch the drain throws away because the access cannot be read at that moment is a
     * loss, said on [FileScanQueue.losses], so the watch is behind and a recovery takes those files when the access is
     * back. It never vanishes in silence.
     */
    @Test
    fun drain_thrown_away_without_access_is_a_loss() {
        val a = file("Download/a.pdf")
        val scheduler = TestCoroutineScheduler()
        val dispatcher = StandardTestDispatcher(scheduler)
        val q = queue(dispatcher)
        var losses = 0
        val listening = CoroutineScope(dispatcher).launch { q.losses.collect { losses++ } }
        scheduler.advanceUntilIdle()

        granted = false
        assertTrue(q.offer(a.path))
        scheduler.advanceUntilIdle()

        assertNull(row(a))
        assertTrue("a thrown-away batch said no loss", losses > 0)
        listening.cancel()
    }

    /**
     * Review m-1 of lane 2: a thrown-away batch is a loss whatever the reason, the module off included (no second read
     * of the settings that could disagree with the one that stopped the pass; extra bad news is allowed by Invariant
     * 1). Nothing is scanned.
     */
    @Test
    fun drain_thrown_away_with_the_module_off_scans_nothing_and_is_a_loss() {
        val a = file("Download/a.pdf")
        val scheduler = TestCoroutineScheduler()
        val dispatcher = StandardTestDispatcher(scheduler)
        val q = queue(dispatcher)
        var losses = 0
        val listening = CoroutineScope(dispatcher).launch { q.losses.collect { losses++ } }
        scheduler.advanceUntilIdle()

        settings.value = Settings(filesEnabled = false)
        assertTrue(q.offer(a.path))
        scheduler.advanceUntilIdle()

        assertNull(row(a))
        assertTrue(engine.opens.isEmpty())
        assertTrue("a thrown-away batch said no loss", losses > 0)
        listening.cancel()
    }

    /** Review m-1/m-5 of lane 2: settings that cannot be read are never «switched off»: the batch is a loss. */
    @Test
    fun drain_thrown_away_with_unreadable_settings_is_a_loss() {
        val a = file("Download/a.pdf")
        val scheduler = TestCoroutineScheduler()
        val dispatcher = StandardTestDispatcher(scheduler)
        val q = queue(dispatcher)
        var losses = 0
        val listening = CoroutineScope(dispatcher).launch { q.losses.collect { losses++ } }
        scheduler.advanceUntilIdle()

        settingsThrow = true
        assertTrue(q.offer(a.path))
        scheduler.advanceUntilIdle()

        assertNull(row(a))
        assertTrue("unreadable settings read as off: no loss", losses > 0)
        listening.cancel()
    }

    @Test
    fun drain_that_failed_keeps_the_batch_pending() {
        val a = file("Download/a.pdf")
        val b = file("Download/b.pdf")
        // A Room write fails once (a full disk): the pass throws on the first file.
        cutter.failAt = "result upsert"
        val scheduler = TestCoroutineScheduler()
        val q = queue(StandardTestDispatcher(scheduler))
        q.offer(a.path)
        q.offer(b.path)
        scheduler.advanceUntilIdle()
        assertNull(row(b))

        q.offer(file("Download/c.pdf").path)
        scheduler.advanceUntilIdle()

        assertEquals(FileStatus.COMPLETE, row(a)?.status)
        assertEquals(FileStatus.COMPLETE, row(b)?.status)
    }

    @Test
    fun put_back_row_retried_at_next_pass_start() {
        val f = file("Download/a.zip")
        engine.script["a.zip"] = mutableListOf(Answer.Fails("analyzer_unavailable"))
        scan(f)
        assertEquals(FileStatus.HASHED, row(f)?.status)
        engine.script.clear()

        // A pass about nothing else, a minute later: the HASHED row is taken up without being offered again.
        now += 60_000
        runBlocking { queue().scanPaths(emptyList(), ScanCause.WATCH) }

        assertEquals(FileStatus.COMPLETE, row(f)?.status)
    }

    @Test
    fun retry_waits_a_minute_so_passes_never_loop_on_it() {
        val f = file("Download/a.zip")
        engine.script["a.zip"] = mutableListOf(Answer.Fails("analyzer_unavailable"))
        scan(f)
        val analysed = engine.analyses.size
        runBlocking { queue().scanPaths(emptyList(), ScanCause.WATCH) }
        assertEquals(analysed, engine.analyses.size)
    }

    @Test
    fun pending_move_retried_without_being_offered_again() {
        val f = knownMalware("Download/evil.apk")
        cutter.cutAt = "mkdirs"
        try {
            scan(f)
            fail("the cut did not happen")
        } catch (_: Cut) {
            // The process "died" before the move.
        }
        cutter.disarm()
        assertTrue(f.exists())

        runBlocking { queue().scanPaths(emptyList(), ScanCause.WATCH) }

        assertFalse("a pending move waited for someone to offer its path", f.exists())
        assertEquals(1, quarantined().size)
    }

    // --- Pacing (Task 16 minors m-N1 to m-N4, carried in Task 19) ---

    /** A known match whose content changes during every analysis to another known one: every move finds it changed. */
    private fun everChangingMatch(rel: String): File {
        val f = file(rel, "MALWARE A")
        engine.known += sha("MALWARE A".toByteArray())
        engine.known += sha("MALWARE B".toByteArray())
        engine.during[f.name] = { f.writeText(if (f.readText() == "MALWARE A") "MALWARE B" else "MALWARE A") }
        return f
    }

    @Test
    fun pending_move_tried_in_this_queue_waits_a_minute() {
        val f = everChangingMatch("Download/evil.apk")
        val q = queue()
        scan(f, q = q)
        assertEquals("still a known match", FileVerdict.KNOWN_MALWARE, row(f)?.verdict)
        // Audit C1: changed at every move, it is a failed move (alerted), which the queue tries again on its own.
        assertEquals(MoveFailure.OTHER, row(f)?.moveFailure)
        val hashed = engine.hashes.size

        runBlocking { q.scanPaths(emptyList(), ScanCause.WATCH) }
        assertEquals("a move tried in this queue was hashed again at once", hashed, engine.hashes.size)

        now += 60_000
        runBlocking { q.scanPaths(emptyList(), ScanCause.WATCH) }
        assertTrue("a minute later it is tried again", engine.hashes.size > hashed)
    }

    @Test
    fun stored_retries_stop_after_three_deaths() {
        val files = (1..5).map { file("Download/u$it.zip") }
        files.forEach { engine.script[it.name] = mutableListOf(Answer.Fails("analyzer_unavailable")) }
        val q = queue()
        runBlocking { q.scanPaths(files.map { it.path }, ScanCause.FULL) }
        assertTrue(files.all { row(it)?.status == FileStatus.HASHED })
        files.forEach { engine.script[it.name] = mutableListOf(Answer.Fails("analyzer_died")) }
        engine.analyses.clear()
        now += 60_000

        val result = runBlocking { q.scanPaths(emptyList(), ScanCause.WATCH) }

        assertTrue(result.stoppedForCrashes)
        assertEquals("the retries went on after the third death", 3, engine.analyses.size)
        assertTrue(q.analyzerUnstable.value)
    }

    @Test
    fun drain_reads_all_rows_once_per_drain() {
        val files = (1..130).map { file("Download/f$it.pdf") }
        val scheduler = TestCoroutineScheduler()
        val q = queue(StandardTestDispatcher(scheduler))
        files.forEach { assertTrue(q.offer(it.path)) }

        scheduler.advanceUntilIdle()

        assertTrue(files.all { row(it)?.status == FileStatus.COMPLETE })
        assertEquals("three passes of 64, one count of the table", 1, results.counted)
        assertEquals("never read whole", 0, results.allReads)
    }

    @Test
    fun analyzer_away_new_path_first_and_no_rehash_storm() {
        val old = (1..5).map { file("Download/old$it.zip") }
        old.forEach { engine.script[it.name] = mutableListOf(Answer.Fails("analyzer_unavailable")) }
        val q = queue()
        runBlocking { q.scanPaths(old.map { it.path }, ScanCause.FULL) }
        assertTrue(old.all { row(it)?.status == FileStatus.HASHED })
        val fresh = file("Download/new.zip")
        engine.script[fresh.name] = mutableListOf(Answer.Fails("analyzer_unavailable"))
        engine.hashes.clear()
        now += 60_000

        runBlocking { q.scanPaths(listOf(fresh.path), ScanCause.WATCH) }

        assertEquals("the new download waited for old retries", fresh.path, engine.hashes.first())
        val oldHashes = engine.hashes.count { it != fresh.path }
        assertTrue("every HASHED row was hashed again with the analyzer away: $oldHashes", oldHashes <= 1)
    }

    private fun row(
        path: String,
        verdict: FileVerdict,
        sha256: String?,
    ) = FileScanResultEntity(
        path = path,
        size = 1,
        mtimeMs = 1,
        sha256 = sha256,
        verdict = verdict,
        status = FileStatus.COMPLETE,
        findings = emptyList(),
        issues = emptyList(),
        entries = 0,
        analyzerVersion = 7,
        hashesListAtUnix = LIST_AT,
        scannedAtMs = NOW,
        moveFailure = null,
        alertedKind = null,
    )

    private companion object {
        const val NOW = 1_700_000_000_000L
        const val LIST_AT = 1_700_000_000L
        const val TIMEOUT_MS = 10_000L
        const val MINUTE_MS = 60_000L
        const val HOUR_MS = 60 * MINUTE_MS
        const val DAY_MS = 24 * HOUR_MS
        val EMBEDDED = FileFinding("embedded_executable", "word/setup.exe")
        val PARTIAL_NO_LIST = FileStatus.PARTIAL to listOf("no_hash_list")
        const val SETTLE_MS = 20L
    }
}
