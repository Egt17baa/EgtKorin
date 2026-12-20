// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.DownloadManager
import android.app.Instrumentation
import android.content.ContentUris
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Bundle
import android.os.FileObserver
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.provider.MediaStore
import android.system.Os
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.ui.files.filesCardText
import io.github.egt17baa.egtkorin.ui.files.filesGapText
import io.github.egt17baa.egtkorin.ui.home.HomeState
import io.github.egt17baa.egtkorin.ui.home.HomeViewModel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Director decisions-7 §25.4 (close item R16) and §25.5's facts, in EgtKorin's process with the watch as shipped. Each
 * case runs only when CI names it (`-e e2eLook <case>`, scripts/realtime_matrix.sh's look phase), leaves its files in
 * place for the host's oracle (scripts/look_oracle.py: the lower file system through `adb root` against the FUSE view
 * and the rows dumped here), and logs `rt8 look …` lines, tag `EgtKorinE2E`.
 *
 * - `burst` (T1): 5 000 files by the other app under `-e e2eLookTriggers` both, file-observer, media-store or walks
 *   (both triggers off: only the start recovery and the 15-minute check, run here, look). A looker in the other app
 *   ([Looker]) subscribed to CREATE, MODIFY and CLOSE_WRITE, which looks nothing up, records each file's events
 *   (§25.5.1).
 * - `writers` (T2): writers pausing 0, 1 ms, 10 ms, 100 ms, 1 s, X−0.1 s, X and X+0.1 s (§27.3) between create and
 *   first write; files closed empty and written later; two-part writes whose second part comes about X after the
 *   create, when the watch first looks at an open file.
 * - `never_closed` (T3): EICAR written and its descriptor kept open: analysed whole within [T3_BOUND_MS], then
 *   quarantined, or detected and alerted (§33.5); it fails here otherwise.
 * - `self_look` (§25.5.2, §33.2): the other app reads its own EICAR file's attributes once before writing it, again
 *   until one file reads size 0 after its close; logs EgtKorin's row, MediaStore's row and whether a MediaStore
 *   descriptor opened here reads EICAR.
 * - `isdir`: whether `FileObserver` hands over `IN_ISDIR` for a folder's CREATE and DELETE on this version (§25.3.1).
 * - Review I-4, other ways of writing, judged by the same oracle: `burst_media` and `burst_download` (T1 by
 *   MediaStore's stream and by DownloadManager; `burst_pending` by MediaStore with IS_PENDING, re-review m-C),
 *   `writers_media` and `writers_download` (T2 by the same); `fuse_mtime`
 *   measures whether the folder's `mtime`, read through the mount, moves when another way of writing makes a file in
 *   it (what [LookGate.namesSafeAt] reads), logged per write.
 * - `modify` (director decisions-7 §28.1.2, a measurement): one 64 MiB file in 8 KiB writes, then two written in
 *   turn; the MODIFY events the looker hears and how long after the writes end the last one arrives.
 * - `dropper_late`, `dropper_append` (director decisions-7 §33.1.4): the two droppers, never closed, each held or
 *   detected and alerted within [DROPPER_BOUND_MS].
 * - `stuck_watched` (director decisions-7 §36.2): the positive control's looker while EgtKorin watches; every file the
 *   host's oracle proves stuck must have a row that is not COMPLETE.
 *
 * Nothing here looks up a file of a case while it may be written: rows are read from the database, the files by the
 * host after the instrumentation ended.
 */
@Suppress("LargeClass") // One test per matrix case, each with the scripts' line it logs; split, they share less.
@RunWith(AndroidJUnit4::class)
class LookOracleTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val graph: AppGraph = (context.applicationContext as EgtKorinApplication).graph
    private val storage = E2eWriter(context).storage
    private var scenario: ActivityScenario<MainActivity>? = null
    private var moduleTurnedOn = false
    private val args = InstrumentationRegistry.getArguments()

    /** §38 item 1: EICAR in the app's own list, for the cases whose outcome needs a match (test-only, restored). */
    private val eicarList = E2eEicarList(graph)

    /** §38 item 1: the case's failures, asserted only once its rows are dumped (after a settle) and its end logged. */
    private val failures = mutableListOf<String>()

    /** Whether [settle] ran in this case: [dumpRows] settles first otherwise. */
    private var settled = false

    /**
     * Review h42 I-2: how many [settle]s of this case reached their bound with the queue still busy. Rows dumped after
     * one may be a pass's middle; the stuck cases say it (`settled=`), and the host does not judge them.
     */
    private var settleTimeouts = 0

    /**
     * Re-review n-2: whether the watch had caught up (`coverage.behind` false: the recovery pass owed since the watch's
     * start, or since a later possible loss, ended clean) when a [settle] that waited for it ended: `caught_up`,
     * `behind`, or `not_asked` when no settle of this case waited for the watch.
     */
    private var watchAtSettle = "not_asked"

    @After
    fun tearDown() {
        try {
            if (moduleTurnedOn) {
                runBlocking { graph.settings.update { it.copy(filesEnabled = false, realtimeWatch = true) } }
            }
            eicarList.restore()
        } finally {
            scenario?.close()
            TRIGGER_FLAGS.forEach { hookFile(it).delete() }
        }
    }

    @Test
    fun burst() =
        case("burst") { relative ->
            looked(relative) { looker ->
                val ms = call("burst", relative) { putInt("count", BURST) }.getLong("ms")
                log("rt8 look burst_written ms=$ms")
                settle()
            }
        }

    @Test
    fun writers() =
        case("writers") { relative ->
            looked(relative) { looker ->
                call("writes", relative) {
                    putLongArray("pausesMs", PAUSES)
                    putInt("each", EACH)
                }
                call("writes", relative) {
                    putLongArray("pausesMs", EMPTY_PAUSES)
                    putInt("each", EACH)
                    putBoolean("emptyFirst", true)
                }
                for (pause in TWO_PART_PAUSES) {
                    call("write_slow", "$relative/two-$pause.txt") {
                        putLong("pauseMs", pause)
                        putBoolean("eicar", false)
                    }
                }
                settle()
            }
        }

    /**
     * Director decisions-7 §48.4 (M-10), the «Guardar como» pattern (how many apps, and Clavero, save to `Download`):
     * [SAVE_AS_BURSTS] bursts, each in a folder of its own, of [EACH] files per pause of [SAVE_AS_PAUSES], each
     * created and closed empty, opened again [SAVE_AS_REOPEN_MS] later, then written that pause after the empty close
     * (§53.2). The host's lower-layer oracle judges every file once the pass settled (and the watch caught up); a
     * stuck one with EgtKorin on is a product red, to the director (§53.1: so is a row still the empty version's).
     */
    @Test
    fun save_as() =
        case("save_as") { relative ->
            looked(relative) { looker ->
                repeat(SAVE_AS_BURSTS) { b ->
                    val written =
                        call("save_as", "$relative/b${b + 1}") {
                            putLongArray("pausesMs", SAVE_AS_PAUSES)
                            putInt("each", EACH)
                            putLong("reopenMs", SAVE_AS_REOPEN_MS)
                        }.getInt("count")
                    log(
                        "rt8 look save_as burst=${b + 1} written=$written " +
                            "pauses=${SAVE_AS_PAUSES.joinToString(",")} reopen_ms=$SAVE_AS_REOPEN_MS",
                    )
                }
                settle(watchCaughtUp = true)
                mark("rt8 look save_as settled=${settledWord()} watch=$watchAtSettle")
            }
        }

    /** Review I-4, T1 by MediaStore: [MEDIA_BURST] files inserted and written by MediaStore's stream, one by one. */
    @Test
    fun burst_media() =
        case("burst_media") { relative ->
            looked(relative) { looker ->
                val ms = call("media_burst", relative) { putInt("count", MEDIA_BURST) }.getLong("ms")
                log("rt8 look burst_media_written ms=$ms count=$MEDIA_BURST")
                settle()
            }
        }

    /**
     * Director decisions-7 §31.4 (re-review m-C), T1 by MediaStore as apps normally write through it: [MEDIA_BURST]
     * items inserted with IS_PENDING (a hidden `.pending-…` file), written by its stream, then published (renamed).
     */
    @Test
    fun burst_pending() =
        case("burst_pending") { relative ->
            looked(relative) { looker ->
                val ms =
                    call("media_burst", relative) {
                        putInt("count", MEDIA_BURST)
                        putString("prefix", "pm")
                        putBoolean("pending", true)
                    }.getLong("ms")
                log("rt8 look burst_pending_written ms=$ms count=$MEDIA_BURST")
                settle()
            }
        }

    /**
     * Director decisions-7 §36.2 (`stuck_watched`): the positive control's looker (another app reads each new name's
     * attributes at its CREATE) **while EgtKorin watches**, with the writers direct ([BURST] files), MediaStore with
     * IS_PENDING ([MEDIA_BURST] items) and DownloadManager ([DOWNLOAD_BURST]). The host's oracle requires every file
     * it proves stuck to have a row that is not COMPLETE (`--stuck-not-complete`), and for each stuck file logs what a
     * read through MediaStore's descriptor returns. Also logged, not judged (predicted red, open with the director):
     * [STUCK_SUB_BURST] files written in `sub` under the same kind of looker, then `sub` renamed to `renamed`.
     */
    @Test
    fun stuck_watched() =
        case("stuck_watched") { relative ->
            looked(relative, look = true) { looker ->
                val ms = call("burst", relative) { putInt("count", BURST) }.getLong("ms")
                val pendingMs =
                    call("media_burst", relative) {
                        putInt("count", MEDIA_BURST)
                        putString("prefix", "pp")
                        putBoolean("pending", true)
                    }.getLong("ms")
                LoopbackHttpServer(DOWNLOAD_BODY).use { server -> downloads(server, relative, "dl", DOWNLOAD_BURST) }
                val sub = looker("$relative/sub", look = true)
                val subMs =
                    try {
                        call("burst", "$relative/sub") { putInt("count", STUCK_SUB_BURST) }.getLong("ms")
                    } finally {
                        sub.stopWatching()
                    }
                call("move", "$relative/sub") { putString("to", "$relative/renamed") }
                log(
                    "rt8 look stuck_watched written direct_ms=$ms pending_ms=$pendingMs sub_ms=$subMs " +
                        "looked=${looker.looked()} sub_looked=${sub.looked()} renamed=sub->renamed",
                )
                // Re-review n-2: the watch's own pass ended too, not only the queue idle.
                settle(watchCaughtUp = true)
            }
            // Review h42 I-2: whether the rows just dumped were dumped after the pass settled.
            mark("rt8 look stuck_watched settled=${settledWord()} watch=$watchAtSettle")
        }

    /**
     * Director decisions-7 §42.1, the device check for P-1 (`stuck_restart`): run by the script after `stuck_watched`,
     * on the same folder (`-e e2eLookDir`), in a new EgtKorin process (each `am instrument` starts one; the script
     * compares the pids). The watch starts, its first passes end, the 15-minute check runs once more, and the folder's
     * rows are dumped again: the host's oracle requires, again, every file it proves stuck to have a row that is not
     * COMPLETE (facts run b26a714, API 35: a FAILED row became «COMPLETE, size 0» in the next process).
     */
    @Test
    fun stuck_restart() =
        case("stuck_restart") { relative ->
            val dir = File(storage, relative)
            E2e.waitUntil("$dir watched", STEP_TIMEOUT_MS, POLL_MS) { InotifyProbe.watching(dir) }
            settle()
            SystemClock.sleep(LookGate.X_MS * 2)
            // Re-review n-3: PeriodicFileCheck.run() answers true with no pass when access is missing; the check's
            // own run stamp, written only when a pass ran to its end, must be this call's (`stamped=yes`).
            val access = graph.storageAccess.check()
            val stampBefore = runBlocking { runCatching { graph.periodicChecks.read() }.getOrNull() }
            val checkStartedMs = SystemClock.elapsedRealtime()
            val periodic = runBlocking { graph.periodicFileCheck() }
            val stampAfter = runBlocking { runCatching { graph.periodicChecks.read() }.getOrNull() }
            val stamped = stampAfter != null && stampAfter != stampBefore && stampAfter.elapsedMs >= checkStartedMs
            settle()
            val rows = dumpRows(relative)
            // Review h42 I-2: the rows count only when both settles ended idle (`settled=ok`) and the 15-minute check
            // ran to its end (`periodic=true`); `rescanned=` says how many rows this process wrote (scanned since it
            // started), for the director. Through mark(): the stream keeps it when the log loses it.
            val elapsedSinceStart = SystemClock.elapsedRealtime() - android.os.Process.getStartElapsedRealtime()
            val startedAtMs = System.currentTimeMillis() - elapsedSinceStart
            val rescanned = rows.count { it.scannedAtMs >= startedAtMs }
            val completeEmpty = rows.count { it.status == FileStatus.COMPLETE && it.size == 0L }
            mark(
                "rt8 look stuck_restart settled=${settledWord()} periodic=$periodic stamped=${yesNo(stamped)} " +
                    "access=${yesNo(access)} rescanned=$rescanned pid=${android.os.Process.myPid()} " +
                    "rows=${rows.size} complete_empty=$completeEmpty",
            )
        }

    /**
     * Director decisions-7 §36.2, §42.2 (`media_reads`, a fact for §42.1's step 2): each path the script lists in
     * [MEDIA_PATHS_FILE] (the files `stuck_watched`'s oracle proved stuck, long closed by now), asked of MediaStore
     * from inside an app, this instrumentation in EgtKorin's process, as `self_look` does; in facts run b26a714 the
     * shell's query by `_data` found no row for any of them and nothing was read. One line per path, into the log and
     * into [MEDIA_READS_FILE] (the script reads the file). Director decisions-7 §44.5 (n-4): first the control, the
     * path in [MEDIA_CONTROL_FILE] (a file of the case that is not stuck), read with the same query in this process;
     * only with the control read whole is an outcome for a stuck file a fact.
     */
    @Test
    fun media_reads() {
        assumeTrue("only when CI names it", args.getString(CASE_ARGUMENT) == "media_reads")
        val out = File(context.filesDir, OUT_DIR).apply { mkdirs() }
        val asked = File(out, MEDIA_PATHS_FILE)
        val paths = if (asked.exists()) asked.readLines().filter { it.isNotBlank() } else emptyList()
        val control = File(out, MEDIA_CONTROL_FILE).let { if (it.exists()) it.readText().trim() else "" }
        val reads = File(out, MEDIA_READS_FILE).apply { writeText("") }
        if (control.isNotEmpty()) {
            val line = "rt8 look media_control path=$control ${mediaRead(File(storage, control))}"
            reads.appendText("$line\n")
            log(line)
        }
        for (relative in paths) {
            val line = "rt8 look media_read path=$relative ${mediaRead(File(storage, relative))}"
            reads.appendText("$line\n")
            log(line)
        }
        reads.appendText("rt8 look media_reads asked=${paths.size}\n")
        mark("rt8 look media_reads asked=${paths.size}")
    }

    /**
     * MediaStore's row for [file] by its path and what its descriptor gives: `query_rows=` (how many rows the query
     * returned, `-1` when it returned no cursor), `id=`, `media_size=`, `bytes=` and `sha=` of what was read, and
     * `error=` (the first failure, `-` when none), all on one line.
     */
    @Suppress("TooGenericExceptionCaught") // Whatever the provider throws is the fact to log.
    private fun mediaRead(file: File): String {
        val files = MediaStore.Files.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
        var found = "query_rows=-1 id=none media_size=none"
        var read = "bytes=none sha=none"
        var error = "-"
        try {
            val columns = arrayOf(MediaStore.MediaColumns._ID, MediaStore.MediaColumns.SIZE)
            val where = "${MediaStore.MediaColumns.DATA}=?"
            var id: Long? = null
            context.contentResolver.query(files, columns, where, arrayOf(file.path), null)?.use { c ->
                val first = c.moveToFirst()
                if (first) id = c.getLong(0)
                val size =
                    when {
                        !first -> "none"
                        c.isNull(1) -> "-1"
                        else -> c.getLong(1).toString()
                    }
                found = "query_rows=${c.count} id=${id ?: "none"} media_size=$size"
            }
            val bytes = id?.let { contentBytes(ContentUris.withAppendedId(files, it)) }
            if (bytes != null) {
                val sha = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
                read = "bytes=${bytes.size} sha=$sha"
            } else if (id != null) {
                error = "no_stream"
            }
        } catch (e: Exception) {
            error = "${e.javaClass.simpleName}:${e.message}".replace(Regex("\\s+"), "_")
        }
        return "$found $read error=$error"
    }

    private fun contentBytes(uri: Uri): ByteArray? {
        val stream = context.contentResolver.openInputStream(uri)
        return stream?.use { it.readBytes() }
    }

    /** Review I-4, T1 by DownloadManager: [DOWNLOAD_BURST] downloads from this test's loopback server, all at once. */
    @Test
    fun burst_download() =
        case("burst_download") { relative ->
            looked(relative) { looker ->
                LoopbackHttpServer(DOWNLOAD_BODY).use { server ->
                    downloads(server, relative, "d", DOWNLOAD_BURST)
                }
                settle()
            }
        }

    /**
     * Review I-4, T2 by MediaStore: for each pause of [PAUSES], [MEDIA_EACH] items inserted at once; the stream opened
     * then the pause then the write, and (a second round) the pause then the stream opened and the write.
     */
    @Test
    fun writers_media() =
        case("writers_media") { relative ->
            looked(relative) { looker ->
                for (openFirst in listOf(true, false)) {
                    call("media_writes", relative) {
                        putLongArray("pausesMs", PAUSES)
                        putInt("each", MEDIA_EACH)
                        putBoolean("openFirst", openFirst)
                    }
                }
                settle()
            }
        }

    /**
     * Review I-4, T2 by DownloadManager: for each pause of [DOWNLOAD_PAUSES], [DOWNLOAD_EACH] downloads whose server
     * sends half the body, pauses that long, then the rest (0: the whole body at once).
     */
    @Test
    fun writers_download() =
        case("writers_download") { relative ->
            looked(relative) { looker ->
                val servers = DOWNLOAD_PAUSES.map { LoopbackHttpServer(DOWNLOAD_BODY, pauseAfterHalfMs = it) }
                try {
                    val ids =
                        servers.zip(DOWNLOAD_PAUSES.toList()).flatMap { (server, pause) ->
                            enqueue(server, relative, "p$pause", DOWNLOAD_EACH)
                        }
                    awaitDownloads(ids, "writers_download")
                    log("rt8 look writers_download server_pauses_ms=${servers.map { it.pausesMs.toList() }}")
                } finally {
                    servers.forEach { it.close() }
                }
                settle()
            }
        }

    /**
     * Review I-4: whether the folder's `mtime` read through the mount (what [LookGate.namesSafeAt] reads) moves when a
     * file is made in it by the other app directly, by MediaStore's stream and by DownloadManager. Each write comes
     * after the folder was quiet for more than X; right after it, the folder's `mtime` is read again and a gate asked
     * whether a walk may look up its names at once (`let_through=yes` would let a walk look up the new file before X).
     */
    @Test
    fun fuse_mtime() =
        case("fuse_mtime") { relative ->
            val dir = File(storage, relative)
            val gate = LookGate(eventsWait = false)
            looked(relative) { _ ->
                LoopbackHttpServer(DOWNLOAD_BODY).use { server ->
                    for (i in 0 until MTIME_REPEAT) {
                        for (writer in listOf("direct", "media", "download")) {
                            SystemClock.sleep(LookGate.X_MS + MTIME_QUIET_EXTRA_MS)
                            val before = folderMtime(dir)
                            val start = SystemClock.elapsedRealtime()
                            when (writer) {
                                "direct" -> {
                                    call("write", "$relative/w-$i.txt")
                                }

                                "media" -> {
                                    call("media_burst", relative) {
                                        putInt("count", 1)
                                        putString("prefix", "mt$i")
                                    }
                                }

                                else -> {
                                    awaitDownloads(enqueue(server, relative, "x$i", 1), "fuse_mtime")
                                }
                            }
                            val writeMs = SystemClock.elapsedRealtime() - start
                            val after = folderMtime(dir)
                            val now = gate.now()
                            val let = gate.namesSafeAt(dir, now) <= now
                            log(
                                "rt8 look fuse_mtime writer=$writer i=$i moved=${yesNo(before != after)} " +
                                    "let_through=${yesNo(let)} write_ms=$writeMs before=$before after=$after",
                            )
                        }
                    }
                }
                settle()
            }
        }

    /**
     * Director decisions-7 §28.1.2 (a measurement, no product change): one file of [BIG_BYTES] written in 8 KiB writes,
     * then two such files written in turn; per round the MODIFY events the looker heard and how long after the writes
     * ended its last event came (`drain_ms`).
     */
    @Test
    fun modify() =
        case("modify") { relative ->
            looked(relative) { looker ->
                for (files in 1..2) {
                    val events = looker.events
                    val modifies = looker.modifyTotal()
                    val ms =
                        call("big_writes", relative) {
                            putInt("files", files)
                            putLong("bytes", BIG_BYTES)
                        }.getLong("ms")
                    val ended = SystemClock.elapsedRealtime()
                    runCatching {
                        E2e.waitUntil("the looker quiet", STEP_TIMEOUT_MS, POLL_MS) {
                            SystemClock.elapsedRealtime() - looker.lastAtMs >= DRAIN_QUIET_MS
                        }
                    }
                    log(
                        "rt8 look modify files=$files bytes=$BIG_BYTES write_ms=$ms " +
                            "events=${looker.events - events} modify=${looker.modifyTotal() - modifies} " +
                            "drain_ms=${looker.lastAtMs - ended} by_name=${looker.modifyByName()}",
                    )
                }
                settle()
            }
        }

    /**
     * T3 (director decisions-7 §33.5): EICAR held open by its writer. First, analysed whole within [T3_BOUND_MS]; then,
     * bounded by [T3_OUTCOME_MS], its outcome: quarantined like any other match, or, if the move was refused, its
     * detection row and its alert there. Logs the row's verdict, whether the alert is posted and whether it is held;
     * «complete» and silent fails. The writer keeps it open until the outcome is logged.
     */
    @Test
    fun never_closed() =
        case("never_closed", eicar = true) { relative ->
            val held = "$relative/held.com"
            call("mkdirs", relative)
            val start = SystemClock.elapsedRealtime()
            call("hold", held)
            try {
                val path = File(storage, held).path
                var seenMs = -1L
                runCatching {
                    E2e.waitUntil("EICAR held open analysed whole", T3_BOUND_MS, POLL_MS) {
                        val row = runBlocking { graph.db.fileScans().get(path) }
                        val whole =
                            row != null && row.status == FileStatus.COMPLETE && row.sha256 == EICAR_SHA &&
                                row.size == EICAR_SIZE
                        (whole || held(path)).also { if (it) seenMs = SystemClock.elapsedRealtime() - start }
                    }
                }
                var outcomeMs = -1L
                runCatching {
                    E2e.waitUntil("EICAR held open: quarantined, or its detection and alert", T3_OUTCOME_MS, POLL_MS) {
                        t3Outcome(path).also { if (it) outcomeMs = SystemClock.elapsedRealtime() - start }
                    }
                }
                val row = runBlocking { graph.db.fileScans().get(path) }
                log(
                    "rt8 look t3 seen_ms=$seenMs outcome_ms=$outcomeMs bound_ms=$T3_BOUND_MS " +
                        "outcome_bound_ms=$T3_OUTCOME_MS x_ms=${LookGate.X_MS} " +
                        "row=${row?.status}/${row?.size}/${row?.sha256 == EICAR_SHA} verdict=${row?.verdict} " +
                        "move_failure=${row?.moveFailure} alerted=${row?.alertedKind} " +
                        "alert=${yesNo(fileAlertPosted(path))} held=${yesNo(held(path))}",
                )
                expect(seenMs >= 0) { "T3: EICAR kept open not analysed whole within $T3_BOUND_MS ms" }
                expect(outcomeMs >= 0) { "T3: EICAR kept open neither quarantined nor detected and alerted" }
            } finally {
                dumpThenRelease(relative, held)
            }
        }

    /**
     * Director decisions-7 §33.1.4, the first dropper: the other app creates a file, keeps it open and empty for longer
     * than X, then writes EICAR into it and never closes it. With no close, EgtKorin's look comes a quiet time after
     * the last MODIFY: quarantined, or its detection and alert, within [DROPPER_BOUND_MS] of the write.
     */
    @Test
    fun dropper_late() =
        case("dropper_late", eicar = true) { relative ->
            val held = "$relative/late.com"
            call("mkdirs", relative)
            call("hold_late", held) { putLong("waitMs", LookGate.X_MS + DROPPER_LATE_EXTRA_MS) }
            try {
                dropperOutcome("dropper_late", File(storage, held).path, SystemClock.elapsedRealtime())
            } finally {
                dumpThenRelease(relative, held)
            }
        }

    /**
     * §33.1.4, the second dropper: the other app writes the first bytes of EICAR and keeps the file open; once
     * EgtKorin has a row of that part, it appends the rest, still open. The append is read again with no close:
     * quarantined, or its detection and alert, within [DROPPER_BOUND_MS] of the append.
     */
    @Test
    fun dropper_append() =
        case("dropper_append", eicar = true) { relative ->
            val held = "$relative/grow.com"
            call("mkdirs", relative)
            call("hold_part", held)
            try {
                val path = File(storage, held).path
                val partRead =
                    runCatching {
                        E2e.waitUntil("the first part read", DROPPER_BOUND_MS, POLL_MS) {
                            runBlocking { graph.db.fileScans().get(path) }?.status == FileStatus.COMPLETE
                        }
                    }.isSuccess
                log("rt8 look dropper_append part_read=${yesNo(partRead)}")
                call("hold_rest", held)
                dropperOutcome("dropper_append", path, SystemClock.elapsedRealtime())
            } finally {
                dumpThenRelease(relative, held)
            }
        }

    /**
     * Director decisions-7 §38.3 (a), the judged case: in a folder watched and older than X, the other app creates a
     * file, keeps it open and empty for [HELD_EMPTY_MS], then writes EICAR, still open. The script judges from the
     * trace that EgtKorin did not look at it before its first MODIFY (`dropper_late` does not judge this: its folder
     * is new); the outcome is a dropper's.
     */
    @Test
    fun held_empty() =
        case("held_empty", eicar = true) { relative ->
            val held = "$relative/held.com"
            val dir = File(storage, relative)
            call("mkdirs", relative)
            E2e.waitUntil("$dir watched", STEP_TIMEOUT_MS, POLL_MS) { InotifyProbe.watching(dir) }
            SystemClock.sleep(LookGate.X_MS + HELD_EMPTY_AGE_EXTRA_MS)
            val path = File(storage, held).path
            log("rt8 look held_empty path=$path held_ms=$HELD_EMPTY_MS")
            call("hold_late", held) { putLong("waitMs", HELD_EMPTY_MS) }
            try {
                dropperOutcome("held_empty", path, SystemClock.elapsedRealtime())
            } finally {
                dumpThenRelease(relative, held)
            }
        }

    /**
     * Waits, bounded, for §33.5's outcome for the dropper at [path] written at [writtenAt]; logs it, and its failure is
     * asserted at the case's end (§38 item 1: after its rows are dumped).
     */
    private fun dropperOutcome(
        key: String,
        path: String,
        writtenAt: Long,
    ) {
        var outcomeMs = -1L
        runCatching {
            E2e.waitUntil("$key: quarantined, or its detection and alert", DROPPER_BOUND_MS, POLL_MS) {
                t3Outcome(path).also { if (it) outcomeMs = SystemClock.elapsedRealtime() - writtenAt }
            }
        }
        // §42.2 H-1 (facts run b26a714): the queue stores the row with its match before it moves the file, so the
        // outcome above is true about 250 ms before the move ends, and `held=` read at that instant said `no` for a
        // file that was then moved. The move is waited for, bounded, before `held=` is logged; no move in that time is
        // not a failure (§33.5: detected and alerted is an outcome too).
        val heldFrom = SystemClock.elapsedRealtime()
        if (outcomeMs >= 0) runCatching { E2e.waitUntil("$key: the move ended", HELD_WAIT_MS, POLL_MS) { held(path) } }
        val heldWaitMs = SystemClock.elapsedRealtime() - heldFrom
        val row = runBlocking { graph.db.fileScans().get(path) }
        log(
            "rt8 look $key outcome_ms=$outcomeMs bound_ms=$DROPPER_BOUND_MS x_ms=${LookGate.X_MS} " +
                "row=${row?.status}/${row?.size}/${row?.sha256 == EICAR_SHA} verdict=${row?.verdict} " +
                "alert=${yesNo(fileAlertPosted(path))} held_wait_ms=$heldWaitMs held=${yesNo(held(path))}",
        )
        expect(outcomeMs >= 0) { "$key: EICAR kept open neither quarantined nor detected within $DROPPER_BOUND_MS ms" }
    }

    /** §33.5's outcome for the EICAR file at [path]: held, or its row a match with its own alert posted. */
    private fun t3Outcome(path: String): Boolean =
        held(path) ||
            (
                runBlocking { graph.db.fileScans().get(path) }?.verdict == FileVerdict.KNOWN_MALWARE &&
                    fileAlertPosted(path)
            )

    /**
     * Whether EgtKorin has the alert of the file at [path] posted now (§42.2 H-1: that file's, not any alert on the
     * channel): its row's ([FileAlerts.pathTag]) or its quarantine row's ([FileAlerts.quarantineTag]).
     */
    private fun fileAlertPosted(path: String): Boolean {
        val tags =
            quarantined(path).map { FileAlerts.quarantineTag(it.id) }.toSet() + FileAlerts.pathTag(path)
        return context
            .getSystemService(android.app.NotificationManager::class.java)
            .activeNotifications
            .any { it.notification.channelId == FileAlerts.CHANNEL && it.tag in tags }
    }

    /**
     * §25.5.2 as director decisions-7 §33.2 rules it: the other app writes EICAR files, each read by itself once
     * between its create and its write, until one reads size 0 through the mount after its close (at most
     * [SELF_LOOK_TRIES]); then EgtKorin's row of that file, MediaStore's row, and what MediaStore's descriptor gives
     * here (the script adds what the shell, another process, reads).
     */
    @Test
    fun self_look() =
        case("self_look") { relative ->
            val tried = call("self_look", relative) { putInt("tries", SELF_LOOK_TRIES) }
            val file = "$relative/${tried.getString("name")}"
            log(
                "rt8 look self_look tries=${tried.getInt("tries")} stuck=${yesNo(tried.getBoolean("stuck"))} " +
                    "stat_size=${tried.getLong("statSize")} file=$file",
            )
            SystemClock.sleep(SELF_LOOK_WAIT_MS)
            val path = File(storage, file).path
            val row = runBlocking { graph.db.fileScans().get(path) }
            val media = call("media_row", file)
            val uri = media.getString("uri")
            val read =
                uri?.let { u ->
                    runCatching {
                        context.contentResolver.openInputStream(Uri.parse(u))!!.use { it.readBytes() }
                    }.getOrNull()
                }
            log(
                "rt8 look self_look row=${row?.status}/${row?.size}/${row?.sha256 == EICAR_SHA}/${row?.issues} " +
                    "held=${yesNo(held(path))} " +
                    "media_uri=$uri media_size=${media.getLong("size", -1)} " +
                    "media_read=${read?.size} media_eicar=${read?.let { sha(it) == EICAR_SHA }} eicar_sha=$EICAR_SHA",
            )
            dumpRows(relative)
        }

    /**
     * Director decisions-7 §26.3, §38.2, §40.1 (R-108): a file whose name is not UTF-8 (bytes 0xFF 0xFE), written by
     * the shell into a watched folder while the watch runs, on the build made not debuggable (the debug build's
     * CheckJNI abort is the platform's, §38.2). Logs this process's pid at its start and at its end (the script
     * compares them, and looks for `JNI DETECTED ERROR`) and the name as the folder's listing gives it. Then, judged by
     * the script while the name exists, «Tiempo real» never shown, every emission of the Files tab's state seen
     * ([ShownLog]), not a poll:
     * - **the twin there first** (`shown_twin_first`, [twinFirst]): a clean file named like the mangled name, stored
     *   and under «Tiempo real» (`twin_first`, `shown_before_first`), then the unreadable file written; judged from
     *   that write on, after [NONUTF8_TWIN_FIRST_GRACE_MS] (4X, §41.1), with the FileObserver trigger only;
     * - in the watch, no twin (`shown_watch`), from [NONUTF8_GRACE_MS] after the write; `shown_before` says the claim
     *   was shown before it;
     * - **the twin made after** (`shown_twin_after`): judged from the twin's creation on; then after the 15-minute
     *   check too (`shown_twin`);
     * - **the twin deleted while the unreadable file exists** (`shown_twin_deleted`, `left_after_delete`: the
     *   entries of that name the listing still has), judged from the deletion on;
     * - after a manual full pass (`shown_full`; the pass must not end complete, `full_completed`).
     *
     * Director decisions-7 §57.3 H4 (run c9fcf0d, 34 and 35: the shell's cleanup through the mount removed none of the
     * twin-first folder's 5 entries, and the host's removal as root worked): two runs of this case on the same folder.
     * `-e [PHASE_ARGUMENT] twin_first`: the twin there first, then the shell's cleanup tried and logged (its stderr and
     * each step's exit status), and its fields marked (`twin_first_done`). The script then removes the twin-first
     * folder as root and judges a leftover on what root sees. `-e [PHASE_ARGUMENT] main`: the rest, with the twin-first
     * fields handed back by the script (`-e [FIRST_ARGUMENT]`).
     */
    @Test
    fun nonutf8() =
        case("nonutf8") { relative ->
            val dir = File(storage, relative)
            call("mkdirs", relative)
            E2e.waitUntil("$dir watched", STEP_TIMEOUT_MS, POLL_MS) { InotifyProbe.watching(dir) }
            val debuggable = context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
            val phase = args.getString(PHASE_ARGUMENT) ?: PHASE_MAIN
            mark("rt8 look nonutf8 pid=${android.os.Process.myPid()} debuggable=$debuggable phase=$phase")
            val state = home()
            val shown = ShownLog(state)
            try {
                if (phase == PHASE_TWIN_FIRST) {
                    // §41.1: the twin-first phase with the FileObserver trigger only, so that no MediaStore recovery
                    // lists the folder before a §40 rule can act.
                    startWatch("file-observer")
                    E2e.waitUntil("$dir watched", STEP_TIMEOUT_MS, POLL_MS) { InotifyProbe.watching(dir) }
                    val first = twinFirst(dir, state, shown)
                    // §44.5 H-D, §57.3 H4: the shell's own try, logged; the script removes the folder as root after
                    // this run and judges a leftover on what root sees (a leftover never starts the main run).
                    cleanTwinFolder(twinFolder(dir))
                    mark(
                        "rt8 look nonutf8 twin_first_done twin_first=${first.twin} first_triggers=${first.triggers} " +
                            "shown_before_first=${yesNo(first.before)} shown_twin_first=${yesNo(first.shown)} " +
                            "pid_end=${android.os.Process.myPid()}",
                    )
                    return@case
                }
                // The main run: both triggers again, as the case was asked for.
                startWatch(TRIGGERS_BOTH)
                E2e.waitUntil("$dir watched", STEP_TIMEOUT_MS, POLL_MS) { InotifyProbe.watching(dir) }
                val before = claimShown(state)
                val said = writeNonUtf8(dir)
                // The watch's grace (its event, the debounce, X): what the claim says before it is not judged.
                SystemClock.sleep(NONUTF8_GRACE_MS)
                shown.since()
                SystemClock.sleep(NONUTF8_WAIT_MS - NONUTF8_GRACE_MS)
                val listed = dir.list().orEmpty().toList()
                val watch = shown.since()
                val twin = if (said == "written") twinAfter(dir, listed, shown) else TWIN_NOT_JUDGED
                // pid_end: the script compares it with pid= (the process `am instrument` stops at the end is no
                // evidence).
                mark(
                    "rt8 look nonutf8 shell=${said.ifEmpty { "-" }} " +
                        "listed_utf16=${listed.joinToString(",") { utf16(it) }} alive=yes " +
                        "${twinFirstFields()} grace_first_ms=$NONUTF8_TWIN_FIRST_GRACE_MS " +
                        "shown_before=${yesNo(before)} grace_ms=$NONUTF8_GRACE_MS shown_watch=${yesNo(watch)} " +
                        "$twin " +
                        "pid_end=${android.os.Process.myPid()}",
                )
            } finally {
                shown.stop()
            }
        }

    /**
     * Director decisions-7 §40.1, with the unreadable file in [dir] ([listed]: the folder as listed): the twin made
     * after it, judged from its creation on, and after the 15-minute check too; the twin deleted while the unreadable
     * file exists, judged from the deletion on; then a manual full pass (§38.2). The fields of the judged line.
     */
    private fun twinAfter(
        dir: File,
        listed: List<String>,
        shown: ShownLog,
    ): String {
        // A clean file whose name equals the mangled one (File.list then gives that name twice).
        val mangled = listed.firstOrNull { it.startsWith("x-") }
        val twin =
            mangled?.let { m ->
                runCatching { File(dir, m).writeText("clean\n") }.fold({ "written" }, { "failed" })
            } ?: "none"
        SystemClock.sleep(NONUTF8_JUDGE_MS)
        val twinAfter = shown.since()
        log("rt8 look nonutf8 twin=$twin shown_twin_after=${yesNo(twinAfter)}")
        log("rt8 look periodic=${runBlocking { graph.periodicFileCheck() }}")
        SystemClock.sleep(NONUTF8_JUDGE_MS)
        val twinPeriodic = shown.since()
        val deleted = mangled != null && File(dir, mangled).delete()
        SystemClock.sleep(NONUTF8_JUDGE_MS)
        val twinDeleted = shown.since()
        val left = dir.list().orEmpty().count { it == mangled }
        val full = runBlocking { graph.fullScan.run(FullScanKind.MANUAL) }.completed
        SystemClock.sleep(NONUTF8_JUDGE_MS)
        val fullShown = shown.since()
        return "twin=$twin shown_twin_after=${yesNo(twinAfter)} shown_twin=${yesNo(twinPeriodic)} " +
            "twin_deleted=${yesNo(deleted)} left_after_delete=$left shown_twin_deleted=${yesNo(twinDeleted)} " +
            "full_completed=${yesNo(full)} shown_full=${yesNo(fullShown)}"
    }

    /** The shell writes the file whose name is not UTF-8 into [dir]: `written`, or what it said (36 and later: no). */
    private fun writeNonUtf8(dir: File): String =
        shellScript("n=\"${dir.path}/$NONUTF8_NAME\"; echo x > \"${'$'}n\" && echo written").trim()

    /** Whether «Tiempo real» is shown within [NONUTF8_CLAIM_MS]. */
    private fun claimShown(state: StateFlow<HomeState>): Boolean =
        runCatching {
            E2e.waitUntil("«Tiempo real»", NONUTF8_CLAIM_MS, POLL_MS) {
                RealtimeMatrixTest.Claim.of(state.value.files).shown
            }
        }.isSuccess

    /**
     * §40.1, the twin there first: [twin] says how far the setup got, [before] the claim before, [shown] after,
     * [triggers] the configuration found armed when the unreadable file was written (§41, review m-C).
     */
    private class TwinFirst(
        val twin: String,
        val before: Boolean = false,
        val shown: Boolean = false,
        val triggers: String = "-",
    )

    /**
     * Director decisions-7 §40.1, the twin there first, known by its stored row only (nobody heard it arrive): the
     * mangled name is learned where nothing watches ([dir]'s `stage/deep`, below the watch's depth); a folder with a
     * clean file of that name is made there and moved into [dir], so the watch hands the file on without having heard
     * its `CREATE`; once its row is stored and «Tiempo real» shown, the shell writes the unreadable file beside it.
     * Judged from that write on, after [NONUTF8_TWIN_FIRST_GRACE_MS]: rule (b) acts at the file's close + the
     * debounce's two quiet times + the queue (§41.1), and until then «Tiempo real» may be shown, as for any file inside
     * its debounce. The script requires the rule's own trace line for this folder. Everything is removed afterwards
     * (the next phases need the claim back). `twin_first`: `written`, or `none` (the shell cannot write such a name
     * here: nothing to judge), `move_failed`, `not_watched`, `no_row`.
     */
    @Suppress("ReturnCount") // Each step of the setup that fails says which one, and nothing is judged.
    private fun twinFirst(
        dir: File,
        state: StateFlow<HomeState>,
        shown: ShownLog,
    ): TwinFirst {
        // §44.5 H-D: a folder of its own, beside the main phase's (removed and checked by [cleanTwinFolder]).
        val base = twinFolder(dir).apply { mkdirs() }
        E2e.waitUntil("$base watched", STEP_TIMEOUT_MS, POLL_MS) { InotifyProbe.watching(base) }
        val deep = File(base, "stage/deep").apply { mkdirs() }
        val probe = writeNonUtf8(deep)
        val mangled = deep.list().orEmpty().firstOrNull { it.startsWith("x-") }
        shellScript("rm -f \"${deep.path}/$NONUTF8_NAME\"")
        val made = File(deep, "tw")
        val tw = File(base, "tw")
        run {
            if (probe != "written" || mangled == null) return TwinFirst("none")
            made.mkdirs()
            File(made, mangled).writeText("clean\n")
            if (!made.renameTo(tw)) return TwinFirst("move_failed")
            val watched =
                runCatching { E2e.waitUntil("$tw watched", STEP_TIMEOUT_MS, POLL_MS) { InotifyProbe.watching(tw) } }
            if (watched.isFailure) return TwinFirst("not_watched")
            val twin = File(tw, mangled).path
            val stored =
                runCatching {
                    E2e.waitUntil("the twin's row", STEP_TIMEOUT_MS, POLL_MS) {
                        runBlocking { graph.db.fileScans().under(tw.path) }.any { it.path == twin }
                    }
                }
            if (stored.isFailure) return TwinFirst("no_row")
            val before = claimShown(state)
            shown.since()
            // §41 (review m-A, m-C): the judged window opens here; the script reads the trace from this line to the
            // phase's end line, and the row requires the configuration found armed now.
            val armed = armedTriggers()
            log("rt8 look nonutf8 twin_first_write triggers=$armed")
            val said = writeNonUtf8(tw)
            SystemClock.sleep(NONUTF8_TWIN_FIRST_GRACE_MS)
            shown.since()
            SystemClock.sleep(NONUTF8_JUDGE_MS)
            val twinFirst = shown.since()
            log("rt8 look nonutf8 twin_first=$said listed=${tw.list().orEmpty().count { it == mangled }}")
            return TwinFirst(said.ifEmpty { "-" }, before, twinFirst, armed)
        }
    }

    /**
     * §57.3 H4: the twin-first run's fields as the script hands them to the main run (`-e [FIRST_ARGUMENT]
     * twin_first=…,first_triggers=…,shown_before_first=…,shown_twin_first=…`), space-separated for the judged line;
     * anything else is `twin_first=unknown` (never a green: the row requires `twin_first=written`).
     */
    private fun twinFirstFields(): String {
        val said = args.getString(FIRST_ARGUMENT).orEmpty()
        return if (FIRST_FIELDS.matches(said)) said.replace(',', ' ') else "twin_first=unknown"
    }

    /** §44.5 H-D: the twin-first phase's folder, beside the main phase's [dir] (the script removes both). */
    private fun twinFolder(dir: File): File = File(dir.path + "-tw")

    /**
     * §44.5 H-D: [base] removed by the shell, through the mount. The shell removes the unreadable name, then every
     * entry by its own bytes (`find -delete`); an entry still listed is removed by its inode (`find -inum`), which
     * reaches a name that cannot be typed. §57.3 H4: everything it said (its stderr, each step's exit status, and
     * `left=<entries still there> dir=<yes|no>`) is logged on one line; it judges nothing (the script removes the
     * folder as root and judges what is left on what root sees).
     */
    private fun cleanTwinFolder(base: File) {
        val said = shellScript(TWIN_CLEANUP.replace("@D@", base.path).replace("@N@", NONUTF8_NAME))
        log("rt8 look nonutf8 twin_first_cleanup by=shell ${said.trim().lines().joinToString(" | ")}")
    }

    /** Whether «Tiempo real» ([RealtimeMatrixTest.Claim]) was shown in any emission of [state] since the last ask. */
    private class ShownLog(
        state: StateFlow<HomeState>,
    ) {
        private val seen = AtomicBoolean(false)
        private val job =
            CoroutineScope(Dispatchers.Unconfined).launch {
                state.collect { if (RealtimeMatrixTest.Claim.of(it.files).shown) seen.set(true) }
            }

        fun since(): Boolean = seen.getAndSet(false)

        fun stop() = job.cancel()
    }

    /** [s]'s UTF-16 code units in hex. */
    private fun utf16(s: String): String = s.map { "%04x".format(it.code) }.joinToString("")

    /**
     * Director decisions-7 §26.5's three observations (fact 2), on a cleared app, once its first full pass is done
     * ([firstPass], §33.7): what the Files card and gap say in the first [OVERDUE_START_MS] after the watch starts
     * under «Tiempo real»; the same after [OVERDUE_IDLE_MS] of forced idle (`dumpsys deviceidle force-idle`), and how
     * long the gap takes to clear (at most [OVERDUE_CLEAR_MS]); and whether a notification is posted. Logs
     * `rt8 look overdue …` at each change, with the device's monotonic time (`el_ms`), and each check that ran
     * (`check_ran`); it never fails: `scripts/look_overdue.sh` judges R-115 on those lines.
     */
    @Test
    fun overdue() {
        assumeTrue("only when CI names it", args.getString(CASE_ARGUMENT) == "overdue")
        startWatch(TRIGGERS_BOTH)
        val state = home()
        firstPass(state)
        val start = SystemClock.elapsedRealtime()
        var last = ""
        var lastStamp: CheckStamp? = null
        var seenStart = false
        var fastUntil = 0L

        fun observe(phase: String) {
            val files = state.value.files
            val card = context.resources.getResourceEntryName(filesCardText(files))
            // R-115 (decisions-7 §38.1): each 15-minute check, on the device's monotonic clock, so the script can judge
            // the card against it. The stamp held when the observation starts ran before it (`check_before`, review
            // m-1): only a stamp that changed during the observation is a check that ran in it (`check_ran`). Review
            // m-2: the line carries when it was seen and the card then, from the same snapshot, and the next 70 s are
            // polled at POLL_MS even in the idle phase, so the card's state in the minute after the check is observed.
            val stamp = files.periodicStamp
            if (stamp != null && stamp != lastStamp) {
                val at =
                    "stamp_el_ms=${stamp.elapsedMs} boot=${stamp.boot} " +
                        "el_ms=${SystemClock.elapsedRealtime()} card=$card"
                log(if (seenStart) "rt8 look overdue check_ran $at" else "rt8 look overdue check_before $at")
                fastUntil = SystemClock.elapsedRealtime() + CHECK_FAST_MS
            }
            lastStamp = stamp
            seenStart = true
            val notes =
                context
                    .getSystemService(android.app.NotificationManager::class.java)
                    .activeNotifications
                    .joinToString(",") { "${it.id}/${it.notification.channelId}" }
            val now =
                "watch=${files.watch} gap=${files.gap} overdue=${files.periodicOverdue} " +
                    "card=$card " +
                    "gap_text=${files.gap?.let { context.resources.getResourceEntryName(filesGapText(it)) }} " +
                    "notifications=[$notes]"
            val seconds = (SystemClock.elapsedRealtime() - start) / 1_000
            if (now != last) {
                log("rt8 look overdue phase=$phase t_s=$seconds $now el_ms=${SystemClock.elapsedRealtime()}")
            }
            last = now
        }
        while (SystemClock.elapsedRealtime() - start < OVERDUE_START_MS) {
            observe("start")
            SystemClock.sleep(POLL_MS)
        }
        shellScript("dumpsys deviceidle force-idle")
        val idleEnd = SystemClock.elapsedRealtime() + OVERDUE_IDLE_MS
        while (SystemClock.elapsedRealtime() < idleEnd) {
            observe("idle")
            SystemClock.sleep(if (SystemClock.elapsedRealtime() < fastUntil) POLL_MS else IDLE_POLL_MS)
        }
        shellScript("dumpsys deviceidle unforce")
        val woke = SystemClock.elapsedRealtime()
        while (SystemClock.elapsedRealtime() - woke < OVERDUE_CLEAR_MS) {
            observe("woke")
            if (!state.value.files.periodicOverdue) break
            SystemClock.sleep(POLL_MS)
        }
        observe("end")
        val cleared = (SystemClock.elapsedRealtime() - woke) / 1_000
        log("rt8 look overdue cleared_after_s=$cleared still=${state.value.files.periodicOverdue}")
    }

    /**
     * Director decisions-7 §33.7: the first full pass, run here until it is done (at most [OVERDUE_FIRST_PASS_MS]), so
     * the card can get to its overdue line; logs `rt8 look overdue first_pass done=yes|no` (the script needs yes).
     */
    private fun firstPass(state: StateFlow<HomeState>) {
        val start = SystemClock.elapsedRealtime()
        var runs = 0
        while (!state.value.files.initialFullDone && SystemClock.elapsedRealtime() - start < OVERDUE_FIRST_PASS_MS) {
            runBlocking { graph.fullFileScan(FullScanKind.MANUAL) }
            runs++
            runCatching {
                E2e.waitUntil("the first pass shown", STEP_TIMEOUT_MS, POLL_MS) { state.value.files.initialFullDone }
            }
        }
        log(
            "rt8 look overdue first_pass done=${yesNo(state.value.files.initialFullDone)} " +
                "ms=${SystemClock.elapsedRealtime() - start} runs=$runs",
        )
    }

    private fun home(): StateFlow<HomeState> {
        var model: HomeViewModel? = null
        checkNotNull(scenario).onActivity { model = ViewModelProvider(it)[HomeViewModel::class.java] }
        return checkNotNull(model).state
    }

    @Test
    fun isdir() {
        assumeTrue("only when CI names it", args.getString(CASE_ARGUMENT) == "isdir")
        val dir = File(context.getExternalFilesDir(null), "isdir-${System.nanoTime()}").apply { mkdirs() }
        val masks = ConcurrentHashMap<String, Int>()
        val observer =
            object : FileObserver(dir, CREATE or DELETE or MOVED_TO or MOVED_FROM) {
                override fun onEvent(
                    event: Int,
                    path: String?,
                ) {
                    if (path != null) masks.merge("$path:${event and ALL_EVENTS}", event, Int::or)
                }
            }
        observer.startWatching()
        try {
            val sub = File(dir, "sub")
            check(sub.mkdir())
            check(sub.renameTo(File(dir, "moved")))
            check(File(dir, "moved").delete())
            File(dir, "file.bin").writeText("x")
            SystemClock.sleep(ISDIR_WAIT_MS)
        } finally {
            observer.stopWatching()
            dir.deleteRecursively()
        }

        fun isDir(key: String) = masks[key]?.let { it and FileWatcher.IN_ISDIR != 0 }
        log(
            "rt8 look isdir sdk=${android.os.Build.VERSION.SDK_INT} create=${isDir("sub:${FileObserver.CREATE}")} " +
                "moved_from=${isDir("sub:${FileObserver.MOVED_FROM}")} " +
                "moved_to=${isDir("moved:${FileObserver.MOVED_TO}")} " +
                "delete=${isDir("moved:${FileObserver.DELETE}")} file=${isDir("file.bin:${FileObserver.CREATE}")}",
        )
        // §26.4: whether the app itself can read the kernel's queue size (the script logs the shell's reading).
        val queued =
            runCatching { File(MAX_QUEUED).readText().trim() }.getOrElse { "unreadable:${it.javaClass.simpleName}" }
        log("rt8 look inotify max_queued_events_app=$queued")
        assertEquals("a folder's CREATE carries IN_ISDIR", true, isDir("sub:${FileObserver.CREATE}"))
        assertEquals("a file's CREATE does not", false, isDir("file.bin:${FileObserver.CREATE}"))
    }

    // ---- the cases' frame ----

    /**
     * Runs [body] for [name] when CI names it, with the watch as configured, on a new folder under `Download`; with
     * [eicar], EICAR's hash is in the app's list first ([E2eEicarList]). The failures [expect] collected are asserted
     * last, after the case's rows were dumped and its premise counter and end logged (§38 item 1).
     */
    private fun case(
        name: String,
        eicar: Boolean = false,
        body: (String) -> Unit,
    ) {
        assumeTrue("only when CI names it", args.getString(CASE_ARGUMENT) == name)
        // Facts run ff1f9fd: a case that dumped nothing was judged on the case before it's rows (`row_diff=1`).
        val out = File(context.filesDir, OUT_DIR).apply { mkdirs() }
        File(out, "rows.txt").delete()
        File(out, "events.txt").delete()
        // §42.2 H-3 (facts run b26a714): the script names the folder, so it can delete it whatever happens here (a
        // case's leftover folder flooded every case after it on 35 and 37.2); without it, as before, a name of its own.
        val relative = args.getString(DIR_ARGUMENT) ?: "Download/egtkorin-look-$name-${System.nanoTime()}"
        assertTrue("-e $DIR_ARGUMENT: a case folder, not $relative", relative.startsWith("Download/egtkorin-look-"))
        val config = args.getString(TRIGGERS_ARGUMENT) ?: TRIGGERS_BOTH
        // The case's first and last lines also go into the app's own file and the instrumentation's stream: the log
        // stream lost its head on 35 and 37.2, and with it the folder's name.
        val file = File(out, CASE_FILE)
        file.writeText("case=$name config=$config dir=$relative pid=${android.os.Process.myPid()}\n")
        startWatch(config)
        if (eicar) log("rt8 look eicar_list hashes=${eicarList.install(EICAR_SHA)}")
        // o-3 (ORD-4405): the non-UTF-8 case runs twice into one trace, so each run's first line says which run it
        // is (1: twin-first, 2: main); the script checks both. A case given no phase writes none.
        val run =
            when (args.getString(PHASE_ARGUMENT)) {
                null -> ""
                PHASE_TWIN_FIRST -> " run=1"
                else -> " run=2"
            }
        mark("rt8 look case=$name config=$config dir=$relative pid=${android.os.Process.myPid()}$run")
        body(relative)
        // Director decisions-7 §35.1: closes whose look read bytes with no MODIFY and no gap, in this case's folder.
        val broken = LookGate.process.premiseBrokenUnder(File(storage, relative).path)
        log("rt8 look premise case=$name broken=$broken")
        file.appendText("end case=$name\n")
        mark("rt8 look end case=$name")
        assertTrue("$name: ${failures.joinToString("; ")}", failures.isEmpty())
    }

    /**
     * [line] into the log and into the instrumentation's own stream (`am instrument -w` prints it): the lines the
     * script cannot do without do not depend on the log buffer alone (§42.2 H-3; the build that is not debuggable has
     * no `run-as`, so the app's file cannot be read there).
     */
    private fun mark(line: String) {
        log(line)
        val stream = Bundle().apply { putString(Instrumentation.REPORT_KEY_STREAMRESULT, "\n$line\n") }
        instrumentation.sendStatus(0, stream)
    }

    /** Records a failure of the case unless [ok]; asserted at the case's end, once its rows are dumped. */
    private fun expect(
        ok: Boolean,
        message: () -> String,
    ) {
        if (!ok) failures += message().also { log("rt8 look failed $it") }
    }

    private fun startWatch(config: String) {
        assertTrue("«Acceso a todos los archivos»", graph.storageAccess.check())
        if (scenario == null) scenario = ActivityScenario.launch(MainActivity::class.java)
        moduleTurnedOn = true
        runBlocking { graph.settings.update { it.copy(filesEnabled = true, realtimeWatch = false) } }
        E2e.waitUntil("periodic only", STEP_TIMEOUT_MS) { graph.fileWatch.owner.value == WatchOwner.PERIODIC_ONLY }
        TRIGGER_FLAGS.forEach { hookFile(it).delete() }
        when (config) {
            TRIGGERS_BOTH -> Unit
            "file-observer" -> arm(ONLY_FILE_OBSERVER)
            "media-store" -> arm(ONLY_MEDIA_STORE)
            TRIGGERS_WALKS -> TRIGGER_FLAGS.forEach { arm(it) }
            else -> error("-e $TRIGGERS_ARGUMENT: both, file-observer, media-store or walks, not $config")
        }
        runBlocking { graph.settings.update { it.copy(realtimeWatch = true) } }
        E2e.waitUntil("the service watches", STEP_TIMEOUT_MS) { graph.fileWatch.owner.value == WatchOwner.SERVICE }
        SystemClock.sleep(FileWatchHost.RECOVERY_QUIET_MS)
    }

    /**
     * Until the queue has been idle for [IDLE_MS] (at most [SETTLE_BOUND_MS]); with both triggers off, the 15-minute
     * check is run here first, twice (the first may list while the last files are still within X). Review h42 I-2: a
     * bound reached is not swallowed: it is counted ([settleTimeouts], said as `settled=` by the stuck cases) and
     * said through [mark]. With [watchCaughtUp] (re-review n-2) the watch's own pass must have ended too: the queue
     * idle and the watch not behind, together for [IDLE_MS].
     */
    private fun settle(watchCaughtUp: Boolean = false) {
        settled = true
        if (args.getString(TRIGGERS_ARGUMENT) == TRIGGERS_WALKS) {
            repeat(2) {
                SystemClock.sleep(LookGate.X_MS * 2)
                log("rt8 look periodic=${runBlocking { graph.periodicFileCheck() }}")
            }
        }
        var idleSince = SystemClock.elapsedRealtime()
        runCatching {
            val what = if (watchCaughtUp) "the queue idle and the watch caught up" else "the queue idle"
            E2e.waitUntil("$what for $IDLE_MS ms", SETTLE_BOUND_MS, POLL_MS) {
                val busy =
                    graph.fileQueue.progress.value != FileScanProgress.IDLE ||
                        graph.fileQueue.waiting.value > 0 ||
                        (watchCaughtUp && graph.fileWatch.coverage.value.behind)
                if (busy) idleSince = SystemClock.elapsedRealtime()
                SystemClock.elapsedRealtime() - idleSince >= IDLE_MS
            }
        }.onFailure {
            settleTimeouts++
            mark("rt8 look settle timeout n=$settleTimeouts")
        }
        if (watchCaughtUp) watchAtSettle = if (graph.fileWatch.coverage.value.behind) "behind" else "caught_up"
    }

    /** Review h42 I-2: `ok` when every [settle] of this case ended with the queue idle, else `timeout`. */
    private fun settledWord() = if (settleTimeouts == 0) "ok" else "timeout"

    /** The rows under [relative] and the looker's events into the app's files, for the script (`run-as … cat`). */
    private fun dump(
        relative: String,
        looker: Looker,
    ) {
        // §42.2 H-2: the rows first, so that a looker that does not answer cannot cost them (§36.2 was not judged on
        // any version for it); then the looker stops; then its lines, in pieces.
        val rows = dumpRows(relative)
        looker.stopWatching()
        File(File(context.filesDir, OUT_DIR), "events.txt").writeText(looker.lines().joinToString("") { "$it\n" })
        log(
            "rt8 look dumped rows=${rows.size} events=${looker.names()} looker_events=${looker.events} " +
                "looker_modify=${looker.modifyTotal()}",
        )
    }

    /**
     * Director decisions-7 §40.3 m-3: a case that holds [held] open ends here, in its `finally`: [relative]'s rows are
     * dumped whatever its body threw (a DB read, a call to the other app), before any assert, and [held] is released
     * even when the dump throws.
     */
    private fun dumpThenRelease(
        relative: String,
        held: String,
    ) {
        try {
            dumpRows(relative)
        } finally {
            call("release", held)
        }
    }

    /**
     * [relative]'s rows for the host's oracle (`files/look/rows.txt`), with no looker's events; the rows written.
     * Settles first if the case has not (§38 item 1: rows dumped after a settle). Director decisions-7 §57.3 H1: how
     * many rows were written goes to the log and the instrumentation's stream (`rt8 look rows_dumped rows=N`); the
     * script compares the pulled dump with it (an empty dump is a dump of 0 rows only when N is 0).
     */
    private fun dumpRows(relative: String): List<FileScanResultEntity> {
        if (!settled) settle()
        val rows = runBlocking { graph.db.fileScans().under(File(storage, relative).path) }
        val out = File(context.filesDir, OUT_DIR).apply { mkdirs() }
        File(out, "rows.txt").writeText(
            rows.joinToString("") { r ->
                "row ${r.status} ${r.size} ${r.sha256 ?: "-"} ${r.path.removePrefix(storage.path + "/")}\n"
            },
        )
        File(out, "events.txt").writeText("")
        mark("rt8 look rows_dumped rows=${rows.size}")
        return rows
    }

    /**
     * [body] with a looker on [relative]; then, whatever [body] threw, the rows and the looker's events are dumped
     * ([dump]). §42.2 H-2: the first failure is the one that surfaces; a failure of the dump is added to it, and is
     * thrown only when [body] did not fail.
     */
    @Suppress("TooGenericExceptionCaught") // Whatever the body threw is kept and thrown again, never swallowed.
    private fun looked(
        relative: String,
        look: Boolean = false,
        body: (Looker) -> Unit,
    ) {
        val looker = looker(relative, look)
        var first: Throwable? = null
        try {
            body(looker)
        } catch (t: Throwable) {
            first = t
        }
        try {
            dump(relative, looker)
        } catch (t: Throwable) {
            first?.addSuppressed(t) ?: run { first = t }
        }
        first?.let { throw it }
    }

    /**
     * The test looker on [relative], in the other app's process (it makes the folder first); with [look] (§36.2) it
     * reads each new name's attributes at its CREATE, as the positive control's looker does.
     */
    private fun looker(
        relative: String,
        look: Boolean = false,
    ): Looker = Looker(relative).also { call("looker_start", relative) { putBoolean("look", look) } }

    /**
     * CREATE, MODIFY and CLOSE_WRITE of a folder's files, in order, by name; it never looks a file up (§25.5.1). It
     * runs in the other app (e2e-writer's `looker_*`), not here: Android's FileObserver shares one inotify descriptor
     * per process and adds each watch without IN_MASK_ADD, so a second observer of the case's folder in EgtKorin's
     * process would replace EgtKorin's own watch of it (mask and observer), and stopping it would end that watch.
     */
    private inner class Looker(
        private val relative: String,
    ) {
        private var stopped: Bundle? = null

        fun stopWatching() {
            if (stopped == null) stopped = call("looker_stop", relative)
        }

        /** The counts only (§42.2 H-2: the names come in pieces, [lines]); a stopped looker's are kept. */
        private fun state(): Bundle = stopped ?: call("looker_state", relative)

        /** §28.1.2: every event heard, the MODIFY events (by name), and when (elapsed ms) the last one came. */
        val events: Int get() = state().getInt("events")
        val lastAtMs: Long get() = state().getLong("lastAtMs")

        fun modifyTotal(): Int = state().getInt("modify")

        /** The MODIFY count of each name: asked for apart, for a case with a few names. */
        fun modifyByName(): String {
            val state = call("looker_state", relative) { putBoolean("modifyByName", true) }
            return state.getString("modifyByName").orEmpty()
        }

        fun names(): Int = state().getInt("names")

        fun looked(): Int = state().getInt("looked")

        /**
         * Every name's events, [LOOKER_PAGE] names a call (§42.2 H-2: one answer with 6 050 names was about 1 150 KB,
         * over a binder transaction's limit, and came back null). The other app answers a stopped looker too.
         */
        fun lines(): List<String> {
            val all = mutableListOf<String>()
            while (true) {
                val piece =
                    call("looker_lines", relative) {
                        putInt("from", all.size)
                        putInt("count", LOOKER_PAGE)
                    }
                val lines = piece.getStringArray("lines").orEmpty()
                all += lines
                if (lines.isEmpty() || all.size >= piece.getInt("total")) return all
            }
        }
    }

    private fun call(
        method: String,
        arg: String,
        extras: Bundle.() -> Unit = {},
    ): Bundle {
        val reply = context.contentResolver.call(WRITER, method, arg, Bundle().apply(extras))
        assertNotNull("the e2e writer did not answer $method", reply)
        assertTrue("the e2e writer failed $method: ${reply!!.getString("error")}", reply.getBoolean("ok"))
        return reply
    }

    private fun shellScript(script: String): String {
        val (out, input) = instrumentation.uiAutomation.executeShellCommandRw("sh")
        ParcelFileDescriptor.AutoCloseOutputStream(input).use { it.write("$script\n".toByteArray()) }
        return ParcelFileDescriptor.AutoCloseInputStream(out).use { it.readBytes().toString(Charsets.UTF_8) }
    }

    /** The trigger configuration armed now, read from the hook files themselves ([startWatch] arms them). */
    private fun armedTriggers(): String {
        val observerOnly = hookFile(ONLY_FILE_OBSERVER).exists()
        val mediaOnly = hookFile(ONLY_MEDIA_STORE).exists()
        return when {
            observerOnly && mediaOnly -> TRIGGERS_WALKS
            observerOnly -> "file-observer"
            mediaOnly -> "media-store"
            else -> TRIGGERS_BOTH
        }
    }

    private fun hookFile(name: String): File = File(File(context.filesDir, HOOKS_DIR), name)

    private fun arm(name: String) {
        val hook = hookFile(name).also { it.parentFile?.mkdirs() }
        assertTrue("armed $hook", hook.createNewFile() || hook.exists())
    }

    private fun log(line: String) = E2e.log(line)

    /** Whether EgtKorin moved the EICAR file at [path] into the quarantine (its original is then gone). */
    private fun held(path: String): Boolean = quarantined(path).isNotEmpty()

    /** The quarantine rows of the EICAR file that was at [path] (by its folder and its hash). */
    private fun quarantined(path: String) =
        runBlocking { graph.db.quarantine().inState(QuarantineState.entries) }.filter {
            it.originalDir == File(path).parent && it.sha256 == EICAR_SHA
        }

    private fun yesNo(b: Boolean) = if (b) "yes" else "no"

    /** A folder's own `mtime` in ns through the mount (a lookup of the folder, never of a name in it); -1 if unread. */
    private fun folderMtime(dir: File): Long =
        runCatching { Os.stat(dir.path).let { it.st_mtim.tv_sec * NS_PER_S + it.st_mtim.tv_nsec } }.getOrDefault(-1L)

    /** [count] downloads by the other app from [server] into [relative] (`<prefix>-<i>.txt`), until all ended. */
    private fun downloads(
        server: LoopbackHttpServer,
        relative: String,
        prefix: String,
        count: Int,
    ) {
        val start = SystemClock.elapsedRealtime()
        awaitDownloads(enqueue(server, relative, prefix, count), prefix)
        log(
            "rt8 look downloads prefix=$prefix n=$count ms=${SystemClock.elapsedRealtime() - start} " +
                "requests=${server.requests.get()}",
        )
    }

    private fun enqueue(
        server: LoopbackHttpServer,
        relative: String,
        prefix: String,
        count: Int,
    ): List<Long> {
        val sub = relative.removePrefix("Download/")
        return (0 until count).map { i ->
            val name = "$sub/$prefix-$i.txt"
            call("download", server.url("$prefix-$i.txt")) { putString("name", name) }.getLong("id")
        }
    }

    /**
     * Until every download of [ids] ended (at most [DOWNLOAD_BOUND_MS]); unless all succeeded, the case fails at its
     * end (§38 item 1: its rows and the oracle still run). Logs how long they took (§40.3 m-2).
     */
    private fun awaitDownloads(
        ids: List<Long>,
        what: String,
    ) {
        val status = HashMap<Long, Int>()
        val start = SystemClock.elapsedRealtime()
        runCatching {
            E2e.waitUntil("$what: downloads ended", DOWNLOAD_BOUND_MS, POLL_MS) {
                ids.forEach { status[it] = call("download_status", it.toString()).getInt("status") }
                status.values.all { it == DownloadManager.STATUS_SUCCESSFUL || it == DownloadManager.STATUS_FAILED }
            }
        }
        val ok = status.values.count { it == DownloadManager.STATUS_SUCCESSFUL }
        // §40.3 m-2: the measured duration next to the bound, so the margin is seen in every run.
        log(
            "rt8 look downloads_ended what=$what n=${ids.size} ok=$ok " +
                "duration_ms=${SystemClock.elapsedRealtime() - start} bound_ms=$DOWNLOAD_BOUND_MS",
        )
        expect(ok == ids.size) { "$what: downloads that succeeded: $ok of ${ids.size}" }
    }

    private companion object {
        const val CASE_ARGUMENT = "e2eLook"
        const val TRIGGERS_ARGUMENT = "e2eLookTriggers"
        const val TRIGGERS_BOTH = "both"
        const val TRIGGERS_WALKS = "walks"
        const val HOOKS_DIR = "test-hooks"
        const val ONLY_FILE_OBSERVER = "watch-only-file-observer"
        const val ONLY_MEDIA_STORE = "watch-only-media-store"
        val TRIGGER_FLAGS = listOf(ONLY_FILE_OBSERVER, ONLY_MEDIA_STORE)
        const val OUT_DIR = "look"

        /** §42.2 H-3: the case's folder, named by the script (so it can always delete it). */
        const val DIR_ARGUMENT = "e2eLookDir"

        /** §42.2 H-3: the case's first line (case, config, folder, pid) and its end, in the app's own files. */
        const val CASE_FILE = "case.txt"

        /** §42.2: the paths `media_reads` is asked to read (the script writes it), and its lines (the script reads). */
        const val MEDIA_PATHS_FILE = "media-paths.txt"
        const val MEDIA_READS_FILE = "media-reads.txt"

        /** §44.5 (n-4): the control path of `media_reads`, a file of the case not stuck (the script writes it). */
        const val MEDIA_CONTROL_FILE = "media-control.txt"
        const val BURST = 5_000
        const val MEDIA_BURST = 1_000

        /** §36.2: the files written in `sub` before it is renamed (logged, not judged). */
        const val STUCK_SUB_BURST = 1_000

        /** §33.4: 8 pauses × 32 × 2 rounds = 512 files by MediaStore (ff1f9fd's 48 judged little). */
        const val MEDIA_EACH = 32

        const val DOWNLOAD_BURST = 50

        /**
         * §38.5.3: 5 pauses × 40 = 200 downloads. The 37 images download one at a time (run 1ea358e: 369 of 500 in
         * the 600 s bound); one at a time these take about 40 × (0 + 1 + 2.9 + 3 + 3.1) s = 400 s, within
         * [DOWNLOAD_BOUND_MS].
         */
        const val DOWNLOAD_EACH = 40

        val DOWNLOAD_PAUSES = longArrayOf(0, 1_000, LookGate.X_MS - 100, LookGate.X_MS, LookGate.X_MS + 100)
        val DOWNLOAD_BODY: ByteArray = "EgtKorin e2e download\n".repeat(64).toByteArray()
        const val DOWNLOAD_BOUND_MS = 600_000L
        const val MTIME_REPEAT = 3
        const val MTIME_QUIET_EXTRA_MS = 500L
        const val BIG_BYTES = 64L * 1024 * 1024
        const val DRAIN_QUIET_MS = 2_000L
        const val NS_PER_S = 1_000_000_000L
        const val EACH = 20
        val PAUSES = longArrayOf(0, 1, 10, 100, 1_000, LookGate.X_MS - 100, LookGate.X_MS, LookGate.X_MS + 100)
        val EMPTY_PAUSES = longArrayOf(100, LookGate.X_MS + 100)
        val TWO_PART_PAUSES = longArrayOf(LookGate.X_MS - 100, LookGate.X_MS, LookGate.X_MS + 100)

        /**
         * §48.4 (M-10), §53.2: when each first write lands after the empty close, X - 100 ms and X + 100 ms,
         * 2X - 100 ms and 2X + 100 ms among them (the debouncer looks at X and 2X from the close); the first at the
         * reopen.
         */
        val SAVE_AS_PAUSES = longArrayOf(500, 1_000, 2_900, 3_100, 5_900, 6_100)
        const val SAVE_AS_BURSTS = 3

        /** How long after the empty file's close the «Guardar como» writer opens it again. */
        const val SAVE_AS_REOPEN_MS = 500L

        /** §25.3.2: offered X after its CREATE, then the queue's scan: a minute is far above it. */
        const val T3_BOUND_MS = 60_000L

        /** §33.5: the queue's scan, the move and the alert after the whole read: two minutes is far above them. */
        const val T3_OUTCOME_MS = 120_000L

        /**
         * §33.1.4's bound for both droppers, stated: Q (the quiet time after the last MODIFY, 3 s) and the row's scan,
         * the move and the alert (the design note's 10 s); no close.
         */
        const val DROPPER_BOUND_MS = LookGate.X_MS + 10_000L

        /** How much longer than X the first dropper keeps its file empty before it writes. */
        const val DROPPER_LATE_EXTRA_MS = 1_000L

        /** §38.3 (a): how long the held file stays open and empty before it is written. */
        const val HELD_EMPTY_MS = 4_000L

        /** §38.3 (a): how much older than X its folder is (watched) when the file is created. */
        const val HELD_EMPTY_AGE_EXTRA_MS = 2_000L

        const val SELF_LOOK_WAIT_MS = 60_000L

        /** §33.2: at most this many files until one is stuck by its own writer's look. */
        const val SELF_LOOK_TRIES = 2_000
        const val ISDIR_WAIT_MS = 1_000L
        const val OVERDUE_FIRST_PASS_MS = 10 * 60_000L
        const val OVERDUE_START_MS = 300_000L
        const val OVERDUE_IDLE_MS = 46 * 60_000L
        const val OVERDUE_CLEAR_MS = 20 * 60_000L
        const val IDLE_POLL_MS = 10_000L

        // Review m-2 of R-115: after a new 15-minute stamp, the minute the script judges (and 10 s more) polls fast.
        const val CHECK_FAST_MS = 70_000L
        const val MAX_QUEUED = "/proc/sys/fs/inotify/max_queued_events"

        /** The judged line's fields of [twinAfter] where the shell could not write the name: nothing judged. */
        const val TWIN_NOT_JUDGED =
            "twin=- shown_twin_after=no shown_twin=no twin_deleted=- left_after_delete=-1 shown_twin_deleted=no " +
                "full_completed=- shown_full=no"

        /** §57.3 H4: which run of [nonutf8] this is (`twin_first` or `main`, the default). */
        const val PHASE_ARGUMENT = "e2eLookPhase"
        const val PHASE_TWIN_FIRST = "twin_first"
        const val PHASE_MAIN = "main"

        /** §57.3 H4: the twin-first run's fields, handed to the main run by the script ([twinFirstFields]). */
        const val FIRST_ARGUMENT = "e2eLookFirst"
        val FIRST_FIELDS = Regex("[a-z_]+=[A-Za-z0-9_-]+(,[a-z_]+=[A-Za-z0-9_-]+)*")

        /**
         * §44.5 H-D: the twin-first folder's removal through the mount (`@D@`: the folder, `@N@`: [NONUTF8_NAME]); the
         * last line says what is left. By inode: `ls -i` lists every entry's inode, and `find -inum` deletes the entry
         * by the bytes it reads. §57.3 H4: stderr kept (into the answer) and each step's exit status said.
         */
        val TWIN_CLEANUP =
            """
            exec 2>&1
            set -- "@D@"
            rm -f "$1/tw/@N@" "$1/stage/deep/@N@"
            echo "status rm=$?"
            find "$1" -depth -mindepth 1 -delete
            echo "status find=$?"
            ls -aRi "$1" \
              | awk -v d="$1" '$1 ~ /^[0-9]+$/ && $2 != "." && $2 != ".." {
                  print "find \"" d "\" -mindepth 1 -inum " $1 " -delete" }' \
              | sh
            echo "status inum=$?"
            rmdir "$1/tw" "$1/stage/deep" "$1/stage" "$1"
            echo "status rmdir=$?"
            echo "left=$(find "$1" -mindepth 1 | wc -l | tr -d ' ') dir=$([ -e "$1" ] && echo yes || echo no)"
            """.trimIndent()

        /** The file whose name is not UTF-8, as the shell writes it (bytes 0xFF 0xFE). */
        const val NONUTF8_NAME = "x-$(printf '\\377\\376').txt"

        /** X, the debounce, a recovery's quiet time and its pass: the name's fate is in the trace by then. */
        const val NONUTF8_WAIT_MS = 30_000L

        /** §38.2: the watch's grace after the name is written (its event, the debounce, X), not judged. */
        const val NONUTF8_GRACE_MS = LookGate.X_MS * 2

        /**
         * §41.1: the twin-first phase's grace after the write. Rule (b) acts at the close + the debounce's two quiet
         * times (2X) + the queue; 4X leaves the queue 2X.
         */
        const val NONUTF8_TWIN_FIRST_GRACE_MS = LookGate.X_MS * 4

        /** §38.2: how long the claim is waited for before the name is written. */
        const val NONUTF8_CLAIM_MS = 120_000L

        /** §38.2, §40.1: how long each judged window lasts (the twin's three, the check's and the full pass's). */
        const val NONUTF8_JUDGE_MS = 30_000L
        const val SETTLE_BOUND_MS = 1_200_000L
        const val IDLE_MS = 30_000L
        const val STEP_TIMEOUT_MS = 60_000L
        const val POLL_MS = 500L

        /** §42.2 H-2: the names one `looker_lines` call asks for (the other app caps it at the same number). */
        const val LOOKER_PAGE = 500

        /** §42.2 H-1: how long a dropper's outcome waits for the move into the quarantine before it logs `held=`. */
        const val HELD_WAIT_MS = 10_000L
        val WRITER: Uri = Uri.parse("content://${E2eWriter.PACKAGE}")
        val EICAR_SHA: String = sha(E2eSamples.eicar())
        val EICAR_SIZE: Long = E2eSamples.eicar().size.toLong()

        fun sha(bytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}
