// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Bundle
import android.os.FileObserver
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.ui.files.filesCardText
import io.github.egt17baa.egtkorin.ui.files.filesGapText
import io.github.egt17baa.egtkorin.ui.home.HomeState
import io.github.egt17baa.egtkorin.ui.home.HomeViewModel
import kotlinx.coroutines.flow.StateFlow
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

/**
 * Director decisions-7 §25.4 (close item R16) and §25.5's facts, in EgtKorin's process with the watch as shipped. Each
 * case runs only when CI names it (`-e e2eLook <case>`, scripts/realtime_matrix.sh's look phase), leaves its files in
 * place for the host's oracle (scripts/look_oracle.py: the lower file system through `adb root` against the FUSE view
 * and the rows dumped here), and logs `rt8 look …` lines, tag `EgtKorinE2E`.
 *
 * - `burst` (T1): 5 000 files by the other app under `-e e2eLookTriggers` both, file-observer, media-store or walks
 *   (both triggers off: only the start recovery and the 15-minute check, run here, look). A looker here subscribed to
 *   CREATE, MODIFY and CLOSE_WRITE, which looks nothing up, records each file's events (§25.5.1).
 * - `writers` (T2): writers pausing 0, 1 ms, 10 ms, 100 ms, 1 s, X−0.1 s, X and X+0.1 s (§27.3) between create and
 *   first write; files closed empty and written later; two-part writes whose second part comes about X after the
 *   create, when the watch first looks at an open file.
 * - `never_closed` (T3): EICAR written and its descriptor kept open: analysed whole within [T3_BOUND_MS]; it fails
 *   here.
 * - `self_look` (§25.5.2): the other app reads its own EICAR file's attributes once before writing it; logs EgtKorin's
 *   row, MediaStore's row and whether a MediaStore descriptor opened here reads EICAR.
 * - `isdir`: whether `FileObserver` hands over `IN_ISDIR` for a folder's CREATE and DELETE on this version (§25.3.1).
 *
 * Nothing here looks up a file of a case while it may be written: rows are read from the database, the files by the
 * host after the instrumentation ended.
 */
@RunWith(AndroidJUnit4::class)
class LookOracleTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val graph: AppGraph = (context.applicationContext as EgtKorinApplication).graph
    private val storage = E2eWriter(context).storage
    private var scenario: ActivityScenario<MainActivity>? = null
    private var moduleTurnedOn = false
    private val args = InstrumentationRegistry.getArguments()

    @After
    fun tearDown() {
        try {
            if (moduleTurnedOn) {
                runBlocking { graph.settings.update { it.copy(filesEnabled = false, realtimeWatch = true) } }
            }
        } finally {
            scenario?.close()
            TRIGGER_FLAGS.forEach { hookFile(it).delete() }
        }
    }

    @Test
    fun burst() =
        case("burst") { relative ->
            val looker = looker(relative)
            try {
                val ms = call("burst", relative) { putInt("count", BURST) }.getLong("ms")
                log("rt8 look burst_written ms=$ms")
                settle()
            } finally {
                looker.stopWatching()
                dump(relative, looker)
            }
        }

    @Test
    fun writers() =
        case("writers") { relative ->
            val looker = looker(relative)
            try {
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
            } finally {
                looker.stopWatching()
                dump(relative, looker)
            }
        }

    @Test
    fun never_closed() =
        case("never_closed") { relative ->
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
                val row = runBlocking { graph.db.fileScans().get(path) }
                log(
                    "rt8 look t3 seen_ms=$seenMs bound_ms=$T3_BOUND_MS x_ms=${LookGate.X_MS} " +
                        "row=${row?.status}/${row?.size}/${row?.sha256 == EICAR_SHA} held=${yesNo(held(path))}",
                )
                assertTrue("T3: EICAR kept open not analysed whole within $T3_BOUND_MS ms", seenMs >= 0)
            } finally {
                call("release", held)
            }
        }

    @Test
    fun self_look() =
        case("self_look") { relative ->
            val file = "$relative/self-look.com"
            call("self_look", file)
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
        }

    /**
     * Director decisions-7 §26.3 (R-108): a file whose name is not UTF-8 (bytes 0xFF 0xFE), written by the shell into a
     * watched folder while the watch runs. Logs this process's pid (the script compares it after the run, and looks for
     * `JNI DETECTED ERROR`), the name as the folder's listing gives it, and whether the build is debuggable (CheckJNI).
     * The script runs it on the debug build and on the same build made not debuggable.
     */
    @Test
    fun nonutf8() =
        case("nonutf8") { relative ->
            val dir = File(storage, relative)
            call("mkdirs", relative)
            E2e.waitUntil("$dir watched", STEP_TIMEOUT_MS, POLL_MS) { InotifyProbe.watching(dir) }
            val debuggable = context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
            log("rt8 look nonutf8 pid=${android.os.Process.myPid()} debuggable=$debuggable")
            val name = "${dir.path}/x-$(printf '\\377\\376').txt"
            val said = shellScript("n=\"$name\"; echo x > \"${'$'}n\" && echo written")
            SystemClock.sleep(NONUTF8_WAIT_MS)
            val names =
                dir.list().orEmpty().joinToString(",") { listed ->
                    listed.map { "%04x".format(it.code) }.joinToString("")
                }
            log("rt8 look nonutf8 shell=${said.trim().ifEmpty { "-" }} listed_utf16=$names alive=yes")
        }

    /**
     * Director decisions-7 §26.5's three observations (fact 2), on a cleared app: what the Files card and gap say in
     * the first [OVERDUE_START_MS] after the watch starts under «Tiempo real»; the same after [OVERDUE_IDLE_MS] of
     * forced idle (`dumpsys deviceidle force-idle`), and how long the gap takes to clear (at most [OVERDUE_CLEAR_MS]);
     * and whether a notification is posted. Logs `rt8 look overdue …` at each change; it never fails.
     */
    @Test
    fun overdue() {
        assumeTrue("only when CI names it", args.getString(CASE_ARGUMENT) == "overdue")
        startWatch(TRIGGERS_BOTH)
        val state = home()
        val start = SystemClock.elapsedRealtime()
        var last = ""

        fun observe(phase: String) {
            val files = state.value.files
            val notes =
                context
                    .getSystemService(android.app.NotificationManager::class.java)
                    .activeNotifications
                    .joinToString(",") { "${it.id}/${it.notification.channelId}" }
            val now =
                "watch=${files.watch} gap=${files.gap} overdue=${files.periodicOverdue} " +
                    "card=${context.resources.getResourceEntryName(filesCardText(files))} " +
                    "gap_text=${files.gap?.let { context.resources.getResourceEntryName(filesGapText(it)) }} " +
                    "notifications=[$notes]"
            val seconds = (SystemClock.elapsedRealtime() - start) / 1_000
            if (now != last) log("rt8 look overdue phase=$phase t_s=$seconds $now")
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
            SystemClock.sleep(IDLE_POLL_MS)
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

    /** Runs [body] for [name] when CI names it, with the watch as configured, on a new folder under `Download`. */
    private fun case(
        name: String,
        body: (String) -> Unit,
    ) {
        assumeTrue("only when CI names it", args.getString(CASE_ARGUMENT) == name)
        val config = args.getString(TRIGGERS_ARGUMENT) ?: TRIGGERS_BOTH
        startWatch(config)
        val relative = "Download/egtkorin-look-$name-${System.nanoTime()}"
        log("rt8 look case=$name config=$config dir=$relative")
        body(relative)
        log("rt8 look end case=$name")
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
     * check is run here first, twice (the first may list while the last files are still within X).
     */
    private fun settle() {
        if (args.getString(TRIGGERS_ARGUMENT) == TRIGGERS_WALKS) {
            repeat(2) {
                SystemClock.sleep(LookGate.X_MS * 2)
                log("rt8 look periodic=${runBlocking { graph.periodicFileCheck() }}")
            }
        }
        var idleSince = SystemClock.elapsedRealtime()
        runCatching {
            E2e.waitUntil("the queue idle for $IDLE_MS ms", SETTLE_BOUND_MS, POLL_MS) {
                val busy =
                    graph.fileQueue.progress.value != FileScanProgress.IDLE || graph.fileQueue.waiting.value > 0
                if (busy) idleSince = SystemClock.elapsedRealtime()
                SystemClock.elapsedRealtime() - idleSince >= IDLE_MS
            }
        }.onFailure { log("rt8 look settle timeout") }
    }

    /** The rows under [relative] and the looker's events into the app's files, for the script (`run-as … cat`). */
    private fun dump(
        relative: String,
        looker: Looker,
    ) {
        val rows = runBlocking { graph.db.fileScans().under(File(storage, relative).path) }
        val out = File(context.filesDir, OUT_DIR).apply { mkdirs() }
        File(out, "rows.txt").writeText(
            rows.joinToString("") { r ->
                "row ${r.status} ${r.size} ${r.sha256 ?: "-"} ${r.path.removePrefix(storage.path + "/")}\n"
            },
        )
        File(out, "events.txt").writeText(
            looker.kinds.entries.joinToString("") { (name, kinds) ->
                "ev $relative/$name ${synchronized(kinds) { kinds.joinToString(",") }}\n"
            },
        )
        log("rt8 look dumped rows=${rows.size} events=${looker.kinds.size}")
    }

    /**
     * The test looker on [relative], made first: inotify cannot watch a folder that does not exist yet, so a looker
     * started before the writer made the folder heard nothing (its events.txt was empty). The writer's own `mkdirs`
     * then finds it made; the burst follows at once, as before.
     */
    private fun looker(relative: String): Looker {
        call("mkdirs", relative)
        return Looker(File(storage, relative)).also { it.startWatching() }
    }

    /** CREATE, MODIFY and CLOSE_WRITE of a folder's files, in order, by name; it never looks a file up (§25.5.1). */
    private class Looker(
        dir: File,
    ) : FileObserver(dir, CREATE or MODIFY or CLOSE_WRITE) {
        val kinds = ConcurrentHashMap<String, MutableList<String>>()

        override fun onEvent(
            event: Int,
            path: String?,
        ) {
            if (path == null) return
            val kind =
                when (event and ALL_EVENTS) {
                    CREATE -> "C"
                    MODIFY -> "M"
                    CLOSE_WRITE -> "W"
                    else -> return
                }
            val list = kinds.getOrPut(path) { mutableListOf() }
            synchronized(list) { if (list.lastOrNull() != kind) list += kind }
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

    private fun hookFile(name: String): File = File(File(context.filesDir, HOOKS_DIR), name)

    private fun arm(name: String) {
        val hook = hookFile(name).also { it.parentFile?.mkdirs() }
        assertTrue("armed $hook", hook.createNewFile() || hook.exists())
    }

    private fun log(line: String) = E2e.log(line)

    /** Whether EgtKorin moved the EICAR file at [path] into the quarantine (its original is then gone). */
    private fun held(path: String): Boolean =
        runBlocking { graph.db.quarantine().inState(QuarantineState.entries) }.any {
            it.originalDir == File(path).parent && it.sha256 == EICAR_SHA
        }

    private fun yesNo(b: Boolean) = if (b) "yes" else "no"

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
        const val BURST = 5_000
        const val EACH = 20
        val PAUSES = longArrayOf(0, 1, 10, 100, 1_000, LookGate.X_MS - 100, LookGate.X_MS, LookGate.X_MS + 100)
        val EMPTY_PAUSES = longArrayOf(100, LookGate.X_MS + 100)
        val TWO_PART_PAUSES = longArrayOf(LookGate.X_MS - 100, LookGate.X_MS, LookGate.X_MS + 100)

        /** §25.3.2: offered X after its CREATE, then the queue's scan: a minute is far above it. */
        const val T3_BOUND_MS = 60_000L
        const val SELF_LOOK_WAIT_MS = 60_000L
        const val ISDIR_WAIT_MS = 1_000L
        const val OVERDUE_START_MS = 300_000L
        const val OVERDUE_IDLE_MS = 46 * 60_000L
        const val OVERDUE_CLEAR_MS = 20 * 60_000L
        const val IDLE_POLL_MS = 10_000L
        const val MAX_QUEUED = "/proc/sys/fs/inotify/max_queued_events"

        /** X, the debounce, a recovery's quiet time and its pass: the name's fate is in the trace by then. */
        const val NONUTF8_WAIT_MS = 30_000L
        const val SETTLE_BOUND_MS = 1_200_000L
        const val IDLE_MS = 30_000L
        const val STEP_TIMEOUT_MS = 60_000L
        const val POLL_MS = 500L
        val WRITER: Uri = Uri.parse("content://${E2eWriter.PACKAGE}")
        val EICAR_SHA: String = sha(E2eSamples.eicar())
        val EICAR_SIZE: Long = E2eSamples.eicar().size.toLong()

        fun sha(bytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}
