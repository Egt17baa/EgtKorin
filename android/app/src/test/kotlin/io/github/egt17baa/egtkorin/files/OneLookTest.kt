// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * Director decisions-7 §26.6 (§25.3.5, the reviewer's L3, L5 and L7–L9): one lookup per entry per walk step. Each
 * lookup is one more chance to land on another app's first write, and a cost: an entry's type (and, for the
 * recovery, its stamp) come from one `lstat`.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class OneLookTest {
    @get:Rule
    val tmp = TemporaryFolder()

    /** Lookups of each path, through every seam and through the listed `File`s themselves. */
    private val looks = mutableMapOf<String, Int>()

    private fun looked(f: File) {
        looks.merge(f.path, 1, Int::plus)
    }

    /** A listed entry that counts each lookup made through it (`isFile`, `isDirectory`, `exists`, `length`). */
    private inner class Counted(
        path: String,
    ) : File(path) {
        override fun isFile(): Boolean = super.isFile().also { looked(this) }

        override fun isDirectory(): Boolean = super.isDirectory().also { looked(this) }

        override fun exists(): Boolean = super.exists().also { looked(this) }

        override fun length(): Long = super.length().also { looked(this) }
    }

    @Test
    fun a_moved_in_folder_looks_each_entry_up_once() {
        val download = tmp.newFolder("Download")
        val observers = linkedMapOf<File, (Int, String?) -> Unit>()
        val offered = mutableListOf<File>()
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                { dir, callback ->
                    observers[dir] = callback
                    Stoppable {}
                },
                { offered += it },
                StorageAccess { true },
                listDir = { d -> d.listFiles()?.map { Counted(it.path) } },
                looks = quietLooks(),
                typeOf = { f ->
                    looked(f)
                    FileStamps.entry(f)
                },
                isFolder = { f ->
                    looked(f)
                    java.nio.file.Files
                        .isDirectory(f.toPath(), java.nio.file.LinkOption.NOFOLLOW_LINKS)
                },
            )
        w.start()
        val moved = File(download, "Telegram").apply { mkdir() }
        val files = (1..3).map { File(moved, "f$it.pdf").apply { writeText("pdf") } }
        val sub = File(moved, "sub").apply { mkdir() }
        looks.clear()

        observers.getValue(download)(FileObserver.MOVED_TO or FileWatcher.IN_ISDIR, moved.name)

        assertEquals(files.toSet(), offered.map { File(it.path) }.toSet())
        for (e in files) assertEquals("lookups of ${e.name}", 1, looks[e.path])
        // A subfolder: typed once by its parent's step, then once by its own (it may be gone before its hand-off).
        assertEquals("lookups of sub", 2, looks[sub.path])
    }

    @Test
    fun a_recovery_looks_each_entry_up_once() {
        val download = tmp.newFolder("Download")
        val files = (1..3).map { File(download, "f$it.pdf").apply { writeText("pdf") } }
        val sub = File(download, "sub").apply { mkdir() }
        val offered = mutableListOf<String>()
        val scan =
            RecoveryScan(
                roots = { listOf(WatchedRoot(download, 0)) },
                results = FakeFileScanDao(Cutter()),
                restored = FakeRestoredFileDao(Cutter()),
                queue = { path -> true.also { offered += path } },
                access = StorageAccess { true },
                look = { f ->
                    looked(f)
                    // What `FileStamps.look`'s one `lstat` answers (its `Os` is not in the JVM).
                    val type = FileStamps.entry(f)
                    Looked(type, if (type == EntryType.REGULAR) FakeQuarantineFs.identityOf(f) else null)
                },
                looks = quietLooks(),
            )

        runBlocking { scan.run() }

        assertEquals(files.map { it.path }.toSet(), offered.toSet())
        for (e in files + sub) assertEquals("lookups of ${e.name}", 1, looks[e.path])
    }
}
