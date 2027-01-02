// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.system.Os
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.FileInputStream
import java.io.RandomAccessFile

/**
 * The device proof of [FileIdentities.of], the production conversion of a
 * real `StructStat`, on a real file of the device. Every JVM test of the skip decision builds its identities another
 * way (`FakeQuarantineFs.identityOf`, NIO), so with `of` wrong they would all still pass.
 *
 * - An untouched file: device and inode are read (not 0), and two reads, by path and by descriptor, are the same
 *   identity, which [FileIdentities.sameFile] takes as the same file.
 * - The file rewritten in place with the same size and its mtime set back to the stored one: size, mtime, device and
 *   inode are as stored, and only ctime tells it changed. The identity differs, so it is not the same file and the
 *   file is read again.
 *
 * Run on the app's cache (internal storage) and on its external files folder (the shared storage volume).
 */
@RunWith(AndroidJUnit4::class)
class FileIdentitiesDeviceTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun internal_storage() = proveOn(context.cacheDir)

    @Test
    fun shared_storage_volume() = proveOn(checkNotNull(context.getExternalFilesDir(null)) { "no external files dir" })

    private fun proveOn(dir: File) {
        val file = File(dir, "identity-${System.nanoTime()}.bin")
        try {
            file.writeBytes(ByteArray(SIZE) { 'A'.code.toByte() })
            // A whole second in the past: the stored mtime is exact in ms and in ns, and set back exactly later.
            val mtimeMs = (System.currentTimeMillis() / MS_PER_S - AN_HOUR_S) * MS_PER_S
            assertTrue(file.setLastModified(mtimeMs))
            val stored = statOf(file)
            assertNotEquals("dev", 0L, stored.dev)
            assertNotEquals("ino", 0L, stored.ino)
            assertEquals(SIZE.toLong(), stored.size)
            assertEquals(mtimeMs, stored.mtimeMs)
            assertEquals(mtimeMs * NS_PER_MS, stored.mtimeNs)

            Thread.sleep(TICK_MS)
            val untouched = statOf(file)
            assertEquals("untouched, by path", stored, untouched)
            assertEquals("untouched, by descriptor", stored, fstatOf(file))
            assertTrue(FileIdentities.sameFile(rowOf(file, stored), untouched, emulated = true))

            Thread.sleep(TICK_MS)
            RandomAccessFile(file, "rw").use { it.write(ByteArray(SIZE) { 'B'.code.toByte() }) }
            assertTrue(file.setLastModified(mtimeMs))
            val rewritten = fstatOf(file)
            assertEquals("same size", stored.size, rewritten.size)
            assertEquals("mtime set back", stored.mtimeNs, rewritten.mtimeNs)
            assertEquals("same device", stored.dev, rewritten.dev)
            assertEquals("same inode", stored.ino, rewritten.ino)
            assertNotEquals("ctime tells the change", stored.ctimeNs, rewritten.ctimeNs)
            assertNotEquals(stored, rewritten)
            assertFalse(
                "not the same file: read again",
                FileIdentities.sameFile(rowOf(file, stored), rewritten, emulated = true),
            )
        } finally {
            file.delete()
        }
    }

    private fun statOf(file: File): FileIdentity = FileIdentities.of(Os.stat(file.path))

    /** The production read: `fstat` of an open descriptor, as `AndroidFileOpening.identity` does. */
    private fun fstatOf(file: File): FileIdentity = FileInputStream(file).use { FileIdentities.of(Os.fstat(it.fd)) }

    /** A stored row of [id], as the queue writes it once a read may be skipped later. */
    private fun rowOf(
        file: File,
        id: FileIdentity,
    ) = FileScanResultEntity(
        path = file.path,
        size = id.size,
        mtimeMs = id.mtimeMs,
        sha256 = "ab".repeat(SHA_BYTES),
        verdict = FileVerdict.NO_MATCH,
        status = FileStatus.COMPLETE,
        findings = emptyList(),
        issues = emptyList(),
        entries = 0,
        analyzerVersion = 1,
        hashesListAtUnix = null,
        scannedAtMs = System.currentTimeMillis(),
        moveFailure = null,
        alertedKind = null,
        dev = id.dev,
        ino = id.ino,
        mtimeNs = id.mtimeNs,
        ctimeNs = id.ctimeNs,
        skippable = true,
    )

    private companion object {
        const val SIZE = 4096
        const val SHA_BYTES = 32
        const val MS_PER_S = 1_000L
        const val NS_PER_MS = 1_000_000L
        const val AN_HOUR_S = 3_600L

        /** Longer than the kernel's coarse clock tick, so that a second change of ctime is a later value. */
        const val TICK_MS = 50L
    }
}
