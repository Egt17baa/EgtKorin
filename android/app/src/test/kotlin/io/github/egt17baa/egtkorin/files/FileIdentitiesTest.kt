// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.ui.files.storedRow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/** «The same file, unchanged», value by value: the device's number counts only off the phone's own storage. */
class FileIdentitiesTest {
    private val now = FileIdentity(dev = 1, ino = 2, size = 3, mtimeMs = 4, mtimeNs = 4_000_000, ctimeNs = 5_000_000)

    private fun row(
        id: FileIdentity,
        skippable: Boolean = true,
    ): FileScanResultEntity =
        storedRow("/storage/emulated/0/Download/a.pdf").copy(
            dev = id.dev,
            ino = id.ino,
            size = id.size,
            mtimeNs = id.mtimeNs,
            ctimeNs = id.ctimeNs,
            skippable = skippable,
        )

    @Test
    fun `only the device number may differ, and only on the phone's storage`() {
        for (emulated in listOf(true, false)) {
            assertEquals(true, FileIdentities.sameFile(row(now), now, emulated))
            assertEquals(false, FileIdentities.anotherFile(row(now), now, emulated))
            val otherDevice = row(now.copy(dev = 9))
            assertEquals(emulated, FileIdentities.sameFile(otherDevice, now, emulated))
            assertEquals(!emulated, FileIdentities.anotherFile(otherDevice, now, emulated))
            for (other in listOf(now.copy(ino = 9), now.copy(ctimeNs = 9))) {
                assertFalse("$other", FileIdentities.sameFile(row(other), now, emulated))
                assertEquals("$other", true, FileIdentities.anotherFile(row(other), now, emulated))
            }
            for (other in listOf(now.copy(size = 9), now.copy(mtimeNs = 9))) {
                assertFalse("$other", FileIdentities.sameFile(row(other), now, emulated))
            }
        }
    }

    @Test
    fun `what is not known is never the same, nor another`() {
        val whole = row(now)
        val unknown =
            listOf(whole.copy(dev = null), whole.copy(ino = null), whole.copy(ctimeNs = null))
        for (emulated in listOf(true, false)) {
            for (stored in unknown) {
                assertFalse("$stored", FileIdentities.sameFile(stored, now, emulated))
                assertFalse("$stored", FileIdentities.anotherFile(stored, now, emulated))
            }
            assertFalse(FileIdentities.sameFile(whole.copy(mtimeNs = null), now, emulated))
            assertFalse(FileIdentities.sameFile(whole, null, emulated))
            assertFalse(FileIdentities.anotherFile(whole, null, emulated))
            assertFalse("not to be skipped", FileIdentities.sameFile(row(now, skippable = false), now, emulated))
        }
    }
}
