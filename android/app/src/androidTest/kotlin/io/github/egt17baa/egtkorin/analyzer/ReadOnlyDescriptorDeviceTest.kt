// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.os.ParcelFileDescriptor
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * The read-only check of the analyzer's descriptors (spec §5.1) on a real system: `fcntl(F_GETFL)` through
 * `Os.fcntlInt`. Robolectric does not run that system call (its native methods answer 0, which would read as
 * read-only), so the production path is checked here, on every emulator of the CI. It also shows that the app's
 * own process is not taken for the isolated analyzer.
 */
@RunWith(AndroidJUnit4::class)
class ReadOnlyDescriptorDeviceTest {
    private val files = mutableListOf<File>()
    private val opened = mutableListOf<ParcelFileDescriptor>()

    @After
    fun cleanUp() {
        opened.forEach { it.close() }
        files.forEach { it.delete() }
    }

    private fun pfd(mode: Int): ParcelFileDescriptor {
        val dir = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        val f = File.createTempFile("readonly", ".apk", dir).also { files += it }
        return ParcelFileDescriptor.open(f, mode).also { opened += it }
    }

    @Test
    fun read_only_descriptor_passes() {
        assertTrue(isReadOnlyDescriptor(pfd(ParcelFileDescriptor.MODE_READ_ONLY)))
    }

    @Test
    fun writable_descriptors_are_refused() {
        assertFalse("read-write", isReadOnlyDescriptor(pfd(ParcelFileDescriptor.MODE_READ_WRITE)))
        assertFalse("write-only", isReadOnlyDescriptor(pfd(ParcelFileDescriptor.MODE_WRITE_ONLY)))
    }

    @Test
    fun closed_descriptor_fails_closed_without_throwing() {
        val fd = pfd(ParcelFileDescriptor.MODE_READ_ONLY)
        fd.close()
        assertFalse(isReadOnlyDescriptor(fd))
    }

    @Test
    fun the_app_process_is_not_the_analyzer_process() {
        assertFalse(isAnalyzerProcess())
    }
}
