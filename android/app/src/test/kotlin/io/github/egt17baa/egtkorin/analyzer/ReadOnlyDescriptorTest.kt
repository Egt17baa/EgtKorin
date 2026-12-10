// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.analyzer

import android.os.ParcelFileDescriptor
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.IOException

/**
 * The read-only check of the analyzer's descriptors (spec §5.1). Robolectric's descriptors are the host's real ones, so
 * at API 26 the `/proc/self/fdinfo` path runs for real; the API 30 `fcntl` path is confirmed on the emulator (Task 7).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26])
class ReadOnlyDescriptorTest {
    private val files = mutableListOf<File>()
    private val opened = mutableListOf<ParcelFileDescriptor>()

    @After
    fun cleanUp() {
        opened.forEach { it.close() }
        files.forEach { it.delete() }
    }

    private fun pfd(mode: Int): ParcelFileDescriptor {
        val f = File.createTempFile("readonly", ".apk").also { files += it }
        return ParcelFileDescriptor.open(f, mode).also { opened += it }
    }

    @Test
    fun `api_26_read_only_descriptor_passes - through proc fdinfo`() {
        assertTrue(isReadOnlyDescriptor(pfd(ParcelFileDescriptor.MODE_READ_ONLY)))
    }

    @Test
    fun `api_26_writable_descriptors_are_refused - read-write and write-only`() {
        assertFalse(isReadOnlyDescriptor(pfd(ParcelFileDescriptor.MODE_READ_WRITE)))
        assertFalse(isReadOnlyDescriptor(pfd(ParcelFileDescriptor.MODE_WRITE_ONLY)))
    }

    @Test
    fun `api_26_closed_descriptor_fails_closed - no throw`() {
        val fd = pfd(ParcelFileDescriptor.MODE_READ_ONLY)
        fd.close()
        assertFalse(isReadOnlyDescriptor(fd))
    }

    @Test
    fun `fdinfo_that_cannot_be_read_or_parsed_fails_closed - no throw`() {
        val fd = pfd(ParcelFileDescriptor.MODE_READ_ONLY)
        assertFalse(isReadOnlyByFdinfo(fd) { throw IOException("denied") })
        assertFalse(isReadOnlyByFdinfo(fd) { throw SecurityException("denied") })
        assertFalse(isReadOnlyByFdinfo(fd) { "" })
        assertFalse(isReadOnlyByFdinfo(fd) { "pos:\t0\nmnt_id:\t28\n" })
        assertFalse(isReadOnlyByFdinfo(fd) { "pos:\t0\nflags:\tzzz\n" })
        assertTrue(isReadOnlyByFdinfo(fd) { "pos:\t0\nflags:\t0100000\n" })
    }

    // Samples captured from /proc/self/fdinfo on Linux 6.18 (open(2) with O_CLOEXEC, as Android's opens do).
    private val readOnly = "pos:\t0\nflags:\t02100000\nmnt_id:\t28\nino:\t893902\n"
    private val writeOnly = "pos:\t0\nflags:\t02100001\nmnt_id:\t28\nino:\t893902\n"
    private val readWrite = "pos:\t0\nflags:\t02100002\nmnt_id:\t28\nino:\t893902\n"

    @Test
    fun `fdinfo_access_mode_is_parsed - real samples`() {
        assertEquals(0L, accessModeFromFdinfo(readOnly))
        assertEquals(1L, accessModeFromFdinfo(writeOnly))
        assertEquals(2L, accessModeFromFdinfo(readWrite))
        // Kernels before 3.15 (no mnt_id), as on old Android 8 devices: the same flags field.
        assertEquals(0L, accessModeFromFdinfo("pos:\t0\nflags:\t0100000\n"))
        assertEquals(2L, accessModeFromFdinfo("pos:\t4096\nflags:\t0100002\n"))
    }

    @Test
    fun `fdinfo_without_a_valid_flags_field_is_null - never a guess`() {
        assertNull(accessModeFromFdinfo(""))
        assertNull(accessModeFromFdinfo("pos:\t0\nmnt_id:\t28\n"))
        assertNull(accessModeFromFdinfo("pos:\t0\nflags:\t\n"))
        assertNull(accessModeFromFdinfo("pos:\t0\nflags:\t08\n"))
        assertNull(accessModeFromFdinfo("pos:\t0\nflags:\t-1\n"))
        assertNull(accessModeFromFdinfo("pos:\t0\nflags:\t0x0\n"))
        assertNull(accessModeFromFdinfo("pos:\t0\nflags:\t" + "7".repeat(40) + "\n"))
    }
}
