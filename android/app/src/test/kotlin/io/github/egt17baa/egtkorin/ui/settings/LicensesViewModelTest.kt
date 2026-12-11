// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.FileNotFoundException

class LicensesViewModelTest {
    @Test
    fun `the sections are read once, off the caller`() {
        var opened = 0
        val notice =
            Notice {
                opened++
                ByteArrayInputStream("T\n---\nbody\n".toByteArray())
            }
        val vm = LicensesViewModel(notice, Dispatchers.Unconfined) { _, _ -> }
        assertEquals(listOf(NoticeSection("T", "body")), vm.state.value.sections)
        assertFalse(vm.state.value.loading)
        assertFalse(vm.state.value.failed)
        assertEquals(1, opened)
        vm.close()
    }

    @Test
    fun `an empty or malformed NOTICE is shown as failed, like a missing one`() {
        for (bytes in listOf(ByteArray(0), byteArrayOf(0x41, 0xC3.toByte()))) {
            val logged = mutableListOf<String>()
            val notice = Notice { ByteArrayInputStream(bytes) }
            val vm = LicensesViewModel(notice, Dispatchers.Unconfined) { m, _ -> logged += m }
            assertTrue(vm.state.value.failed)
            assertEquals(emptyList<NoticeSection>(), vm.state.value.sections)
            assertEquals(1, logged.size)
            vm.close()
        }
    }

    @Test
    fun `an unreadable NOTICE is logged and shown as failed, never thrown`() {
        val logged = mutableListOf<String>()
        val notice = Notice { throw FileNotFoundException("NOTICE") }
        val vm = LicensesViewModel(notice, Dispatchers.Unconfined) { message, _ -> logged += message }
        assertTrue(vm.state.value.failed)
        assertFalse(vm.state.value.loading)
        assertEquals(emptyList<NoticeSection>(), vm.state.value.sections)
        assertEquals(1, logged.size)
        vm.close()
    }
}
