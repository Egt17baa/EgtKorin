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
        val vm = LicensesViewModel(notice, dispatcher = Dispatchers.Unconfined) { _, _ -> }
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
            val vm = LicensesViewModel(notice, dispatcher = Dispatchers.Unconfined) { m, _ -> logged += m }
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
        val vm = LicensesViewModel(notice, dispatcher = Dispatchers.Unconfined) { message, _ -> logged += message }
        assertTrue(vm.state.value.failed)
        assertFalse(vm.state.value.loading)
        assertEquals(emptyList<NoticeSection>(), vm.state.value.sections)
        assertEquals(1, logged.size)
        vm.close()
    }

    @Test
    fun `the full licence texts are read in order, and an unreadable one is logged without hiding the others`() {
        val logged = mutableListOf<String>()
        val documents =
            mapOf(
                LegalDocumentKind.RUST to Notice { ByteArrayInputStream("Rust\n----\nMIT text\n".toByteArray()) },
                LegalDocumentKind.APACHE to Notice { throw FileNotFoundException("LICENSES/Apache-2.0.txt") },
                LegalDocumentKind.GPL to Notice { ByteArrayInputStream("GNU GENERAL PUBLIC LICENSE\n".toByteArray()) },
            )
        val notice = Notice { ByteArrayInputStream("EgtKorin\n".toByteArray()) }
        val vm =
            LicensesViewModel(notice, documents, "1.2.3", Dispatchers.Unconfined) { message, _ -> logged += message }
        val state = vm.state.value
        assertFalse(state.failed)
        assertEquals(
            listOf(
                LegalDocument(LegalDocumentKind.GPL, listOf(NoticeSection("", "GNU GENERAL PUBLIC LICENSE"))),
                LegalDocument(LegalDocumentKind.APACHE, null),
                LegalDocument(LegalDocumentKind.RUST, listOf(NoticeSection("Rust", "MIT text"))),
            ),
            state.documents,
        )
        assertEquals(listOf("LICENSES/Apache-2.0.txt unreadable"), logged)
        assertEquals("1.2.3", state.version)
        assertEquals("https://github.com/Egt17baa/EgtKorin/tree/v1.2.3", state.sourceUrl)
        assertEquals("https://github.com/Egt17baa/EgtKorin/releases/tag/v1.2.3", state.releaseUrl)
        vm.close()
    }

    @Test
    fun `the list licences come from list-licences_json, and a missing or malformed one is null`() {
        val notice = Notice { ByteArrayInputStream("EgtKorin\n".toByteArray()) }
        val json =
            "{\"format\": 1, \"lists\": {\"ads\": {\"file\": \"ads-aaaaaaaaaaaaaaaa.kfl\", " +
                "\"license\": \"Apache-2.0\", \"source\": null}}}"
        val good = Notice { ByteArrayInputStream(json.toByteArray()) }
        var vm = LicensesViewModel(notice, emptyMap(), "", Dispatchers.Unconfined, good) { _, _ -> }
        assertEquals(listOf(ListLicence("ads", "Apache-2.0", false)), vm.state.value.listLicences)
        vm.close()
        val logged = mutableListOf<String>()
        for (bad in listOf(
            Notice { throw FileNotFoundException("list-licences.json") },
            Notice { ByteArrayInputStream("{}".toByteArray()) },
            null,
        )) {
            vm = LicensesViewModel(notice, emptyMap(), "", Dispatchers.Unconfined, bad) { m, _ -> logged += m }
            assertEquals(null, vm.state.value.listLicences)
            assertFalse(vm.state.value.failed)
            vm.close()
        }
        assertEquals(listOf("list-licences.json unreadable", "list-licences.json unreadable"), logged)
    }

    @Test
    fun `an unreadable NOTICE still shows the full licence texts`() {
        val documents = mapOf(LegalDocumentKind.GPL to Notice { ByteArrayInputStream("GPL\n".toByteArray()) })
        val missing = Notice { throw FileNotFoundException("NOTICE") }
        val vm = LicensesViewModel(missing, documents, "", Dispatchers.Unconfined) { _, _ -> }
        assertTrue(vm.state.value.failed)
        assertEquals(1, vm.state.value.documents.size)
        vm.close()
    }
}
