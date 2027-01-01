// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import io.github.egt17baa.egtkorin.files.FileScreenRequest
import io.github.egt17baa.egtkorin.files.QuarantineAsk
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NavigationTest {
    private val home = Screen(Route.Home)

    @Test
    fun `push, pop and the home screen is always at the bottom`() {
        val start = BackStack()
        assertEquals(home, start.current)
        assertFalse(start.canGoBack)

        val deeper = start.push(Screen(Route.Settings)).push(Screen(Route.Log))
        assertEquals(Screen(Route.Log), deeper.current)
        assertTrue(deeper.canGoBack)
        assertEquals(Screen(Route.Settings), deeper.pop().current)
        assertEquals(start, start.pop())
    }

    @Test
    fun `pushing the current route again does not stack it twice`() {
        val s = BackStack().push(Screen(Route.Log)).push(Screen(Route.Log))
        assertEquals(listOf(home, Screen(Route.Log)), s.screens)
    }

    @Test
    fun `survives being saved as text, unknown names dropped`() {
        val s = BackStack().push(Screen(Route.AllowList))
        assertEquals(s, BackStack.decode(s.encode()))
        assertEquals(BackStack(), BackStack.decode("Nowhere,,"))
        assertEquals(listOf(home, Screen(Route.Log)), BackStack.decode("Log").screens)
    }

    @Test
    fun backstack_roundtrips_app_detail_argument() {
        val s = BackStack().push(Screen(Route.Apps)).push(Screen(Route.AppDetail, "com.example.app"))

        assertEquals("Home,Apps,AppDetail:com.example.app", s.encode())
        assertEquals(s, BackStack.decode(s.encode()))
        assertEquals(Screen(Route.AppDetail, "com.example.app"), BackStack.decode(s.encode()).current)
    }

    @Test
    fun decode_drops_detail_with_invalid_package() {
        val decoded = BackStack.decode("Home,Apps,AppDetail,AppDetail:1bad,AppDetail:a..b,AppDetail:")

        assertEquals(listOf(home, Screen(Route.Apps)), decoded.screens)
        // push refuses the same: a detail screen always names a valid package.
        assertEquals(BackStack(), BackStack().push(Screen(Route.AppDetail, "not a package")))
        assertEquals(BackStack(), BackStack().push(Screen(Route.AppDetail)))
    }

    /** The assistant is of one app too; who to call is of none. */
    @Test
    fun the_assistant_needs_a_package_and_the_contacts_none() {
        val assistant = Screen(Route.RemovalAssistant, "com.example.app")
        val s = BackStack().push(assistant).push(Screen(Route.Contacts, "x"))
        assertEquals("Home,RemovalAssistant:com.example.app,Contacts", s.encode())
        assertEquals(s, BackStack.decode(s.encode()))
        assertEquals(assistant, s.pop().current)
        assertEquals(BackStack(), BackStack().push(Screen(Route.RemovalAssistant)))
        assertEquals(BackStack(), BackStack().push(Screen(Route.RemovalAssistant, "not a package")))
        assertEquals(BackStack(), BackStack.decode("Home,RemovalAssistant,RemovalAssistant:1bad"))
        val other = Screen(Route.RemovalAssistant, "com.example.other")
        val replaced = BackStack().push(assistant).push(other)
        assertEquals("the second replaces the first", listOf(home, other), replaced.screens)
    }

    @Test
    fun the_report_needs_its_app_and_replaces_that_of_another() {
        val report = Screen(Route.Report, "com.example.app")
        val stack = BackStack().push(report)
        assertEquals("Home,Report:com.example.app", stack.encode())
        assertEquals(stack, BackStack.decode(stack.encode()))
        assertEquals(BackStack(), BackStack().push(Screen(Route.Report)))
        assertEquals(BackStack(), BackStack.decode("Home,Report,Report:1bad"))
        val other = Screen(Route.Report, "com.example.other")
        assertEquals(BackStack().push(other), stack.push(other))
    }

    @Test
    fun pushing_a_second_detail_replaces_the_first() {
        val s =
            BackStack()
                .push(Screen(Route.AppDetail, "com.example.one"))
                .push(Screen(Route.AppDetail, "com.example.two"))

        assertEquals(listOf(home, Screen(Route.AppDetail, "com.example.two")), s.screens)
        assertEquals(BackStack(), s.pop())
    }

    @Test
    fun decode_drops_arguments_of_other_routes() {
        val decoded = BackStack.decode("Home:x,Apps:com.example.app,AppScanSettings:y")

        assertEquals(listOf(home, Screen(Route.Apps), Screen(Route.AppScanSettings)), decoded.screens)
        assertEquals(listOf(home, Screen(Route.Log)), BackStack().push(Screen(Route.Log, "x")).screens)
    }

    @Test
    fun backstack_roundtrips_licenses() {
        val s = BackStack().push(Screen(Route.Settings)).push(Screen(Route.Licenses))

        assertEquals("Home,Settings,Licenses", s.encode())
        assertEquals(s, BackStack.decode(s.encode()))
        assertEquals(Screen(Route.Settings), s.pop().current)
        assertEquals(listOf(home, Screen(Route.Licenses)), BackStack().push(Screen(Route.Licenses, "x")).screens)
    }

    @Test
    fun backstack_roundtrips_file_detail_argument() {
        val path = "/storage/emulated/0/Download/Factura ñ, 2026:final.pdf"
        val arg = FileDetailArg.encode(path)!!
        val s = BackStack().push(Screen(Route.Files)).push(Screen(Route.FileDetail, arg))

        assertFalse("the argument never carries the separators", arg.contains(',') || arg.contains(':'))
        assertEquals(s, BackStack.decode(s.encode()))
        assertEquals(path, FileDetailArg.decode(BackStack.decode(s.encode()).current.arg!!))
        // A second file's details replace the first.
        val other = FileDetailArg.encode("/storage/emulated/0/b.zip")!!
        val replaced = s.push(Screen(Route.FileDetail, other)).screens
        assertEquals(listOf(home, Screen(Route.Files), Screen(Route.FileDetail, other)), replaced)
    }

    @Test
    fun invalid_file_detail_argument_not_pushed() {
        assertNull(FileDetailArg.encode(""))
        assertNull(FileDetailArg.encode("a".repeat(FileDetailArg.MAX_PATH_BYTES + 1)))
        // Not base64url, padded, not the canonical form, not UTF-8.
        listOf("", "a/b", "YQ==", "YR", "_w").forEach { assertNull(it, FileDetailArg.decode(it)) }
        assertEquals(BackStack(), BackStack().push(Screen(Route.FileDetail, "a/b")))
        assertEquals(BackStack(), BackStack().push(Screen(Route.FileDetail)))
        assertEquals(listOf(home), BackStack.decode("Home,FileDetail:a/b,FileDetail").screens)
    }

    @Test
    fun quarantine_keeps_only_an_id_argument() {
        val id = "123e4567-e89b-12d3-a456-426614174000"
        assertEquals(Screen(Route.Quarantine, id), BackStack().push(Screen(Route.Quarantine, id)).current)
        assertEquals(Screen(Route.Quarantine), BackStack().push(Screen(Route.Quarantine, "../x")).current)
        assertEquals(Screen(Route.Quarantine, id), BackStack.decode("Home,Quarantine:$id").current)
    }

    @Test
    fun alert_requests_open_their_screens_and_never_act() {
        val id = "123e4567-e89b-12d3-a456-426614174000"
        val path = "/storage/emulated/0/Download/a.apk"
        assertEquals(
            Screen(Route.FileDetail, FileDetailArg.encode(path)),
            fileScreen(FileScreenRequest.FileDetails(path)),
        )
        assertEquals(Screen(Route.Files), fileScreen(FileScreenRequest.FileDetails("/" + "a".repeat(5000))))
        assertEquals(Screen(Route.Files), fileScreen(FileScreenRequest.FilesList))
        for (ask in QuarantineAsk.entries) {
            assertEquals(Screen(Route.Quarantine, id), fileScreen(FileScreenRequest.QuarantineItem(id, ask)))
        }
        val bad = FileScreenRequest.QuarantineItem("bad id", QuarantineAsk.DELETE)
        assertEquals(Screen(Route.Quarantine), fileScreen(bad))
        assertEquals(Screen(Route.Quarantine), fileScreen(FileScreenRequest.QuarantineList))
    }
}
