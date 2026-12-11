// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
}
