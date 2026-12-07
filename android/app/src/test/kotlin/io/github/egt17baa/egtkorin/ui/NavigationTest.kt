// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NavigationTest {
    @Test
    fun `push, pop and the home screen is always at the bottom`() {
        val start = BackStack()
        assertEquals(Route.Home, start.current)
        assertFalse(start.canGoBack)

        val deeper = start.push(Route.Settings).push(Route.Log)
        assertEquals(Route.Log, deeper.current)
        assertTrue(deeper.canGoBack)
        assertEquals(Route.Settings, deeper.pop().current)
        assertEquals(start, start.pop())
    }

    @Test
    fun `pushing the current route again does not stack it twice`() {
        val s = BackStack().push(Route.Log).push(Route.Log)
        assertEquals(listOf(Route.Home, Route.Log), s.routes)
    }

    @Test
    fun `survives being saved as text, unknown names dropped`() {
        val s = BackStack().push(Route.AllowList)
        assertEquals(s, BackStack.decode(s.encode()))
        assertEquals(BackStack(), BackStack.decode("Nowhere,,"))
        assertEquals(listOf(Route.Home, Route.Log), BackStack.decode("Log").routes)
    }
}
