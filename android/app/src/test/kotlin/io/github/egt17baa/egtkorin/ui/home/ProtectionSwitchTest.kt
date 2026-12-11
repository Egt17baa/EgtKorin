// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private class FakeGate(
    var vpnGranted: Boolean = true,
    var notificationsGranted: Boolean = false,
) : PermissionGate {
    val requests = mutableListOf<String>()

    override fun requestVpnIfNeeded(): Boolean {
        if (vpnGranted) return true
        requests += "vpn"
        return false
    }

    override fun notificationsGranted() = notificationsGranted

    override fun requestNotifications() {
        requests += "notifications"
    }
}

class ProtectionSwitchTest {
    private val calls = mutableListOf<String>()

    private fun switch(
        gate: PermissionGate,
        memory: SwitchMemory = SwitchMemory(),
    ) = ProtectionSwitch(gate, start = { calls += "start" }, stop = { calls += "stop" }, memory = memory)

    @Test
    fun `a refused notification permission is not asked again on the next start`() {
        val gate = FakeGate()
        val s = switch(gate)
        s.toggle(true)
        s.onNotificationsResult(granted = false)
        s.toggle(false)

        s.toggle(true)

        assertEquals(listOf("start", "stop", "start"), calls) // protection still starts
        assertEquals(listOf("notifications"), gate.requests)
        assertTrue(s.notificationsMissing.value)
    }

    @Test
    fun `the notice and the refusal survive a new activity (rotation)`() {
        val memory = SwitchMemory()
        val first = switch(FakeGate(vpnGranted = false), memory = memory)
        first.toggle(true)
        first.onVpnResult(granted = false)
        first.onNotificationsResult(granted = false)

        val gate = FakeGate()
        val second = switch(gate, memory = memory)

        assertEquals(SwitchNotice.VPN_DENIED, second.notice.value)
        assertTrue(second.notificationsMissing.value)
        second.toggle(true)
        assertTrue(gate.requests.isEmpty())
    }

    @Test
    fun `toggle_requests_vpn_permission_when_needed - start waits for the consent`() {
        val gate = FakeGate(vpnGranted = false, notificationsGranted = true)
        val s = switch(gate)

        s.toggle(true)
        assertEquals(listOf("vpn"), gate.requests)
        assertTrue(calls.isEmpty())

        s.onVpnResult(granted = true)
        assertEquals(listOf("start"), calls)
        assertNull(s.notice.value)
    }

    @Test
    fun `vpn consent denied keeps the filter off with a clear notice`() {
        val s = switch(FakeGate(vpnGranted = false, notificationsGranted = true))

        s.toggle(true)
        s.onVpnResult(granted = false)

        assertTrue(calls.isEmpty())
        assertEquals(SwitchNotice.VPN_DENIED, s.notice.value)
        s.toggle(false)
        assertNull(s.notice.value)
        assertEquals(listOf("stop"), calls)
    }

    @Test
    fun `consent already given starts at once`() {
        val gate = FakeGate(vpnGranted = true, notificationsGranted = true)
        switch(gate).toggle(true)

        assertEquals(listOf("start"), calls)
        assertTrue(gate.requests.isEmpty())
    }

    @Test
    fun `notification_permission_requested - after the start, only when missing`() {
        val modern = FakeGate()
        val s = switch(modern)
        s.toggle(true)
        assertEquals(listOf("start"), calls) // never blocks turning protection on
        assertEquals(listOf("notifications"), modern.requests)

        s.onNotificationsResult(granted = false)
        assertTrue(s.notificationsMissing.value)

        val granted = FakeGate(notificationsGranted = true)
        switch(granted).toggle(true)
        assertTrue(granted.requests.isEmpty())
    }

    @Test
    fun `refresh follows the permission granted later in the system settings`() {
        val gate = FakeGate()
        val s = switch(gate)
        s.refresh()
        assertTrue(s.notificationsMissing.value)

        gate.notificationsGranted = true
        s.refresh()
        assertFalse(s.notificationsMissing.value)
    }

    @Test
    fun `a gate that throws never crashes the switch`() {
        val broken =
            object : PermissionGate {
                override fun requestVpnIfNeeded(): Boolean = error("no activity")

                override fun notificationsGranted(): Boolean = throw SecurityException("x")

                override fun requestNotifications() = error("x")
            }
        val s = switch(broken)

        s.toggle(true)

        assertEquals(SwitchNotice.VPN_DENIED, s.notice.value)
        assertTrue(calls.isEmpty())
    }

    @Test
    fun ask_notifications_only_when_missing_and_not_refused() {
        val modern = FakeGate()
        val s = switch(modern)
        s.askNotificationsIfNeeded()
        assertEquals(listOf("notifications"), modern.requests)
        assertTrue("asking starts nothing", calls.isEmpty())

        s.onNotificationsResult(granted = false)
        s.askNotificationsIfNeeded()
        s.toggle(true)
        assertEquals("never again after a refusal", listOf("notifications"), modern.requests)

        val granted = FakeGate(notificationsGranted = true)
        switch(granted).askNotificationsIfNeeded()
        assertTrue(granted.requests.isEmpty())

        val broken =
            object : PermissionGate {
                override fun requestVpnIfNeeded() = true

                override fun notificationsGranted() = false

                override fun requestNotifications() = error("no activity")
            }
        switch(broken).askNotificationsIfNeeded() // contained
    }

    @Test
    fun refresh_never_asks() {
        val gate = FakeGate()
        switch(gate).refresh()
        assertTrue("never asked at launch", gate.requests.isEmpty())
    }
}
