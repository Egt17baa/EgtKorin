// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** CRY-009: on API 26-30 «Permitir este dominio» does not act from the lock screen. */
class LockScreenPolicyTest {
    private val s = 31

    @Test
    fun `the allow action needs an unlocked phone before Android 12`() {
        assertFalse(AllowActionPolicy.permitted(sdkInt = s - 1, deviceLocked = true))
        assertTrue(AllowActionPolicy.permitted(sdkInt = s - 1, deviceLocked = false))
        assertFalse(AllowActionPolicy.permitted(sdkInt = 26, deviceLocked = true))
    }

    @Test
    fun `from Android 12 the system asks for authentication, so the policy never blocks`() {
        assertTrue(AllowActionPolicy.permitted(sdkInt = s, deviceLocked = true))
        assertTrue(AllowActionPolicy.permitted(sdkInt = 36, deviceLocked = true))
    }

    @Test
    fun `a blocked allow action changes nothing and keeps the alert`() =
        runBlocking {
            val dao = FakeAllowedDao()
            val commands = FilterCommands(FakeSettings(), dao, TestClock())
            val dismiss =
                handleAction(NotificationActionReceiver.ACTION_ALLOW, 0, "evil.example", commands, mayAllow = false)
            assertFalse(dismiss)
            assertTrue(dao.rows.value.isEmpty())
        }
}
