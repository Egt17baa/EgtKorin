// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.theme

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MotionTest {
    @Test
    fun `a zero animator scale disables animations`() {
        assertFalse(animationsEnabled(0f))
    }

    @Test
    fun `any positive animator scale keeps animations`() {
        assertTrue(animationsEnabled(1f))
        assertTrue(animationsEnabled(0.5f))
    }
}
