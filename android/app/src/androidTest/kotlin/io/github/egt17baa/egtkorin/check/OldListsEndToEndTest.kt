// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.filter.E2e
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The old side, end to end (Plan 5c Task 24 Step 1b; director decisions-7 §68.2; Invariant 1): the same lists dated 8
 * days back by the store's own pointer, no clock touched, and the same link. What it catches is a checker wired to a
 * constant «up to date».
 */
@RunWith(AndroidJUnit4::class)
class OldListsEndToEndTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val lists = E2eCheckLists((context.applicationContext as EgtKorinApplication).graph)
    private val ui by lazy { CheckUi(NAME) }

    @After
    fun tearDown() {
        try {
            ui.close()
        } finally {
            lists.restore()
        }
    }

    @Test
    fun old_lists_never_show_no_match_end_to_end() {
        assertTrue("libkorin_jni.so did not load", KorinNative.loader.ensureLoaded().isSuccess)
        // The control: with the lists of today the same link has no matches, so what follows is only their age.
        lists.install()
        lists.assertTestListsCurrent()
        assertEquals(ui.string(R.string.check_level_no_match), headingOf(CheckEndToEndTest.CLEAN))
        lists.install(ageDays = OLD_DAYS)
        ui.flow("the same link with old lists") {
            ui.openChecker()
            val texts = ui.check(CheckEndToEndTest.CLEAN)
            ui.assertHeading(R.string.check_level_unchecked, texts)
            assertFalse("never «sin coincidencias»", ui.string(R.string.check_level_no_match) in texts)
            assertTrue("the reason is on screen: $texts", ui.string(R.string.check_lists_old) in texts)
        }
        // «Peligro» does not wait for new lists.
        assertEquals(ui.string(R.string.check_level_danger), headingOf(CheckEndToEndTest.LISTED))
        E2e.log("OldListsEndToEndTest passed $NAME: unchecked with lists of $OLD_DAYS days${ui.note()} (API $SDK)")
    }

    private fun headingOf(link: String): String? =
        ui.flow("the check of a link") {
            ui.openChecker()
            ui.heading(ui.check(link))
        }

    private companion object {
        const val NAME = "old_lists_never_show_no_match_end_to_end"
        const val OLD_DAYS = 8L
        val SDK = Build.VERSION.SDK_INT
    }
}
