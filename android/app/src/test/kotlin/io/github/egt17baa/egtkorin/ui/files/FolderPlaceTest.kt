// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import io.github.egt17baa.egtkorin.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** The place of a folder as a file manager says it, whatever its folders are called. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class FolderPlaceTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private fun of(dir: String?) = FolderPlace.of(dir, PHONE)

    private fun said(vararg dirs: String): List<String> {
        val out = mutableListOf<String>()
        rule.setContent { dirs.mapTo(out) { checkNotNull(of(it)) { it }.text() } }
        rule.waitForIdle()
        return out.take(dirs.size).map { text -> text.filterNot { it in "\u2068\u2069" } }
    }

    @Test
    fun the_whole_folder_is_said_from_its_storage() {
        val said =
            said(
                "$PHONE/Android/media/com.app/Sent",
                "$PHONE/Download",
                "$PHONE/Download/a",
                "$PHONE/DCIM/Download",
                PHONE,
                "$PHONE/",
                "/storage/1A2B-3C4D/DCIM/Camera",
                "/storage/1A2B-3C4D",
            )
        val expected =
            listOf(
                "Almacenamiento interno › Android › media › com.app › Sent",
                "Almacenamiento interno › Download (Descargas)",
                "Almacenamiento interno › Download (Descargas) › a",
                "Almacenamiento interno › DCIM › Download",
                "Almacenamiento interno",
                "Almacenamiento interno",
                "Tarjeta SD o USB › DCIM › Camera",
                "Tarjeta SD o USB",
            )
        assertEquals(expected, said)
    }

    /** Another user's storage, a work profile's or a place that is not known is never said to be this one's. */
    @Test
    fun what_is_not_in_this_users_storage_has_no_place() {
        val others =
            listOf(
                "/storage/emulated/10/Download",
                "/storage/emulated/01",
                "/storage/emulated",
                "/storage/self/primary/Download",
                "/storage",
                "/data/user/0/app",
                "$PHONE/../10/Download",
                "$PHONE/./Download",
                "Download",
                "",
                null,
            )
        for (dir in others) assertNull("$dir", of(dir))
        assertNull("the phone's own is not known", FolderPlace.of("$PHONE/Download", null))
    }

    @Test
    fun a_name_forges_no_other_folder_nor_line() {
        val said = said("$PHONE/a › Download/b > c\n\u202Ed\u2028e/f»g\u200B/x → y")
        assertEquals(listOf("Almacenamiento interno › a _ Download › b _ c d e › f_g › x _ y"), said)
        val folders = of("$PHONE/\u05D0\u05D1/b")!!.folders
        assertEquals(2, folders.size)
        assertTrue("its own direction: $folders", folders.all { it.first() == '\u2068' && it.last() == '\u2069' })
    }

    /** What is left out is said, and the last folders, which find the file, stay. */
    @Test
    fun a_very_long_path_says_that_it_is_cut_and_keeps_its_end() {
        val names = List(30) { "c$it" }
        val whole = names.take(FolderPlace.MAX_FOLDERS)
        val said = said("$PHONE/" + names.joinToString("/"), "$PHONE/" + whole.joinToString("/"))
        val end = names.takeLast(FolderPlace.MAX_FOLDERS).joinToString(" › ")
        assertEquals("Almacenamiento interno › … › $end", said[0])
        assertEquals("Almacenamiento interno › " + whole.joinToString(" › "), said[1])
        assertTrue(of("$PHONE/" + "x".repeat(255))!!.folders.single().length <= 42)
    }

    @Test
    fun the_root_of_the_phone_is_never_raw() {
        val place = of("$PHONE/Download")!!
        assertEquals(R.string.files_place_phone, place.storage)
        assertFalse(place.toString(), "emulated" in place.toString())
    }

    private companion object {
        const val PHONE = "/storage/emulated/0"
    }
}
