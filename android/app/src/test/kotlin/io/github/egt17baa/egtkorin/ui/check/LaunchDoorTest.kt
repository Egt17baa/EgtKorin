// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * One door for every window put over a checked text ([LaunchCover]): no other file of `ui/check`, nor the share's
 * activity, which shows the same screen, launches one or gets a launcher by itself. Read as text, so a launcher made
 * in another package and called from here is not seen: that one is for the review.
 */
class LaunchDoorTest {
    private val ui = File("src/main/kotlin/io/github/egt17baa/egtkorin/ui")
    private val screens = File(ui, "check").listFiles().orEmpty().filter { it.extension == "kt" }
    private val guarded = screens.filter { it.name != DOOR } + File(ui, "files/ShareActivity.kt")

    /** What launches in the code of [text], its comments left out. */
    private fun launches(text: String): List<String> {
        val code = COMMENT.replace(text, " ")
        return WAYS.findAll(code).map { it.value }.toList()
    }

    @Test
    fun only_the_door_launches() {
        assertTrue("the screens are read: $guarded", guarded.size >= MIN_FILES && guarded.all(File::isFile))
        assertTrue("the door launches", launches(File(ui, "check/$DOOR").readText()).isNotEmpty())
        val found = guarded.associate { it.name to launches(it.readText()) }.filterValues { it.isNotEmpty() }
        assertEquals("launch through LaunchCover, which keeps the text out of the recents", NOTHING, found)
    }

    @Test
    fun each_way_to_launch_is_seen() {
        val ways =
            listOf(
                "val x = rememberLauncherForActivityResult(GetContent()) {}",
                "val x = registerForActivityResult(GetContent()) {}",
                "activity.activityResultRegistry.register(\"x\", GetContent()) {}",
                "context.startActivity(Intent.createChooser(intent, null))",
                "activity.startActivityForResult(intent, 1)",
                "activity.startActivities(intents)",
                "activity.startIntentSender(sender, null, 0, 0, 0)",
                "activity.requestPermissions(arrayOf(CAMERA), 1)",
                "LocalUriHandler.current.openUri(link)",
                "PendingIntent.getActivity(context, 0, intent, 0).send()",
            )
        for (way in ways) assertTrue(way, launches("fun f() {\n    $way\n}").isNotEmpty())
        assertEquals(emptyList<String>(), launches("/** `startActivity` */ // startActivity\nscope.launch { read() }"))
    }

    private companion object {
        const val DOOR = "LaunchCover.kt"
        const val MIN_FILES = 6
        val NOTHING = emptyMap<String, List<String>>()
        val COMMENT = Regex("""/\*.*?\*/|(?<!:)//[^\n]*""", RegexOption.DOT_MATCHES_ALL)
        val WAYS =
            Regex(
                "LauncherForActivityResult|registerForActivityResult|ActivityResultLauncher|" +
                    "[aA]ctivityResultRegistry|startActivit(y|ies)|startIntentSender|requestPermissions|" +
                    "[uU]riHandler|openUri|PendingIntent",
            )
    }
}
