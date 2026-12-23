// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * One door for the windows that the code of the checker's screens opens over a checked text ([LaunchCover]): no other
 * file of `ui/check`, nor the share's activity, which shows the same screen, uses one of the [WAYS] to launch one or to
 * get a launcher. It reads the code as text, so it knows only those names: a helper of another package with a name of
 * its own is for the review. And it is no list of what can be over these screens: Android and Compose open windows from
 * the text field with no call in this code (the apps for a selected text, the autofill), and only looking at what is on
 * top of the task tells those.
 */
class LaunchDoorTest {
    private val ui = File("src/main/kotlin/io/github/egt17baa/egtkorin/ui")
    private val screens = sources(File(ui, "check"))
    private val guarded = screens.filter { it != File(ui, DOOR) } + File(ui, "files/ShareActivity.kt")

    @get:Rule
    val folder = TemporaryFolder()

    private fun sources(folder: File): List<File> = folder.walk().filter { it.extension == "kt" }.toList()

    /**
     * What launches in [text], its comments left out. The texts are read first, so that one with the start of a comment
     * in it does not hide the code after it; they stay, because a template has code inside.
     */
    private fun launches(text: String): List<String> {
        val code = TEXT_OR_COMMENT.replace(text) { if (it.value.startsWith("/")) " " else it.value }
        return WAYS.findAll(code).map { it.value }.toList()
    }

    @Test
    fun only_the_door_launches() {
        assertTrue("the screens are read: $guarded", guarded.size >= MIN_FILES && guarded.all(File::isFile))
        assertTrue("the door launches", launches(File(ui, DOOR).readText()).isNotEmpty())
        val found = guarded.associate { it.path to launches(it.readText()) }.filterValues { it.isNotEmpty() }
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
        // What an earlier version of this test let through.
        val passedBy =
            listOf(
                "screens.open(intent)\nval screens: SystemScreens = shared",
                "Text(buildAnnotatedString { withLink(LinkAnnotation.Url(link)) { append(link) } })",
                "CustomTabsIntent.Builder().build().launchUrl(context, uri)",
                "ShareCompat.IntentBuilder(context).setText(text).startChooser()",
                "activity.startSearch(text, false, null, false)",
                "picker.launch(\"image/*\"); context.startActivity(intent) /* after a text */",
                "val slashes = \"//\"; context.startActivity(intent)",
                "val raw = \"\"\"a \"/*\" b\"\"\"; context.startActivity(intent) // */",
                "val quote = '\"'; context.startActivity(intent) // \"",
                "val escaped = \"\\\"/*\"; context.startActivity(intent) // */",
                "val inside = \"\${context.startActivity(intent)}\"",
            )
        val missed = (ways + passedBy).filter { launches("fun f() {\n    $it\n}").isEmpty() }
        assertEquals("not seen", emptyList<String>(), missed)
        assertEquals(emptyList<String>(), launches("/** `startActivity` */ // startActivity\nscope.launch { read() }"))
    }

    /** A screen in a folder of its own is one more file of the package. */
    @Test
    fun a_file_in_a_folder_below_is_read() {
        val below = folder.newFolder("check", "camera")
        File(below, "Ask.kt").writeText("fun f() = startActivity(intent)")
        assertEquals(listOf("Ask.kt"), sources(folder.root).map { it.name })
    }

    private companion object {
        const val DOOR = "check/LaunchCover.kt"
        const val MIN_FILES = 6
        val NOTHING = emptyMap<String, List<String>>()
        val TEXT_OR_COMMENT =
            Regex(
                "\"\"\".*?\"\"\"|\"(?:\\\\.|[^\"\\\\\\n])*\"|'(?:\\\\.|[^'\\\\\\n])+'|" +
                    "/\\*.*?\\*/|//[^\\n]*",
                RegexOption.DOT_MATCHES_ALL,
            )
        val WAYS =
            Regex(
                "LauncherForActivityResult|registerForActivityResult|ActivityResultLauncher|" +
                    "[aA]ctivityResultRegistry|startActivit(y|ies)|startIntentSender|requestPermissions|" +
                    "[uU]riHandler|openUri|PendingIntent|SystemScreens|LinkAnnotation|CustomTabs|launchUrl|" +
                    "ShareCompat|startChooser|startSearch",
            )
    }
}
