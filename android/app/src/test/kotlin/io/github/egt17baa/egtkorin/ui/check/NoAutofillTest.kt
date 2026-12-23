// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.app.Application
import android.content.Context
import android.content.Intent
import android.graphics.Rect
import android.os.Bundle
import android.view.View
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.OutlinedTextField
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextReplacement
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.check.SelectionToolbar
import io.github.egt17baa.egtkorin.ui.files.ShareActivity
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadows.ShadowAutofillManager

/**
 * The three screens with a checked text keep its field out of the autofill: Android is never told that it has the focus
 * or what it holds, and the toolbar does not offer to fill it. So no autofill service gets the text from it, and none
 * can put its own screen (an unlock) over this one, which `LaunchCover` would not see.
 */
@RunWith(RobolectricTestRunner::class)
@Config(
    sdk = [35],
    application = Application::class,
    shadows = [RecentsScreenshotShadow::class, NoMagnifierShadow::class, AutofillCalls::class],
)
class NoAutofillTest {
    @get:Rule
    val compose = createEmptyComposeRule()

    private val fakes = EntryFakes()

    @Before
    fun seams() {
        fakes.textResult = CheckResult.Done(outcome(CheckLevel.DANGER), null)
        fakes.install()
        AutofillCalls.made.clear()
    }

    @After
    fun noSeams() = fakes.uninstall()

    /** What Android's autofill is told while the field of [entry] gets the focus and a new text, and the toolbar then. */
    private fun used(
        entry: Class<out ComponentActivity>,
        intent: Intent,
    ): Pair<List<String>, List<String>> {
        val controller = Robolectric.buildActivity(entry, intent.setType("text/plain")).setup()
        compose.waitForIdle()
        controller.windowFocusChanged(true)
        val toolbar = SelectionToolbar(controller.get().window)
        AutofillCalls.made.clear()
        val field = compose.onNode(hasSetTextAction())
        field.performSemanticsAction(SemanticsActions.RequestFocus)
        field.performTextReplacement("https://otro.test")
        compose.waitForIdle()
        // A long press where nothing is selected: the toolbar of the cursor, the one that offers to fill.
        field.performSemanticsAction(SemanticsActions.OnLongClick)
        compose.waitForIdle()
        val offered = toolbar.offered()
        assertTrue("${entry.simpleName}: a toolbar", offered.isNotEmpty())
        toolbar.choose(FILL)
        compose.waitForIdle()
        controller.pause().stop().destroy()
        return AutofillCalls.made.toList() to offered
    }

    @Test
    fun a_checked_text_never_reaches_the_autofill() {
        val text = "https://ejemplo.test"
        val entries =
            listOf(
                ProcessTextActivity::class.java to
                    Intent(Intent.ACTION_PROCESS_TEXT).putExtra(Intent.EXTRA_PROCESS_TEXT, text),
                ShareActivity::class.java to Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_TEXT, text),
                OwnChecker::class.java to Intent(),
            )
        val told = entries.associate { (entry, intent) -> entry.simpleName to used(entry, intent) }
        assertEquals("told to the autofill", emptyMap<String, Any>(), told.filterValues { it.first.isNotEmpty() })
        assertEquals("offers to fill", emptyMap<String, Any>(), told.filterValues { FILL in it.second })
    }

    /** The control: the same steps on a field with nothing of ours do reach the autofill, by each of the three ways. */
    @Test
    fun a_plain_field_reaches_it() {
        val (made, offered) = used(PlainField::class.java, Intent())
        assertEquals(setOf("entered", "value", "requested"), made.toSet())
        assertTrue("$offered", FILL in offered)
    }

    private companion object {
        val FILL: String =
            ApplicationProvider.getApplicationContext<Context>().getString(android.R.string.autofill)
    }
}

/** A field as Compose makes it. */
internal class PlainField : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            var text by remember { mutableStateOf("") }
            OutlinedTextField(text, { text = it })
        }
    }
}

/** What the app told Android's autofill of a field that is not a view of its own, as Compose's are. */
@Implements(AutofillManager::class)
@Suppress("UnusedParameter") // The signatures Robolectric looks for.
class AutofillCalls : ShadowAutofillManager() {
    @Implementation
    fun notifyViewEntered(
        view: View,
        virtualId: Int,
        bounds: Rect,
    ) {
        made += "entered"
    }

    @Implementation
    fun notifyValueChanged(
        view: View,
        virtualId: Int,
        value: AutofillValue?,
    ) {
        made += "value"
    }

    @Implementation
    fun requestAutofill(
        view: View,
        virtualId: Int,
        bounds: Rect,
    ) {
        made += "requested"
    }

    companion object {
        val made = mutableListOf<String>()
    }
}
