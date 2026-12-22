// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import io.github.egt17baa.egtkorin.filter.E2e
import org.junit.Assert.assertFalse

/** «Another app» ([ForeignAppActivity], in its own task), as the tests open it. */
internal object ForeignApp {
    /** Opens it with [text] in its field; with [share] it shares the text to the app by itself. */
    fun open(
        ui: CheckUi,
        text: String,
        share: Boolean,
    ) {
        E2e.wakeAndUnlock()
        val target = if (share) " --es ${ForeignAppActivity.EXTRA_SHARE_TO} ${CheckEndToEndTest.SHARE}" else ""
        val out =
            E2e.shellWithErrors(
                "am start -W --activity-clear-task --activity-new-task " +
                    "--es ${ForeignAppActivity.EXTRA_TEXT} $text$target -n ${CheckEndToEndTest.FOREIGN}",
            )
        assertFalse("the other app did not start: $out", "Error" in out)
        if (!share) ui.find("the other app's text") { it.info.isEditable && it.text == text }
    }

    /** The control of a run's thumbnails: the other app's own one, where its text must be seen. */
    fun controlLook(ui: CheckUi): ThumbnailLook {
        open(ui, CheckEndToEndTest.LISTED, share = false)
        return RecentsThumbnail.take(RecentsThumbnail.taskOf("ForeignAppActivity"), RecentsThumbnail.frame(ui))
    }
}
