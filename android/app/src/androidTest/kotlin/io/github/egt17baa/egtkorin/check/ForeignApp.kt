// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import io.github.egt17baa.egtkorin.filter.E2e
import org.junit.Assert.assertTrue

/**
 * `am start -W` with [arguments] (it adds FLAG_ACTIVITY_NEW_TASK itself). Only its «Status:» line says that something
 * was started: an option it does not know ends in an exception without the word «Error».
 */
internal fun startActivity(arguments: String) {
    val out = E2e.shellWithErrors("am start -W $arguments")
    assertTrue("`am start` started nothing: $out", "Status: " in out && "Error" !in out)
}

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
        startActivity(
            "--activity-clear-task --es ${ForeignAppActivity.EXTRA_TEXT} $text$target " +
                "-n ${CheckEndToEndTest.FOREIGN}",
        )
        if (!share) ui.find("the other app's text") { it.info.isEditable && it.text == text }
    }

    /** The control of the thumbnails of [run]: the other app's own one, where its text must be seen. */
    fun controlLook(
        ui: CheckUi,
        run: String,
    ): ThumbnailLook {
        open(ui, CheckEndToEndTest.LISTED, share = false)
        val task = RecentsThumbnail.taskOf("ForeignAppActivity")
        return RecentsThumbnail.takeControl(run, task, RecentsThumbnail.frame(ui))
    }
}
