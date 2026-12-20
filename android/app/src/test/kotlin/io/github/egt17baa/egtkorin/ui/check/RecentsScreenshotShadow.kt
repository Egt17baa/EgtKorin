// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.app.Activity
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadows.ShadowActivity

/**
 * Robolectric's activity shadow, plus what [Activity.setRecentsScreenshotEnabled] was last told (Robolectric does not
 * shadow it): null if it was never called. Review of Task 23, I1.
 */
@Implements(Activity::class)
class RecentsScreenshotShadow : ShadowActivity() {
    var recentsScreenshot: Boolean? = null
        private set

    @Implementation
    fun setRecentsScreenshotEnabled(enabled: Boolean) {
        recentsScreenshot = enabled
    }
}
