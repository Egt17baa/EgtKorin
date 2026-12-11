// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin

import android.app.Notification

/**
 * The behaviour `Notification.Builder.setForegroundServiceBehavior` stored (director decisions 6 §8). Android has no
 * public getter: the field of Robolectric's framework is read. A renamed field throws (the test fails, never passes).
 */
internal fun Notification.foregroundServiceBehavior(): Int =
    Notification::class.java.getDeclaredField("mFgsDeferBehavior").run {
        isAccessible = true
        getInt(this@foregroundServiceBehavior)
    }
