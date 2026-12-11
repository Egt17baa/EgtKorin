// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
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
