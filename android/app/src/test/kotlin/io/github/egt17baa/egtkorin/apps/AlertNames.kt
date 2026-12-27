// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Notification
import android.app.NotificationManager
import android.content.Context

/**
 * Whose alert is whose, for the tests: the notifications carry random tags, and [AppAlertTags] forgets one when its
 * alert is taken down. [nameOf], called on every post, remembers it, so [alertOf] still finds an alert that a cancel
 * missed.
 */
internal class AlertNames(
    private val context: Context,
) {
    private val manager = context.getSystemService(NotificationManager::class.java)
    private val seen = mutableMapOf<String, String>()

    /** The app of [tag] ([tag] itself when it is no known alert's, as null for a summary). */
    fun nameOf(tag: String?): String? {
        if (tag == null) return null
        AppAlertTags(context).packageOf(tag)?.let { seen[tag] = it }
        return seen[tag] ?: tag
    }

    /** The active alert of the app [name], whether its record is still kept or not. */
    fun alertOf(name: String): Notification? =
        manager.activeNotifications
            .firstOrNull { it.id == AppAlerts.ID_BASE && nameOf(it.tag) == name }
            ?.notification

    /** The user takes [name]'s alert away (a swipe, or the tap that opens it): the app is not told here. */
    fun swipe(name: String) {
        manager.activeNotifications
            .filter { it.id == AppAlerts.ID_BASE && nameOf(it.tag) == name }
            .forEach { manager.cancel(it.tag, it.id) }
    }
}
