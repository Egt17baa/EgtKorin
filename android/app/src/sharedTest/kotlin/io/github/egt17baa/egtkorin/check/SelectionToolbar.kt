// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.view.ActionMode
import android.view.Window

/**
 * The toolbar of a text selection in [window], from when this is made: its entries, and a tap on one. Android tells the
 * window's callback of each toolbar, and a tap runs the entry of its menu, as here: only the touch itself is left out,
 * and with it where the entry is (the bar, or its overflow). On the main thread.
 */
internal class SelectionToolbar(
    window: Window,
) {
    private var shown: ActionMode? = null

    init {
        val own = checkNotNull(window.callback)
        window.callback =
            object : Window.Callback by own {
                override fun onActionModeStarted(mode: ActionMode) {
                    shown = mode
                    own.onActionModeStarted(mode)
                }

                override fun onActionModeFinished(mode: ActionMode) {
                    if (shown === mode) shown = null
                    own.onActionModeFinished(mode)
                }
            }
    }

    /** What the toolbar offers now; empty without one. */
    fun offered(): List<String> {
        val menu = shown?.menu ?: return emptyList()
        return List(menu.size()) { "${menu.getItem(it).title}" }
    }

    /** Taps the entry [label]; whether there was one and it ran. */
    fun choose(label: String): Boolean {
        val menu = shown?.menu ?: return false
        val at = offered().indexOf(label)
        return at >= 0 && menu.performIdentifierAction(menu.getItem(at).itemId, 0)
    }
}
