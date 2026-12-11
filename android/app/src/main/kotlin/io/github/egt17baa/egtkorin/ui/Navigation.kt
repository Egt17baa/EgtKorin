// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import androidx.activity.compose.BackHandler
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.ui.allow.AllowListViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppDetailViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppListViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppScanSettingsViewModel
import io.github.egt17baa.egtkorin.ui.home.HomeViewModel
import io.github.egt17baa.egtkorin.ui.log.LogViewModel
import io.github.egt17baa.egtkorin.ui.settings.LicensesViewModel
import io.github.egt17baa.egtkorin.ui.settings.SettingsViewModel

/** The app's screens. [Apps] is the app list (the Apps tab is a tab of [Home]); [AppDetail] needs a package. */
enum class Route { Home, Log, AllowList, Settings, Apps, AppDetail, AppScanSettings, Licenses }

/** One screen on the stack: a [route] and, for [Route.AppDetail] only, the package it shows ([arg]). */
data class Screen(
    val route: Route,
    val arg: String? = null,
)

/**
 * The screens the user went through, [Route.Home] always at the bottom. Immutable; saved as text so it survives
 * rotation and process death. A small navigator of our own: navigation-compose is not a dependency (spec Plan 4 §6.5
 * leaves the choice open; no new dependency for a handful of screens).
 */
data class BackStack(
    val screens: List<Screen> = listOf(Screen(Route.Home)),
) {
    val current: Screen get() = screens.last()

    val canGoBack: Boolean get() = screens.size > 1

    /**
     * [screen] on top. The current screen again changes nothing; a details screen whose package is not a valid name
     * changes nothing; a details screen on top of another replaces it (two alerts do not stack two screens). An
     * argument on any other route is dropped.
     */
    fun push(screen: Screen): BackStack {
        val next = valid(screen) ?: return this
        return when {
            next == current -> this
            next.route == Route.AppDetail && current.route == Route.AppDetail -> BackStack(screens.dropLast(1) + next)
            else -> BackStack(screens + next)
        }
    }

    fun pop(): BackStack = if (canGoBack) BackStack(screens.dropLast(1)) else this

    /** "Route" or "Route:arg" per screen, joined by ","; neither can occur in a valid package name. */
    fun encode(): String = screens.joinToString(",") { s -> s.arg?.let { "${s.route.name}:$it" } ?: s.route.name }

    companion object {
        /**
         * Reads [encode]'s text: unknown routes are dropped, a details screen without a valid package is dropped, an
         * argument on any other route is dropped, and Home is put back at the bottom.
         */
        fun decode(text: String): BackStack {
            val screens =
                text.split(',').mapNotNull { part ->
                    val name = part.substringBefore(':')
                    val arg = if (':' in part) part.substringAfter(':') else null
                    Route.entries.firstOrNull { it.name == name }?.let { valid(Screen(it, arg)) }
                }
            return BackStack(listOf(Screen(Route.Home)) + screens.dropWhile { it.route == Route.Home })
        }

        /** [screen] as it may be shown: null for a details screen without a valid package, no argument elsewhere. */
        private fun valid(screen: Screen): Screen? =
            if (screen.route == Route.AppDetail) {
                screen.takeIf { it.arg != null && AppIntents.isPackageName(it.arg) }
            } else {
                Screen(screen.route)
            }
    }
}

/** Shows the current screen through [screen]; the system back gesture pops the stack (and leaves the app at Home). */
@Composable
fun AppNavigation(screen: @Composable (screen: Screen, navigate: (Screen) -> Unit, back: () -> Unit) -> Unit) {
    var saved by rememberSaveable { mutableStateOf(BackStack().encode()) }
    val stack = BackStack.decode(saved)
    val back = { saved = BackStack.decode(saved).pop().encode() }
    BackHandler(enabled = stack.canGoBack, onBack = back)
    screen(stack.current, { next -> saved = BackStack.decode(saved).push(next).encode() }, back)
}

/** The screens' view models, created only when their screen is first shown. */
@Suppress("LongParameterList") // One view model per screen, created on first use.
class ScreenModels(
    val home: () -> HomeViewModel,
    val log: () -> LogViewModel,
    val allowList: () -> AllowListViewModel,
    val settings: () -> SettingsViewModel,
    val appScanSettings: () -> AppScanSettingsViewModel,
    val appList: () -> AppListViewModel,
    val appDetail: () -> AppDetailViewModel,
    val licenses: () -> LicensesViewModel,
)
