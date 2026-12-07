// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui

import androidx.activity.compose.BackHandler
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import io.github.egt17baa.egtkorin.ui.allow.AllowListViewModel
import io.github.egt17baa.egtkorin.ui.home.HomeViewModel
import io.github.egt17baa.egtkorin.ui.log.LogViewModel
import io.github.egt17baa.egtkorin.ui.settings.SettingsViewModel

/** The app's screens. */
enum class Route { Home, Log, AllowList, Settings }

/**
 * The screens the user went through, [Route.Home] always at the bottom. Immutable; saved as text so it survives
 * rotation and process death. A small navigator of our own: navigation-compose is not a dependency (spec Plan 4 §6.5
 * leaves the choice open; no new dependency for four screens).
 */
data class BackStack(
    val routes: List<Route> = listOf(Route.Home),
) {
    val current: Route get() = routes.last()

    val canGoBack: Boolean get() = routes.size > 1

    fun push(route: Route): BackStack = if (route == current) this else BackStack(routes + route)

    fun pop(): BackStack = if (canGoBack) BackStack(routes.dropLast(1)) else this

    fun encode(): String = routes.joinToString(",") { it.name }

    companion object {
        /** Reads [encode]'s text; unknown names are dropped and Home is put back at the bottom. */
        fun decode(text: String): BackStack {
            val routes = text.split(',').mapNotNull { name -> Route.entries.firstOrNull { it.name == name } }
            return BackStack(listOf(Route.Home) + routes.dropWhile { it == Route.Home })
        }
    }
}

/** Shows the current screen through [screen]; the system back gesture pops the stack (and leaves the app at Home). */
@Composable
fun AppNavigation(screen: @Composable (route: Route, navigate: (Route) -> Unit, back: () -> Unit) -> Unit) {
    var saved by rememberSaveable { mutableStateOf(BackStack().encode()) }
    val stack = BackStack.decode(saved)
    val back = { saved = BackStack.decode(saved).pop().encode() }
    BackHandler(enabled = stack.canGoBack, onBack = back)
    screen(stack.current, { route -> saved = BackStack.decode(saved).push(route).encode() }, back)
}

/** The screens' view models, created only when their screen is first shown. */
class ScreenModels(
    val home: () -> HomeViewModel,
    val log: () -> LogViewModel,
    val allowList: () -> AllowListViewModel,
    val settings: () -> SettingsViewModel,
)
