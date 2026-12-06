// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.theme

import android.content.Context
import android.provider.Settings
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext

/** "Remove animations" in the system sets the animator duration scale to 0. */
fun animationsEnabled(animatorDurationScale: Float): Boolean = animatorDurationScale != 0f

fun animationsEnabled(context: Context): Boolean =
    animationsEnabled(
        Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f),
    )

/** Read once per composition of the screen: the setting does not change while the app is in front. */
@Composable
fun rememberAnimationsEnabled(): Boolean {
    val context = LocalContext.current
    return remember(context) { animationsEnabled(context) }
}
