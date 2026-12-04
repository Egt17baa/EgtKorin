// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.lists.AndroidAssetSource
import io.github.egt17baa.egtkorin.lists.BundledLists
import io.github.egt17baa.egtkorin.ui.home.HomeScreen
import io.github.egt17baa.egtkorin.ui.home.HomeViewModel
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme

class MainActivity : ComponentActivity() {
    private val viewModel by viewModels<HomeViewModel> {
        HomeViewModel.factory(
            NativeLoader(),
            BundledLists(AndroidAssetSource(applicationContext.assets, applicationContext.resources), KorinNative),
        )
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val state by viewModel.state.collectAsStateWithLifecycle()
            AuroraTheme { HomeScreen(state) }
        }
    }
}
