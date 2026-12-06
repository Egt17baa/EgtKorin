// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.BuildConfig

/**
 * Ed25519 public keys (64 lowercase hex characters each) that may sign the lists manifest: every
 * `.pub` file in `data/keys`, sorted by file name, compiled in by Gradle (`listsPublicKeysHex` in
 * `app/build.gradle.kts`, which checks there are 1 to 8 valid, distinct keys). Never resolved at run time.
 */
object ListsKeys {
    val PUBLIC_KEYS_HEX: List<String> = BuildConfig.LISTS_PUBLIC_KEYS_HEX.split(',')
}
