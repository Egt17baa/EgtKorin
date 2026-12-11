// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.BuildConfig
import java.security.MessageDigest

/**
 * Ed25519 public keys (64 lowercase hex characters each) that may sign the lists manifest: every
 * `.pub` file in `data/keys`, sorted by file name, compiled in by Gradle (`listsPublicKeysHex` in
 * `app/build.gradle.kts`, which checks there are 1 to 8 valid, distinct keys). Never resolved at run time.
 */
object ListsKeys {
    val PUBLIC_KEYS_HEX: List<String> = BuildConfig.LISTS_PUBLIC_KEYS_HEX.split(',')

    /**
     * SHA-256 (64 lowercase hex) of the sorted key set. The store records it next to every installed
     * generation: when the set changes (a key was revoked, CRY-007) what it verified is checked again.
     */
    fun fingerprint(keys: List<String>): String {
        val text = keys.sorted().joinToString("\n")
        return MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.US_ASCII)).toHexString()
    }
}
