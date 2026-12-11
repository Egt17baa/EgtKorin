// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import java.security.MessageDigest

/**
 * An identifier of who signs an app, for «Confío en esta app» (spec Plan 5a §11 bis). It is not a certificate
 * check: nothing here is verified, it only tells "same signer as before" from "another signer".
 *
 * - One signer: SHA-256 (lowercase hex) of the **oldest** certificate of `signingInfo.signingCertificateHistory`
 *   (index 0), so an update after a key rotation keeps the digest.
 * - Several signers (no rotation possible): the digests of `apkContentsSigners`, sorted, joined by ",".
 */
object SigningDigest {
    /** The flag that makes `getPackageInfo` fill what [of] reads. */
    const val FLAG: Int = PackageManager.GET_SIGNING_CERTIFICATES

    /** The digest of [info], or null when it carries no signing data. */
    fun of(info: PackageInfo): String? {
        val signing = info.signingInfo
        return when {
            signing == null -> null
            signing.hasMultipleSigners() -> joined(signing.apkContentsSigners?.map { it.toByteArray() })
            else -> oldest(signing.signingCertificateHistory?.map { it.toByteArray() })
        }
    }

    /** SHA-256 of the first (oldest) certificate, or null when there is none. */
    internal fun oldest(history: List<ByteArray>?): String? = history?.firstOrNull()?.let(::sha256Hex)

    /** The SHA-256 of every certificate, sorted and joined by ","; null when there is none. */
    internal fun joined(certificates: List<ByteArray>?): String? =
        certificates
            ?.takeIf { it.isNotEmpty() }
            ?.map(::sha256Hex)
            ?.sorted()
            ?.joinToString(",")

    /** SHA-256 of [bytes], lowercase hex. */
    internal fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
