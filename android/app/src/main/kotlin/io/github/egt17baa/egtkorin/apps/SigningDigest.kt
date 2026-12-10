// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest

/**
 * An identifier of who signs an app, for «Confío en esta app» (spec Plan 5a §11 bis). It is not a certificate
 * check: nothing here is verified, it only tells "same signer as before" from "another signer".
 *
 * - API 28+, one signer: SHA-256 (lowercase hex) of the **oldest** certificate of
 *   `signingInfo.signingCertificateHistory` (index 0), so an update after a key rotation keeps the digest.
 * - API 28+, several signers (no rotation possible): the digests of `apkContentsSigners`, sorted, joined by ",".
 * - Before API 28: the same sorted, joined digests of `signatures` (`GET_SIGNATURES`).
 */
object SigningDigest {
    /** The flag that makes `getPackageInfo` fill what [of] reads. */
    @Suppress("DEPRECATION") // GET_SIGNATURES: the only source before API 28
    val FLAG: Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }

    /** The digest of [info], or null when it carries no signing data. */
    fun of(info: PackageInfo): String? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signing = info.signingInfo
            when {
                signing == null -> null
                signing.hasMultipleSigners() -> joined(signing.apkContentsSigners?.map { it.toByteArray() })
                else -> oldest(signing.signingCertificateHistory?.map { it.toByteArray() })
            }
        } else {
            @Suppress("DEPRECATION") // PackageInfo.signatures: the only source before API 28
            joined(info.signatures?.map { it.toByteArray() })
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
