// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.pm.PackageInfo
import java.security.MessageDigest

/**
 * One value for a package together with one of its certificates, to look it up in a list without either of them alone:
 * the SHA-256 of [PREFIX], the package name and the SHA-1 of the certificate, one per line. The prefix keeps these
 * values apart from the hash of a file.
 *
 * SHA-1 because the public source gives nothing else: it only names a certificate here, and is never a proof of
 * integrity nor of who signed.
 */
object PackageCertificate {
    private const val PREFIX = "egtkorin-package-certificate-v1"
    private const val MAX_PACKAGE_BYTES = 255

    /** At least two parts, each a letter and then letters, digits or `_`: ASCII only, so its length is its bytes. */
    private val PACKAGE = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")

    /** 64 lowercase hex digits for [packageName], its case kept, and the DER [certificate]; null: not a valid name. */
    fun value(
        packageName: String,
        certificate: ByteArray,
    ): String? {
        if (packageName.length > MAX_PACKAGE_BYTES || !PACKAGE.matches(packageName)) return null
        val text = "$PREFIX\n$packageName\n${hex("SHA-1", certificate)}"
        return hex("SHA-256", text.toByteArray(Charsets.US_ASCII))
    }

    /**
     * A value for each certificate of [info]: with several signers, each of them; with one, its whole rotation history,
     * past certificates included. Empty when the package name gives none: it means «cannot be compared», never
     * «no match». Null when [info] has no signing data.
     */
    fun of(info: PackageInfo): List<String>? {
        val signing = info.signingInfo
        val certificates =
            when {
                signing == null -> null
                signing.hasMultipleSigners() -> signing.apkContentsSigners
                else -> signing.signingCertificateHistory
            }
        return certificates
            ?.takeIf { it.isNotEmpty() }
            ?.mapNotNull { value(info.packageName, it.toByteArray()) }
    }

    private fun hex(
        algorithm: String,
        bytes: ByteArray,
    ): String = MessageDigest.getInstance(algorithm).digest(bytes).joinToString("") { "%02x".format(it) }
}
