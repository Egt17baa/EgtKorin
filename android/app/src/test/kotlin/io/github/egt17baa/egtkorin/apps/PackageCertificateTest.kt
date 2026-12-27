// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.pm.PackageInfo
import android.content.pm.Signature
import android.content.pm.SigningInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowSigningInfo

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class PackageCertificateTest {
    private fun info(
        name: String,
        signers: List<ByteArray>?,
        past: List<ByteArray>? = null,
    ) = PackageInfo().apply {
        packageName = name
        signingInfo =
            signers?.let {
                SigningInfo().also { signing ->
                    val shadow = Shadow.extract<ShadowSigningInfo>(signing)
                    shadow.setSignatures(signers.map(::Signature).toTypedArray())
                    past?.let { shadow.setPastSigningCertificates(past.map(::Signature).toTypedArray()) }
                }
            }
    }

    /** The same vectors as in the engine and in the scripts that build the list. */
    @Test
    fun vectors_1_and_2() {
        assertEquals(VALUE_1, PackageCertificate.value(NAME, CERTIFICATE_1))
        assertEquals(VALUE_2, PackageCertificate.value(NAME, CERTIFICATE_2))
        assertEquals(listOf(VALUE_1), PackageCertificate.of(info(NAME, listOf(CERTIFICATE_1))))
    }

    @Test
    fun several_signers_give_one_value_each() {
        val both = info(NAME, listOf(CERTIFICATE_2, CERTIFICATE_1))
        assertEquals(listOf(VALUE_2, VALUE_1), PackageCertificate.of(both))
    }

    @Test
    fun rotated_app_gives_one_value_per_past_certificate() {
        val rotated = info(NAME, listOf(CERTIFICATE_2), past = listOf(CERTIFICATE_1, CERTIFICATE_2))
        assertEquals(listOf(VALUE_1, VALUE_2), PackageCertificate.of(rotated))
    }

    @Test
    fun no_signing_data_is_null() {
        assertNull(PackageCertificate.of(info(NAME, null)))
        assertNull(PackageCertificate.of(info(NAME, emptyList())))
        assertNull(PackageCertificate.of(info("android", null)))
    }

    @Test
    fun package_without_a_dot_gives_no_value() {
        assertEquals(emptyList<String>(), PackageCertificate.of(info("android", listOf(CERTIFICATE_1))))
        val longest = "com." + "a".repeat(251)
        assertNotNull(PackageCertificate.value(longest, CERTIFICATE_1))
        for (name in listOf("", "com.", ".com", "com..x", "com.1x", "com.x y", "com.x\n", "com.ñ", longest + "a")) {
            assertNull(name, PackageCertificate.value(name, CERTIFICATE_1))
        }
    }

    private companion object {
        const val NAME = "com.example.vector"
        const val VALUE_1 = "21d5e6f5ac30ab78a7422ad96032e0b49bd2f3234d8554210dcab6102ebde43c"
        const val VALUE_2 = "80a9c30120f2278d725f9508e6f5fc6a8df8913a45e1f628983ec977ddac1e04"
        val CERTIFICATE_1 = "egtkorin test certificate 1".toByteArray()
        val CERTIFICATE_2 = "egtkorin test certificate 2".toByteArray()
    }
}
