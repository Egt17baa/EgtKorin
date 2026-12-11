// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.lists.TestCertificates.EMSIGN_ROOT_G1_SPKI
import io.github.egt17baa.egtkorin.lists.TestCertificates.EM_DV_TLS_G3B_SPKI
import io.github.egt17baa.egtkorin.lists.TestCertificates.certificate
import io.github.egt17baa.egtkorin.lists.TestCertificates.keyPair
import io.github.egt17baa.egtkorin.lists.TestCertificates.ordinaryChain
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.security.auth.x500.X500Principal

/** Final review I4: the app never trusts eMudhra/emSign for its own HTTPS (user requirement 2026-12-08). */
class DistrustedCasTest {
    private val innocent = listOf("C" to "US", "O" to "Example Trust Services", "CN" to "Example Root")

    @Test
    fun `an ordinary chain like GitHub's passes`() {
        assertNull(DistrustedCas.refusal(ordinaryChain()))
    }

    @Test
    fun `an emSign root key is refused under any name`() {
        val signer = keyPair()
        val disguised = certificate(innocent, innocent, EMSIGN_ROOT_G1_SPKI, signer)

        val emSignRootG1 = "376a1a7082a593dccc20d561d119e9ab8d30f11cc321d0a37fa41f0df284e01c"
        assertEquals(emSignRootG1, DistrustedCas.spkiSha256(disguised))
        assertNotNull(DistrustedCas.refusal(ordinaryChain().dropLast(1) + disguised))
    }

    @Test
    fun `a compromised intermediate key is refused, also as a cross-signed copy`() {
        val crossSigner = keyPair()
        val sectigo = listOf("O" to "Sectigo Limited", "CN" to "AAA Certificate Services")
        val crossSigned = certificate(innocent, sectigo, EM_DV_TLS_G3B_SPKI, crossSigner)

        val refusal = DistrustedCas.refusal(listOf(ordinaryChain().first(), crossSigned))

        assertTrue(refusal.orEmpty(), refusal.orEmpty().startsWith("distrusted key"))
    }

    @Test
    fun `an eMudhra organization is refused in the subject or the issuer, even with an unknown key`() {
        val emudhra = listOf("C" to "IN", "O" to "eMudhra Technologies Limited", "CN" to "Some Future CA")
        val k = keyPair()

        val asSubject = certificate(emudhra, innocent, k.public.encoded, k)
        val asIssuer = certificate(listOf("CN" to "leaf.example"), emudhra, keyPair().public.encoded, k)

        assertTrue(DistrustedCas.refusal(listOf(asSubject)).orEmpty().startsWith("distrusted organization"))
        assertTrue(DistrustedCas.refusal(listOf(asIssuer)).orEmpty().startsWith("distrusted organization"))
        val emsign = certificate(listOf("O" to "EMSIGN PKI"), innocent, k.public.encoded, k)
        assertNotNull(DistrustedCas.refusal(listOf(emsign)))
    }

    @Test
    fun `only the organization counts for the backstop - a common name alone is not enough`() {
        val k = keyPair()
        val subject = listOf("O" to "Example", "CN" to "emsign-mirror.example")
        val named = certificate(subject, innocent, k.public.encoded, k)

        assertNull(DistrustedCas.refusal(listOf(named)))
    }

    @Test
    fun `organizations are read from RFC 2253 names with escapes`() {
        val name = X500Principal("CN=a\\, b,O=Foo\\, eMudhra Inc+OU=x,O=Second,C=IN")

        assertEquals(listOf("Foo, eMudhra Inc", "Second"), DistrustedCas.organizations(name))
    }

    @Test
    fun `the denylist holds every eMudhra key in CCADB, the eight compromised ones included`() {
        val compromised =
            setOf(
                "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105", // EM DV TLS CA - G3B
                "49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f", // EM DV TLS CA - G3C
                "e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41", // EM EV TLS CA - G3B
                "5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0", // EM EV TLS CA - G3C
                "43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b", // EM OV TLS CA - G3B
                "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8", // EM OV TLS CA - G3C
                "ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6", // EM OV CS CA - G3B
                "92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30", // EM OV CS CA - G3C
            )
        assertTrue(DistrustedCas.SPKI_SHA256.containsAll(compromised))
        assertEquals(113, DistrustedCas.SPKI_SHA256.size)
        assertTrue(DistrustedCas.SPKI_SHA256.all { Regex("^[0-9a-f]{64}$").matches(it) })
    }

    @Test
    fun `the key is hashed as the certificate encodes it`() {
        val k = keyPair()
        val cert = certificate(innocent, innocent, k.public.encoded, k)

        assertTrue(DistrustedCas.spkiDer(cert.tbsCertificate)!!.contentEquals(k.public.encoded))
        assertNull(DistrustedCas.spkiDer(byteArrayOf(0x30, 0x05, 0x02)))
    }
}
