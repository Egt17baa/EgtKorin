// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64

/**
 * Fabricated X.509 certificates for the distrust tests, built with plain DER (no new dependency). Only the
 * fields the app reads matter: the names and the SubjectPublicKeyInfo; signatures are real ECDSA but nobody
 * verifies them here.
 */
internal object TestCertificates {
    private val factory = CertificateFactory.getInstance("X.509")

    fun keyPair(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()

    /**
     * A certificate for [subject] issued by [issuer] (both lists of attribute type to value, e.g. "O" to
     * "Example"), carrying [spki] (DER SubjectPublicKeyInfo) and signed with [signer].
     */
    fun certificate(
        subject: List<Pair<String, String>>,
        issuer: List<Pair<String, String>>,
        spki: ByteArray,
        signer: KeyPair,
    ): X509Certificate {
        val ecdsaSha256 = seq(oid(intArrayOf(1, 2, 840, 10045, 4, 3, 2)))
        val tbs =
            seq(
                tlv(0xA0, tlv(0x02, byteArrayOf(2))), // v3
                tlv(0x02, BigInteger.valueOf(System.nanoTime()).abs().toByteArray()),
                ecdsaSha256,
                name(issuer),
                seq(tlv(0x17, "260101000000Z".toByteArray()), tlv(0x17, "361231235959Z".toByteArray())),
                name(subject),
                spki,
            )
        val sig =
            Signature.getInstance("SHA256withECDSA").run {
                initSign(signer.private)
                update(tbs)
                sign()
            }
        val der = seq(tbs, ecdsaSha256, tlv(0x03, byteArrayOf(0) + sig))
        return factory.generateCertificate(der.inputStream()) as X509Certificate
    }

    /** A chain like GitHub's: leaf, intermediate and root, none of them from eMudhra. */
    fun ordinaryChain(): List<X509Certificate> {
        val root = keyPair()
        val mid = keyPair()
        val leaf = keyPair()
        val rootName =
            listOf("C" to "US", "O" to "The USERTRUST Network", "CN" to "USERTrust ECC Certification Authority")
        val midName =
            listOf("C" to "GB", "O" to "Sectigo Limited", "CN" to "Sectigo ECC Domain Validation Secure Server CA")
        return listOf(
            certificate(listOf("CN" to "github.com"), midName, leaf.public.encoded, mid),
            certificate(midName, rootName, mid.public.encoded, root),
            certificate(rootName, rootName, root.public.encoded, root),
        )
    }

    /** The real SubjectPublicKeyInfo of emSign Root CA - G1 (public data, from its CCADB certificate). */
    val EMSIGN_ROOT_G1_SPKI: ByteArray =
        Base64.getDecoder().decode(
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAk0u76WaK7p1b1TST0Bsew+eeuGQzf2N4aLTNLnF115sgxk0pvLZoYIr3" +
                "IZpWNVrzdr3YzZr/k1ZLpVkGoZM0Kd0WNHVO8oG0x5ZOrRkVUkr+PHB1cM2vK6sVmjM8qrOLqs1D/fXqcP/tzxE7lM5OMhbTI0Aq" +
                "d7OvPAEsbO2ZLIvZTmmYsvePQbAyeGHWDV/D+qJAkh1cF+ZwPjXnorfCYuKrpDhMtTk1b+oDafo6VGiFbdbyL0NVHpENDtjVaqSW" +
                "0RM8LHhQ6DqS0hdW5TUaQBw+jSztOd9C4INBdN+jzcKGYEho42kLVACL5HZpIQ15TjQIXhTCzLG3rdd8cIrHhQIDAQAB",
        )

    /** The real SubjectPublicKeyInfo of EM DV TLS CA - G3B, one of the eight compromised intermediates. */
    val EM_DV_TLS_G3B_SPKI: ByteArray =
        Base64.getDecoder().decode(
            "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE557ZwEqXc8RzXlERHahawr1eZKs3S4DhLLwgOOweTw47gS/JhZ4eZ6+wTi+LyX90hbpl" +
                "qpEe6KTkW2LVzAPVa+Z4s8OMtNyTfKJGDiOEU8iSk10p1E+R4VYGtjzO2rRo",
        )

    private val OIDS =
        mapOf("CN" to intArrayOf(2, 5, 4, 3), "O" to intArrayOf(2, 5, 4, 10), "C" to intArrayOf(2, 5, 4, 6))

    private fun name(attributes: List<Pair<String, String>>): ByteArray =
        seq(
            *attributes
                .map { (type, value) ->
                    tlv(0x31, seq(oid(OIDS.getValue(type)), tlv(0x0C, value.toByteArray(Charsets.UTF_8))))
                }.toTypedArray(),
        )

    private fun oid(arcs: IntArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(arcs[0] * 40 + arcs[1])
        for (arc in arcs.drop(2)) {
            val bytes = mutableListOf(arc and 0x7F)
            var rest = arc shr 7
            while (rest > 0) {
                bytes.add(0, (rest and 0x7F) or 0x80)
                rest = rest shr 7
            }
            bytes.forEach(out::write)
        }
        return tlv(0x06, out.toByteArray())
    }

    private fun seq(vararg parts: ByteArray): ByteArray = tlv(0x30, parts.fold(ByteArray(0)) { a, b -> a + b })

    private fun tlv(
        tag: Int,
        content: ByteArray,
    ): ByteArray {
        val length =
            when {
                content.size < 0x80 -> byteArrayOf(content.size.toByte())
                content.size < 0x100 -> byteArrayOf(0x81.toByte(), content.size.toByte())
                else -> byteArrayOf(0x82.toByte(), (content.size shr 8).toByte(), content.size.toByte())
            }
        return byteArrayOf(tag.toByte()) + length + content
    }
}
