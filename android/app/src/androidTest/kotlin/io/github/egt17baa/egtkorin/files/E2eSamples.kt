// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * The files the emulator tests of the file antimalware write (Plan 5b Tasks 27 and 28), all made here at run time:
 * the EICAR test string (never stored whole in the repository) and an Office document with a macro project. No real
 * malware.
 */
object E2eSamples {
    /** The SHA-256 of the 68-byte EICAR test string ([eicar] is checked against it). */
    const val EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

    /** The EICAR test string, built from two halves so that no file of the repository holds it whole. */
    fun eicar(): ByteArray {
        val head = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
        val tail = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$" + "H+H*"
        return (head + tail).toByteArray(Charsets.US_ASCII)
    }

    /**
     * An Office Open XML document with a macro project (`word/vbaProject.bin`), made with `java.util.zip`; with
     * [disguised], it also holds an entry whose name has a double extension, which is a second finding.
     */
    fun docxWithMacro(disguised: Boolean = false): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            listOfNotNull(
                "[Content_Types].xml" to "<Types/>",
                "word/document.xml" to "<w:document/>",
                "word/vbaProject.bin" to "EgtKorin e2e: not a real macro",
                ("word/invoice.pdf.exe" to "EgtKorin e2e: not a program").takeIf { disguised },
            ).forEach { (name, text) ->
                zip.putNextEntry(ZipEntry(name))
                zip.write(text.toByteArray())
                zip.closeEntry()
            }
        }
        return out.toByteArray()
    }

    fun sha256Of(bytes: ByteArray): String =
        MessageDigest
            .getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }
}
