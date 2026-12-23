// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.scan

import android.app.Activity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** What the capture returned, as one [LiveQrResult] (Plan 5c Task 21b): a pure, total function. */
class LiveQrResultTest {
    @Test
    fun live_payload_over_4096_bytes_is_too_large_never_cut() {
        val atLimit = "a".repeat(LIVE_QR_MAX_BYTES)
        assertEquals(LiveQrResult.Text(atLimit), ok(atLimit))
        assertEquals(LiveQrResult.TooLarge, ok("a".repeat(LIVE_QR_MAX_BYTES + 1)))
        // A three-byte character across the limit: 4 094 + 3 = 4 097 bytes in 4 095 characters.
        val across = "a".repeat(LIVE_QR_MAX_BYTES - 2) + "€"
        assertEquals(LIVE_QR_MAX_BYTES + 1, across.toByteArray(Charsets.UTF_8).size)
        assertEquals(LiveQrResult.TooLarge, ok(across))
        // Exactly at the limit with multibyte characters: the bytes count, not the characters.
        val multibyte = "ñ".repeat(LIVE_QR_MAX_BYTES / 2)
        assertEquals(LiveQrResult.Text(multibyte), ok(multibyte))
    }

    @Test
    fun every_result_code_maps_to_exactly_one_live_result() {
        val codes =
            listOf(
                Activity.RESULT_OK,
                Activity.RESULT_CANCELED,
                LIVE_QR_RESULT_NO_PERMISSION,
                LIVE_QR_RESULT_NO_CAMERA,
                LIVE_QR_RESULT_CAMERA_ERROR,
                Activity.RESULT_FIRST_USER,
                LIVE_QR_RESULT_CAMERA_ERROR + 1,
                Int.MIN_VALUE,
                Int.MAX_VALUE,
            )
        val contents = listOf(null, "", "https://ejemplo.es/", "a".repeat(LIVE_QR_MAX_BYTES + 1))
        val formats = listOf(null, "QR_CODE", "CODE_128", "qr_code", "")
        val rows =
            codes.flatMap { code ->
                contents.flatMap { text ->
                    formats.flatMap { format -> listOf(false, true).map { Row(code, text, format, it) } }
                }
            }
        assertEquals(codes.size * contents.size * formats.size * 2, rows.size)
        for (row in rows) {
            val result = liveQrResultOf(row.code, row.text, row.format, row.missing)
            assertEquals(row.toString(), expected(row.code, row.text, row.format, row.missing), result)
            if (result !is LiveQrResult.Text) assertFalse(result.toString().contains("ejemplo"))
        }
        // The distinct codes give distinct results.
        assertEquals(LiveQrResult.NoPermission, liveQrResultOf(LIVE_QR_RESULT_NO_PERMISSION, null, null, false))
        assertEquals(LiveQrResult.NoCamera, liveQrResultOf(LIVE_QR_RESULT_NO_CAMERA, null, null, false))
        assertEquals(LiveQrResult.CameraError, liveQrResultOf(LIVE_QR_RESULT_CAMERA_ERROR, null, null, false))
        assertEquals(LiveQrResult.Cancelled, liveQrResultOf(Activity.RESULT_CANCELED, null, null, false))
        // RESULT_OK with nothing at all (the activity result's intent was null): an error, never a text.
        assertEquals(LiveQrResult.CameraError, liveQrResultOf(Activity.RESULT_OK, null, null, false))
    }

    @Test
    fun camera_error_maps_to_camera_error_never_text() {
        for (text in listOf(null, "https://ejemplo.es/")) {
            for (format in listOf(null, "QR_CODE")) {
                assertEquals(LiveQrResult.CameraError, liveQrResultOf(LIVE_QR_RESULT_CAMERA_ERROR, text, format, false))
            }
        }
        // A text in another format than QR is an error too.
        assertEquals(LiveQrResult.CameraError, liveQrResultOf(Activity.RESULT_OK, "4006381333931", "EAN_13", false))
    }

    @Test
    fun empty_qr_text_is_cancelled_never_text_nor_camera_error() {
        // The camera did open, so never «No se ha podido abrir la cámara»; the code has no content to check, so no
        // verdict and never a text: «No se ha leído ningún código» (Task 21b review M-1).
        assertEquals(LiveQrResult.Cancelled, liveQrResultOf(Activity.RESULT_OK, "", "QR_CODE", false))
        // In another format, or without a format, it stays an error.
        assertEquals(LiveQrResult.CameraError, liveQrResultOf(Activity.RESULT_OK, "", "CODE_128", false))
        assertEquals(LiveQrResult.CameraError, liveQrResultOf(Activity.RESULT_OK, "", null, false))
    }

    @Test
    fun result_image_path_is_ignored() {
        // LiveQrResult has no field for an image: the only data class is Text, with only its payload.
        val fields =
            LiveQrResult.Text::class.java.declaredFields
                .map { it.name }
                .filterNot { it.startsWith("$") }
        assertEquals(listOf("payload"), fields)
        for (other in listOf(
            LiveQrResult.Cancelled,
            LiveQrResult.NoPermission,
            LiveQrResult.NoCamera,
            LiveQrResult.CameraError,
            LiveQrResult.TooLarge,
        )) {
            assertTrue(other.javaClass.declaredFields.all { it.name == "INSTANCE" || it.name.startsWith("$") })
        }
    }

    private data class Row(
        val code: Int,
        val text: String?,
        val format: String?,
        val missing: Boolean,
    )

    private fun ok(text: String) = liveQrResultOf(Activity.RESULT_OK, text, "QR_CODE", false)

    /** The table, written out once more. */
    private fun expected(
        code: Int,
        text: String?,
        format: String?,
        missing: Boolean,
    ): LiveQrResult =
        if (code == LIVE_QR_RESULT_NO_PERMISSION || missing) {
            LiveQrResult.NoPermission
        } else if (code == LIVE_QR_RESULT_NO_CAMERA) {
            LiveQrResult.NoCamera
        } else if (code == LIVE_QR_RESULT_CAMERA_ERROR) {
            LiveQrResult.CameraError
        } else if (code != Activity.RESULT_OK) {
            LiveQrResult.Cancelled
        } else if (text == null || format != "QR_CODE") {
            LiveQrResult.CameraError
        } else if (text.isEmpty()) {
            LiveQrResult.Cancelled
        } else if (text.toByteArray(Charsets.UTF_8).size > LIVE_QR_MAX_BYTES) {
            LiveQrResult.TooLarge
        } else {
            LiveQrResult.Text(text)
        }
}
