// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.scan.zxing

import android.app.Activity
import android.content.Intent
import android.os.BadParcelableException
import com.google.zxing.client.android.Intents
import io.github.egt17baa.egtkorin.scan.LIVE_QR_RESULT_CAMERA_ERROR
import io.github.egt17baa.egtkorin.scan.LIVE_QR_RESULT_NO_CAMERA
import io.github.egt17baa.egtkorin.scan.LIVE_QR_RESULT_NO_PERMISSION
import io.github.egt17baa.egtkorin.scan.LiveQrResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** The launch and the result of the live scan (Plan 5c Task 21b, design A of decisions-7 §92.2). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ZxingLiveQrScanTest {
    private val contract = ZxingLiveQrScan().contract

    @Test
    fun launch_intent_is_explicit_with_no_extras() {
        val intent = contract.createIntent(ScanTesting.app, Unit)

        assertEquals(ScanCaptureActivity::class.java.name, intent.component?.className)
        assertEquals(ScanTesting.app.packageName, intent.component?.packageName)
        assertNull(intent.extras)
        assertNull(intent.action)
        assertNull(intent.data)
        assertEquals(0, intent.flags)
    }

    @Test
    fun result_codes_parse_through_the_projects_own_table() {
        assertEquals(LiveQrResult.CameraError, contract.parseResult(Activity.RESULT_OK, null))
        assertEquals(LiveQrResult.Cancelled, contract.parseResult(Activity.RESULT_CANCELED, null))
        assertEquals(LiveQrResult.NoPermission, contract.parseResult(LIVE_QR_RESULT_NO_PERMISSION, null))
        assertEquals(LiveQrResult.NoCamera, contract.parseResult(LIVE_QR_RESULT_NO_CAMERA, null))
        assertEquals(LiveQrResult.CameraError, contract.parseResult(LIVE_QR_RESULT_CAMERA_ERROR, null))
        val read = contract.parseResult(Activity.RESULT_OK, text("https://ejemplo.es/"))
        assertEquals(LiveQrResult.Text("https://ejemplo.es/"), read)
        // The library's own missing-permission result (never produced here, read anyway).
        val missing = Intent().putExtra(Intents.Scan.MISSING_CAMERA_PERMISSION, true)
        assertEquals(LiveQrResult.NoPermission, contract.parseResult(Activity.RESULT_CANCELED, missing))
        // Extras of the wrong type, or a bundle that does not unparcel: an error, never a crash or a text.
        val wrongType = Intent().putExtra(Intents.Scan.RESULT, 42).putExtra(Intents.Scan.RESULT_FORMAT, "QR_CODE")
        assertEquals(LiveQrResult.CameraError, contract.parseResult(Activity.RESULT_OK, wrongType))
        assertEquals(LiveQrResult.CameraError, contract.parseResult(Activity.RESULT_OK, brokenBundle()))
    }

    @Test
    fun result_image_path_is_ignored() {
        val plain = text("https://ejemplo.es/")
        val withImage = text("https://ejemplo.es/").putExtra(Intents.Scan.RESULT_BARCODE_IMAGE_PATH, "/data/x.jpg")
        val expected = contract.parseResult(Activity.RESULT_OK, plain)
        assertEquals(expected, contract.parseResult(Activity.RESULT_OK, withImage))
        val onlyImage = Intent().putExtra(Intents.Scan.RESULT_BARCODE_IMAGE_PATH, "/data/x.jpg")
        assertEquals(LiveQrResult.CameraError, contract.parseResult(Activity.RESULT_OK, onlyImage))
    }

    private fun text(payload: String): Intent =
        Intent().putExtra(Intents.Scan.RESULT, payload).putExtra(Intents.Scan.RESULT_FORMAT, "QR_CODE")

    /** An intent whose extras cannot be read back, as a bundle that does not unparcel behaves. */
    private fun brokenBundle(): Intent =
        object : Intent() {
            override fun getStringExtra(name: String?): String = throw BadParcelableException("made up")
        }
}
