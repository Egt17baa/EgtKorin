// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//
// Derived from the structure of com.journeyapps.barcodescanner.CaptureActivity of ZXing Android Embedded 4.3.0
// (Copyright (C) 2008 ZXing authors and JourneyApps; Apache License 2.0, see NOTICE): an Activity that inflates the
// library's capture layout and forwards its lifecycle to a CaptureManager. What changes: the window is FLAG_SECURE
// before anything is drawn; the activity reads nothing from the intent that started it and builds its own options
// (QR codes only, normal and inverted, no beep, no image, no time limit, orientation locked, the project's own status
// line); it never asks for the camera permission and creates no library object without the permission and a camera;
// and its manager (ScanCaptureManager) returns only the text and the format name and shows no library dialog.
package io.github.egt17baa.egtkorin.scan.zxing

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraManager
import android.os.Bundle
import android.view.KeyEvent
import android.view.WindowManager
import androidx.annotation.VisibleForTesting
import com.google.zxing.BarcodeFormat
import com.google.zxing.client.android.Intents
import com.journeyapps.barcodescanner.DecoratedBarcodeView
import com.journeyapps.barcodescanner.DefaultDecoderFactory
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.scan.LIVE_QR_RESULT_CAMERA_ERROR
import io.github.egt17baa.egtkorin.scan.LIVE_QR_RESULT_NO_CAMERA
import io.github.egt17baa.egtkorin.scan.LIVE_QR_RESULT_NO_PERMISSION
import com.google.zxing.client.android.R as ZxingR

/**
 * The live camera QR capture, the only activity of the `:scan` process (Plan 5c Task 21b, design A of decisions-7
 * §92.2). Not exported; started only by [ZxingLiveQrScan]. The camera is opened in `onResume` and released in
 * `onPause` by the library's manager.
 */
class ScanCaptureActivity : Activity() {
    @VisibleForTesting
    internal var captureView: DecoratedBarcodeView? = null
        private set

    @VisibleForTesting
    internal var captureManager: ScanCaptureManager? = null
        private set

    override fun onCreate(savedInstanceState: Bundle?) {
        // Before the first frame: no screenshot, no screen recording, no recents thumbnail of what the camera sees.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
        val refusal = refusal()
        if (refusal != null) {
            setResult(refusal)
            finish()
            return
        }
        setContentView(ZxingR.layout.zxing_capture)
        val view = findViewById<DecoratedBarcodeView>(ZxingR.id.zxing_barcode_scanner)
        view.filterTouchesWhenObscured = true
        view.decoderFactory = DefaultDecoderFactory(listOf(BarcodeFormat.QR_CODE), null, null, Intents.Scan.MIXED_SCAN)
        // The only line on the capture screen, in every language: the project's text, never the library's.
        view.setStatusText(getString(R.string.check_qr_scan_prompt))
        val manager = ScanCaptureManager(this, view)
        manager.initializeFromIntent(captureOptions(), savedInstanceState)
        manager.decode()
        captureView = view
        captureManager = manager
    }

    /** Why the capture cannot start, as its result code; null when it can. Never asks for the permission. */
    private fun refusal(): Int? =
        when {
            checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED -> {
                RESULT_NO_PERMISSION
            }

            else -> {
                cameraRefusal()
            }
        }

    private fun cameraRefusal(): Int? =
        try {
            if (getSystemService(CameraManager::class.java)?.cameraIdList.isNullOrEmpty()) RESULT_NO_CAMERA else null
        } catch (_: CameraAccessException) {
            RESULT_CAMERA_ERROR
        }

    override fun onResume() {
        super.onResume()
        captureManager?.onResume()
    }

    override fun onPause() {
        super.onPause()
        captureManager?.onPause()
    }

    override fun onDestroy() {
        super.onDestroy()
        captureManager?.onDestroy()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        captureManager?.onSaveInstanceState(outState)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        captureManager?.onRequestPermissionsResult(requestCode, permissions, grantResults)
    }

    override fun onKeyDown(
        keyCode: Int,
        event: KeyEvent?,
    ): Boolean = captureView?.onKeyDown(keyCode, event) == true || super.onKeyDown(keyCode, event)

    companion object {
        const val RESULT_NO_PERMISSION = LIVE_QR_RESULT_NO_PERMISSION
        const val RESULT_NO_CAMERA = LIVE_QR_RESULT_NO_CAMERA
        const val RESULT_CAMERA_ERROR = LIVE_QR_RESULT_CAMERA_ERROR

        /**
         * The manager's options, built here and never from the starting intent. No `SCAN` action, so the library does
         * not set the view's formats, prompt, camera or torch from it (the view is set above); no time limit and no
         * image are ever put; the missing-permission dialog is off (the permission is checked before, never asked).
         */
        private fun captureOptions(): Intent =
            Intent()
                .putExtra(Intents.Scan.ORIENTATION_LOCKED, true)
                .putExtra(Intents.Scan.BEEP_ENABLED, false)
                .putExtra(Intents.Scan.BARCODE_IMAGE_ENABLED, false)
                .putExtra(Intents.Scan.SHOW_MISSING_CAMERA_PERMISSION_DIALOG, false)
    }
}
