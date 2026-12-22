// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check;

import android.app.Activity;
import android.content.Intent;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.util.Log;

/**
 * «Another app» that opens the first camera and never lets it go by itself, not even in the back (Plan 5c Task 24,
 * {@code camera_held_by_another_app_falls_back_to_picker}). It logs {@code camera-holder <state>}: {@code opened},
 * {@code disconnected} (Android gave the camera to the app on top), {@code error-<n>} or {@code refused}. Started again
 * with {@link #EXTRA_FINISH} it ends and gives the camera back. Test APK only.
 */
public final class CameraHolderActivity extends Activity {
    private static final String TAG = "EgtKorinE2E";
    public static final String EXTRA_FINISH = "e2e_finish";
    private CameraDevice camera;

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (getIntent().getBooleanExtra(EXTRA_FINISH, false)) {
            finish();
        } else if (camera == null) {
            open();
        }
    }

    private void open() {
        CameraManager manager = getSystemService(CameraManager.class);
        try {
            manager.openCamera(manager.getCameraIdList()[0], new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice device) {
                    if (isFinishing()) {
                        device.close();
                        return;
                    }
                    camera = device;
                    Log.i(TAG, "camera-holder opened");
                }

                @Override
                public void onDisconnected(CameraDevice device) {
                    Log.i(TAG, "camera-holder disconnected");
                    device.close();
                }

                @Override
                public void onError(CameraDevice device, int error) {
                    Log.i(TAG, "camera-holder error-" + error);
                    device.close();
                }
            }, null);
        } catch (CameraAccessException | SecurityException | ArrayIndexOutOfBoundsException e) {
            Log.i(TAG, "camera-holder refused " + e.getClass().getSimpleName());
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (camera != null) {
            camera.close();
            camera = null;
        }
    }
}
