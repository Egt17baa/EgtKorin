// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter;

import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import java.io.IOException;

/**
 * The VPN of «another app» ({@link OtherVpnActivity}): it takes only addresses that nobody uses, so the phone keeps its
 * network. It logs {@code other-vpn up}, {@code refused}, {@code revoked} or {@code down}. Test APK only.
 */
public final class OtherVpnService extends VpnService {
    private ParcelFileDescriptor tunnel;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || intent.getBooleanExtra(OtherVpnActivity.EXTRA_STOP, false)) {
            end("down");
        } else if (tunnel == null) {
            tunnel = new Builder()
                    .setSession("e2e other VPN")
                    .addAddress("10.111.0.2", 32)
                    .addRoute("10.111.0.0", 24)
                    .establish();
            log(tunnel == null ? "refused" : "up");
        }
        return START_NOT_STICKY;
    }

    @Override
    public void onRevoke() {
        end("revoked");
    }

    private void end(String why) {
        if (tunnel != null) {
            try {
                tunnel.close();
            } catch (IOException e) {
                log("not closed");
            }
            tunnel = null;
        }
        log(why);
        stopSelf();
    }

    private static void log(String state) {
        Log.i("EgtKorinE2E", "other-vpn " + state);
    }
}
