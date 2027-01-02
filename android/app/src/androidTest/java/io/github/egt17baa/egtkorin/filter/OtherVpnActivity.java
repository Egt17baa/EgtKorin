// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.util.Log;

/**
 * «Another app» that connects its own VPN ({@link OtherVpnService}) when it is opened, or disconnects it with {@link
 * #EXTRA_STOP}, and goes ({@code OtherVpnEndToEndTest}, which gives it the consent). Test APK only.
 */
public final class OtherVpnActivity extends Activity {
    public static final String EXTRA_STOP = "e2e_stop";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        boolean stop = getIntent().getBooleanExtra(EXTRA_STOP, false);
        if (!stop && VpnService.prepare(this) != null) {
            Log.i("EgtKorinE2E", "other-vpn has no consent");
        } else {
            startService(new Intent(this, OtherVpnService.class).putExtra(EXTRA_STOP, stop));
        }
        finish();
    }
}
