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
 * #EXTRA_STOP}, and goes. {@link #EXTRA_HALF} leaves it half way: {@code ask} only asks for the place, as a VPN that is
 * still connecting, and {@code connect} only connects ({@code OtherVpnEndToEndTest}, which gives it the consent). Test APK only.
 */
public final class OtherVpnActivity extends Activity {
    public static final String EXTRA_STOP = "e2e_stop";
    public static final String EXTRA_HALF = "e2e_half";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        boolean stop = getIntent().getBooleanExtra(EXTRA_STOP, false);
        String half = getIntent().getStringExtra(EXTRA_HALF);
        boolean asks = !stop && !"connect".equals(half);
        if (asks && VpnService.prepare(this) != null) {
            Log.i("EgtKorinE2E", "other-vpn has no consent");
        } else if (!"ask".equals(half)) {
            startService(new Intent(this, OtherVpnService.class).putExtra(EXTRA_STOP, stop));
        }
        finish();
    }
}
