// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.e2ewatch;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Android asks an SMS app for it; does nothing. */
public final class WatchMmsReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {}
}
