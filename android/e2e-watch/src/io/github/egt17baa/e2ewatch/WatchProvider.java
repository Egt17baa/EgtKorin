// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.e2ewatch;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import java.util.ArrayList;

/**
 * Tells EgtKorin's test, which runs in EgtKorin's process, what {@link WatchAccessibilityService} reads: {@code read}
 * answers {@code connected}, {@code screen} (absent when it is not connected) and {@code events}; {@code forget} drops
 * what the events had brought.
 */
public final class WatchProvider extends ContentProvider {
    private static final String CALLER = "io.github.egt17baa.egtkorin";

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Bundle call(String method, String arg, Bundle extras) {
        String caller = getCallingPackage();
        if (!CALLER.equals(caller)) throw new SecurityException("e2e watch: caller " + caller + " not allowed");
        Bundle out = new Bundle();
        switch (method) {
            case "read":
                out.putBoolean("connected", WatchAccessibilityService.isConnected());
                ArrayList<String> screen = WatchAccessibilityService.screen();
                if (screen != null) out.putStringArrayList("screen", screen);
                out.putStringArrayList("events", WatchAccessibilityService.events());
                return out;
            case "forget":
                WatchAccessibilityService.forget();
                return out;
            default:
                throw new IllegalArgumentException("e2e watch: no method " + method);
        }
    }

    @Override
    public Cursor query(Uri uri, String[] columns, String where, String[] args, String order) {
        return null;
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String where, String[] args) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String where, String[] args) {
        return 0;
    }
}
