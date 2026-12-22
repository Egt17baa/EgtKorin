// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.widget.EditText;

/**
 * «Another app» with a text field (Plan 5c Task 24): it shows {@link #EXTRA_TEXT} in black on white and, with
 * {@link #EXTRA_SHARE_TO}, shares it to that component, in its own task, as a browser does. Without it, the test selects
 * the text and uses the system's own selection action («Comprobar con EgtKorin»). Test APK only; in Java for the reason
 * {@code TestDocumentsProvider} gives (its process has no Kotlin library).
 */
public final class ForeignAppActivity extends Activity {
    public static final String EXTRA_TEXT = "e2e_text";
    public static final String EXTRA_SHARE_TO = "e2e_share_to";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        EditText field = new EditText(this);
        // Without a view id TextView offers no PROCESS_TEXT action (canProcessText()), in its menu or in its node.
        field.setId(android.R.id.edit);
        field.setText(getIntent().getStringExtra(EXTRA_TEXT));
        // As small as the app's own texts: the control of the recents thumbnails must be no easier to see than they are.
        field.setTextSize(14);
        field.setPadding(48, 240, 48, 48);
        setContentView(field);
        String target = getIntent().getStringExtra(EXTRA_SHARE_TO);
        if (state == null && target != null) {
            Intent share = new Intent(Intent.ACTION_SEND)
                .setType("text/plain")
                .setComponent(android.content.ComponentName.unflattenFromString(target))
                .putExtra(Intent.EXTRA_TEXT, getIntent().getStringExtra(EXTRA_TEXT));
            startActivity(share);
        }
    }
}
