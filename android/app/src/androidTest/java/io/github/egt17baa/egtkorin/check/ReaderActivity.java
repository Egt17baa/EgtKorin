// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check;

import android.app.Activity;
import android.os.Bundle;
import android.view.Gravity;
import android.widget.TextView;

/**
 * «Another app» that takes a selected text ({@code PROCESS_TEXT}) and opens over the screen it came from without hiding
 * it: its window is see-through, with one word at the bottom. It does not read the text. Test APK only; in Java for the
 * reason {@code TestDocumentsProvider} gives (its process has no Kotlin library).
 */
public final class ReaderActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        TextView word = new TextView(this);
        word.setText("Lector");
        word.setGravity(Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        setContentView(word);
    }
}
