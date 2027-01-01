// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.e2ewatch;

import android.accessibilityservice.AccessibilityService;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Can be switched on. It is not a tool for accessibility, and reads all that Android gives to one that is not: the
 * words that the events bring, kept as they come, and those of the windows on the screen, when {@link WatchProvider}
 * asks. It only keeps them, in memory, for the test.
 */
public final class WatchAccessibilityService extends AccessibilityService {
    private static final int MAX_NODES = 5_000;
    private static final Set<String> EVENTS = Collections.synchronizedSet(new LinkedHashSet<>());
    private static volatile WatchAccessibilityService connected;

    @Override
    protected void onServiceConnected() {
        connected = this;
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        for (CharSequence text : event.getText()) keep(EVENTS, event.getPackageName(), text);
        keep(EVENTS, event.getPackageName(), event.getContentDescription());
        AccessibilityNodeInfo source = event.getSource();
        if (source != null) keepNode(EVENTS, source);
    }

    @Override
    public void onInterrupt() {}

    @Override
    public void onDestroy() {
        if (connected == this) connected = null;
        super.onDestroy();
    }

    static boolean isConnected() {
        return connected != null;
    }

    /** What the events have brought since {@link #forget}: each, the package and the words, with a tab between. */
    static ArrayList<String> events() {
        synchronized (EVENTS) {
            return new ArrayList<>(EVENTS);
        }
    }

    static void forget() {
        EVENTS.clear();
    }

    /** The words of every window now, as {@link #events} gives them; null when Android has not connected it. */
    static ArrayList<String> screen() {
        WatchAccessibilityService service = connected;
        if (service == null) return null;
        Set<String> seen = new LinkedHashSet<>();
        ArrayDeque<AccessibilityNodeInfo> left = new ArrayDeque<>();
        AccessibilityNodeInfo active = service.getRootInActiveWindow();
        if (active != null) left.add(active);
        List<AccessibilityWindowInfo> windows = service.getWindows();
        for (AccessibilityWindowInfo window : windows) {
            AccessibilityNodeInfo root = window.getRoot();
            if (root != null) left.add(root);
        }
        for (int walked = 0; !left.isEmpty() && walked < MAX_NODES; walked++) {
            AccessibilityNodeInfo node = left.remove();
            keepNode(seen, node);
            for (int i = 0; i < node.getChildCount(); i++) {
                AccessibilityNodeInfo child = node.getChild(i);
                if (child != null) left.add(child);
            }
        }
        return new ArrayList<>(seen);
    }

    private static void keepNode(Set<String> into, AccessibilityNodeInfo node) {
        keep(into, node.getPackageName(), node.getText());
        keep(into, node.getPackageName(), node.getContentDescription());
    }

    private static void keep(Set<String> into, CharSequence of, CharSequence text) {
        if (text != null && text.length() > 0) into.add(of + "\t" + text);
    }
}
