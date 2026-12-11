// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
// Test-only Java stand-in for the app's Kotlin `KorinException`: the native side builds it with the
// `(String code, String message)` constructor; an unknown code is `internal`, like the app's.
package io.github.egt17baa.egtkorin.core;

public class KorinException extends RuntimeException {
    private static final java.util.Set<String> CODES =
            java.util.Set.of("io", "content", "limit", "memory", "argument", "internal");

    public final String kind;

    public KorinException(String message) {
        super(message);
        this.kind = "internal";
    }

    public KorinException(String code, String message) {
        super(message);
        this.kind = CODES.contains(code) ? code : "internal";
    }
}
