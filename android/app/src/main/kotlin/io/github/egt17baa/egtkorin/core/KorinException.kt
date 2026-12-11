// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.core

/**
 * What kind of failure a [KorinException] is: the stable code the engine sends with it (docs/formats.md, «Errores»).
 * Callers decide by the kind, never by the message text.
 */
enum class KorinErrorKind(
    /** The code korin-jni passes to the native constructor. */
    val code: String,
) {
    /** A file could not be opened or read (storage: worth another try). */
    IO("io"),

    /** A size, hash, format, signature or JSON that does not match. */
    CONTENT("content"),

    /** Over a limit: too many items, too large, a count or budget out of range. */
    LIMIT("limit"),

    /** A memory reservation failed in the engine. */
    MEMORY("memory"),

    /** A bad argument from the app: null, a relative path, a hash of the wrong length, an unknown kind or handle. */
    ARGUMENT("argument"),

    /** A panic, a JNI failure, or a code this app does not know. */
    INTERNAL("internal"),
    ;

    /**
     * The engine judged the input itself: its content or format ([CONTENT]) or a limit of it ([LIMIT]). Any other
     * kind (storage, memory, a bad argument, a panic, an unknown code) says nothing about the input: a caller never
     * drops or distrusts data for it (Task 26 fix round 1).
     */
    val judgesInput: Boolean get() = this == CONTENT || this == LIMIT

    companion object {
        /** The kind of [code]; an unknown code (a newer engine, say) is [INTERNAL]. */
        fun ofCode(code: String): KorinErrorKind = entries.firstOrNull { it.code == code } ?: INTERNAL
    }
}

/**
 * Thrown by the native engine (korin-jni) for every failure, with its [kind]. The native code builds it by name with
 * the `(String code, String message)` constructor, so both are kept by R8 (see `proguard-rules.pro`). The
 * message-only form (`KorinException(message)`, for doubles and older callers) is [KorinErrorKind.INTERNAL].
 */
class KorinException(
    message: String,
    val kind: KorinErrorKind = KorinErrorKind.INTERNAL,
) : RuntimeException(message) {
    /** The native side's constructor, JNI signature `(Ljava/lang/String;Ljava/lang/String;)V`. */
    constructor(code: String, message: String) : this(message, KorinErrorKind.ofCode(code))
}
