// SPDX-License-Identifier: Apache-2.0
// Test-only Java stand-in for the app's Kotlin `object KorinNative`: same
// package, class name and native method signatures (Kotlin `ByteArray` is
// `byte[]`, `Long` is `long`), so the JVM resolves the real exported
// `Java_io_github_egt17baa_egtkorin_core_KorinNative_*` symbols.
//
// A Kotlin `object` compiles to a final class with a static `INSTANCE`, and
// its `external fun`s (without @JvmStatic) are *instance* methods: the native
// side receives the singleton as `this` (jobject), not a jclass. This
// stand-in mirrors exactly that shape.
package io.github.egt17baa.egtkorin.core;

public final class KorinNative {
    public static final KorinNative INSTANCE = new KorinNative();

    static {
        System.loadLibrary("korin_jni");
    }

    private KorinNative() {}

    public native String nativeVersion();

    public native String nativeVerifyManifest(String publicHex, byte[] sig, byte[] manifest);

    public native void nativeCheckListFile(String sha256Hex, long size, byte[] bytes);

    // Exported only with the `jvm-test` feature.
    public native void nativeForcePanic();
}
