# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# The native library (libkorin_jni.so) looks these up by name via JNI; R8 must not rename or remove them.

# korin-jni throws this exception with FindClass + the (String code, String message) constructor.
-keep class io.github.egt17baa.egtkorin.core.KorinException {
    <init>(java.lang.String, java.lang.String);
}

# KorinNative: JNI resolves Java_io_github_egt17baa_egtkorin_core_KorinNative_* by class and method name.
-keep class io.github.egt17baa.egtkorin.core.KorinNative {
    native <methods>;
}
-keepclasseswithmembernames class * {
    native <methods>;
}
