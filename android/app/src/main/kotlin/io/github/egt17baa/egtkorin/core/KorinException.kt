// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.core

/**
 * Thrown by the native engine (korin-jni) for every failure. The native code builds it by name with
 * the `(String)` constructor, so both are kept by R8 (see `proguard-rules.pro`).
 */
class KorinException(
    message: String,
) : RuntimeException(message)
