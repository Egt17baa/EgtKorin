// SPDX-License-Identifier: Apache-2.0
// Test-only Java stand-in for the app's Kotlin `KorinException`.
package io.github.egt17baa.egtkorin.core;

public class KorinException extends RuntimeException {
    public KorinException(String message) {
        super(message);
    }
}
