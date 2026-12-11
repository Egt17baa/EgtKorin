// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.

// Build tooling only, never in the APK: raises vulnerable modules that AGP 9.5.3 (and licensee, for plexus-utils)
// put on the plugin classpath to fixed versions. Delete this whole block when AGP is 9.6.0 or later. Advisory IDs as
// reported by OSV on 2026-12-08. The lint tool's own classpath gets the same treatment in app/build.gradle.kts.
buildscript {
    dependencies {
        constraints {
            classpath("org.bouncycastle:bcprov-jdk18on:1.86") {
                because("GHSA-9pwp-9qqc-pr26, GHSA-qp49-qgx5-5m26; 1.86 is what AGP 9.6.0-alpha08 uses")
            }
            classpath("org.bouncycastle:bcpkix-jdk18on:1.86") {
                because("GHSA-wg6q-6289-32hp; 1.86 is what AGP 9.6.0-alpha08 uses")
            }
            classpath("org.bouncycastle:bcutil-jdk18on:1.86") {
                because("Must match bcprov-jdk18on and bcpkix-jdk18on")
            }
            classpath("com.google.guava:guava:33.7.2-jre") {
                because("GHSA-xxph-c9ww-hj94; 33.7.2-jre is what AGP 9.6.0-alpha08 uses")
            }
            classpath("org.bitbucket.b_c:jose4j:0.9.7") {
                because("GHSA-3677-xxcr-wjqv (via bundletool)")
            }
            classpath("org.jdom:jdom2:2.0.6.1") {
                because("GHSA-2363-cqg2-863c (via jetifier-processor)")
            }
            classpath("org.codehaus.plexus:plexus-utils:3.6.1") {
                because("GHSA-6fmv-xxpf-w3cw (via licensee's maven-model-builder)")
            }
            classpath("org.apache.commons:commons-lang3:3.18.0") {
                because("GHSA-j288-q9x7-2f5v (via commons-compress)")
            }
        }
    }
}

plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.detekt) apply false
    alias(libs.plugins.ktlint) apply false
    alias(libs.plugins.licensee) apply false
    alias(libs.plugins.ksp) apply false
}
