// SPDX-License-Identifier: Apache-2.0
// Optional mirror of Maven Central for networks where Central answers 429 (rate limit): set the
// environment variable EGTKORIN_MAVEN_MIRROR=<url>. Leave it unset in CI and for F-Droid.
pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        System.getenv("EGTKORIN_MAVEN_MIRROR")?.let { mirrorUrl ->
            maven {
                setUrl(mirrorUrl)
                content { excludeGroupByRegex("(com\\.android|com\\.google|androidx)(\\..*)?") }
            }
        }
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        System.getenv("EGTKORIN_MAVEN_MIRROR")?.let { mirrorUrl ->
            maven {
                setUrl(mirrorUrl)
                content { excludeGroupByRegex("(com\\.android|com\\.google|androidx)(\\..*)?") }
            }
        }
        mavenCentral()
    }
}

rootProject.name = "egtkorin"
include(":app")
