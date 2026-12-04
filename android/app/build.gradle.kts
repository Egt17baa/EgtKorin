// SPDX-License-Identifier: Apache-2.0
import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.detekt)
    alias(libs.plugins.ktlint)
    alias(libs.plugins.licensee)
}

fun loadProperties(file: File): Properties = Properties().apply { file.takeIf { it.isFile }?.inputStream()?.use(::load) }

// Single source of truth for SDK/NDK versions (also used by scripts/setup-android-sdk.sh).
val sdkVersions = loadProperties(rootDir.resolve("sdk-versions.properties"))

fun sdkVersion(key: String): String = checkNotNull(sdkVersions.getProperty(key)) { "$key missing in sdk-versions.properties" }

val coreDir: File = rootDir.resolve("../core").canonicalFile
val generatedJniLibs: Provider<Directory> = layout.buildDirectory.dir("generated/jniLibs")

android {
    namespace = "io.github.egt17baa.egtkorin"
    compileSdk { version = release(sdkVersion("compileSdk").toInt()) { minorApiLevel = sdkVersion("compileSdkMinor").toInt() } }
    buildToolsVersion = sdkVersion("buildTools")
    ndkVersion = sdkVersion("ndk")

    defaultConfig {
        applicationId = "io.github.egt17baa.egtkorin"
        minSdk = sdkVersion("minSdk").toInt()
        targetSdk = sdkVersion("targetSdk").toInt()
        versionCode = 1
        versionName = "0.1.0"
    }

    buildTypes {
        release {
            // R8 with the keep rules the native library needs (proguard-rules.pro). Signing is done
            // outside Gradle, so the release APK is unsigned here.
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    buildFeatures {
        compose = true
    }

    // F-Droid rejects the signed dependency-metadata blob AGP adds by default.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    sourceSets
        .getByName("main")
        .jniLibs.directories
        .add(generatedJniLibs.get().asFile.path)
}

kotlin {
    jvmToolchain(21)
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.activity.compose)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
}

// --- Native engine -------------------------------------------------------------------------------

val rustSources =
    fileTree(coreDir) {
        include("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/config.toml")
        include("crates/**/*.rs", "crates/**/Cargo.toml")
        exclude("**/target/**")
    }

fun Exec.cleanCargoEnvironment() {
    // RUSTFLAGS would replace core/.cargo/config.toml and drop the 16 KB page-size link flags.
    environment.remove("RUSTFLAGS")
    environment.remove("CARGO_ENCODED_RUSTFLAGS")
}

val abis = providers.gradleProperty("egtkorin.abis").orElse("arm64-v8a,armeabi-v7a,x86_64")

val buildRustLibs =
    tasks.register<Exec>("buildRustLibs") {
        group = "build"
        description = "Builds libkorin_jni.so for the Android ABIs with cargo-ndk (core/.cargo/config.toml applies)."
        workingDir = coreDir
        inputs.files(rustSources).withPropertyName("rustSources").withPathSensitivity(PathSensitivity.RELATIVE)
        inputs.property("abis", abis)
        inputs.property("ndk", sdkVersion("ndk"))
        inputs.property("minSdk", sdkVersion("minSdk"))
        outputs.dir(generatedJniLibs)
        cleanCargoEnvironment()
        // cargo-ndk finds the NDK through ANDROID_NDK_HOME; derive it from the SDK when not exported.
        if (System.getenv("ANDROID_NDK_HOME").isNullOrEmpty()) {
            val sdkDir =
                loadProperties(rootDir.resolve("local.properties")).getProperty("sdk.dir")
                    ?: System.getenv("ANDROID_HOME")
            if (sdkDir != null) environment("ANDROID_NDK_HOME", "$sdkDir/ndk/${sdkVersion("ndk")}")
        }
        val outDir = generatedJniLibs.get().asFile
        doFirst { delete(outDir) }
        commandLine(
            buildList {
                add("cargo")
                add("ndk")
                abis
                    .get()
                    .split(',')
                    .map(String::trim)
                    .filter(String::isNotEmpty)
                    .forEach { addAll(listOf("-t", it)) }
                addAll(listOf("--platform", sdkVersion("minSdk"), "-o", outDir.path))
                addAll(listOf("build", "--locked", "--release", "-p", "korin-jni"))
            },
        )
    }

tasks.matching { it.name == "preBuild" }.configureEach { dependsOn(buildRustLibs) }

// Host build of the same crate, loaded by the JVM unit test KorinNativeHostTest.
val hostLibDir: File = coreDir.resolve("target/release")

val buildHostKorinJni =
    tasks.register<Exec>("buildHostKorinJni") {
        group = "build"
        description = "Builds the host libkorin_jni.so used by the JVM unit tests."
        workingDir = coreDir
        inputs.files(rustSources).withPropertyName("rustSources").withPathSensitivity(PathSensitivity.RELATIVE)
        outputs.file(hostLibDir.resolve("libkorin_jni.so"))
        cleanCargoEnvironment()
        commandLine("cargo", "build", "-p", "korin-jni", "--release", "--locked")
    }

tasks.withType<Test>().configureEach {
    dependsOn(buildHostKorinJni)
    inputs.files(buildHostKorinJni).withPropertyName("hostKorinJni")
    systemProperty("korin.jni.libdir", hostLibDir.path)
    jvmArgs("-Djava.library.path=${hostLibDir.path}")
}

// --- Static analysis and licences ----------------------------------------------------------------

detekt {
    buildUponDefaultConfig = true
    config.setFrom(rootDir.resolve("detekt.yml"))
    source.setFrom("src/main/kotlin", "src/test/kotlin")
}

licensee {
    unusedAction(app.cash.licensee.UnusedAction.IGNORE) // the permissive list is the policy, not a use list
    // Spec section 5: direct dependencies Apache-2.0 or MIT only; indirect ones also these permissive licences.
    allow("Apache-2.0")
    allow("MIT")
    allow("BSD-2-Clause")
    allow("BSD-3-Clause")
    allow("ISC")
    allow("Zlib")
    allow("0BSD")
    allow("Unicode-3.0")
}
