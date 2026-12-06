// SPDX-License-Identifier: Apache-2.0
import com.android.build.api.variant.ApplicationAndroidComponentsExtension
import java.util.Properties
import javax.inject.Inject

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.detekt)
    alias(libs.plugins.ktlint)
    alias(libs.plugins.licensee)
    alias(libs.plugins.ksp)
}

fun loadProperties(file: File): Properties = Properties().apply { file.takeIf { it.isFile }?.inputStream()?.use(::load) }

// Single source of truth for SDK/NDK versions (also used by scripts/setup-android-sdk.sh).
val sdkVersions = loadProperties(rootDir.resolve("sdk-versions.properties"))

fun sdkVersion(key: String): String = checkNotNull(sdkVersions.getProperty(key)) { "$key missing in sdk-versions.properties" }

val coreDir: File = rootDir.resolve("../core").canonicalFile

// ABIs of libkorin_jni.so. The same list drives cargo-ndk (buildRustLibs) and the APK's abiFilters, so the APK can
// never carry a lib/<abi>/ directory (e.g. x86 from a dependency's .so) without the engine.
val abis: List<String> =
    providers
        .gradleProperty("egtkorin.abis")
        .orElse("arm64-v8a,armeabi-v7a,x86_64")
        .get()
        .split(',')
        .map(String::trim)
        .filter(String::isNotEmpty)
        .also { check(it.isNotEmpty()) { "egtkorin.abis lists no ABI" } } // empty abiFilters would mean "all ABIs"

// Release version, from the tag in .github/workflows/release.yml (scripts/release_version.py); local builds
// get the defaults. versionCode = major*10000 + minor*100 + patch.
val appVersionName: String = providers.gradleProperty("egtkorin.versionName").orElse("0.0.0-dev").get()
val appVersionCode: Int =
    providers.gradleProperty("egtkorin.versionCode").orElse("1").get().let { raw ->
        val code = raw.toIntOrNull()
        check(code != null && code in 1..2_100_000_000) { "egtkorin.versionCode is not in 1..2100000000: $raw" }
        code
    }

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
        versionCode = appVersionCode
        versionName = appVersionName
        // Instrumented smoke test (src/androidTest): loads the real engine on an emulator in CI.
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk { abiFilters += abis }
    }

    buildTypes {
        release {
            // R8 with the keep rules the native library needs (proguard-rules.pro). Signing is done
            // outside Gradle, so the release APK is unsigned here.
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
        // Installable test build: the release build (same R8 and JNI keep rules, not debuggable) under its own
        // application id and name ("EgtKorin (prueba)", src/prueba/res), so it can never replace the published
        // app. Unsigned here like release; android.yml signs it (fixed test key on main, throwaway key elsewhere).
        create("prueba") {
            initWith(getByName("release"))
            applicationIdSuffix = ".prueba"
            matchingFallbacks += "release"
        }
    }

    buildFeatures {
        compose = true
    }

    testOptions {
        unitTests.isIncludeAndroidResources = true // Robolectric needs the merged resources and manifest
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
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.haze)
    implementation(libs.haze.blur)
    implementation(libs.androidx.room.runtime)
    ksp(libs.androidx.room.compiler) // build-time only: generates the DAO code, not packaged
    implementation(libs.androidx.datastore.preferences)
    implementation(libs.androidx.work.runtime)

    testImplementation(platform(libs.androidx.compose.bom))
    testImplementation(libs.androidx.compose.ui.test.junit4)
    testImplementation(libs.robolectric)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)

    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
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

val buildRustLibs =
    tasks.register<Exec>("buildRustLibs") {
        group = "build"
        description = "Builds libkorin_jni.so for the Android ABIs with cargo-ndk (core/.cargo/config.toml applies)."
        workingDir = coreDir
        inputs.files(rustSources).withPropertyName("rustSources").withPathSensitivity(PathSensitivity.RELATIVE)
        inputs.property("abis", abis.joinToString(","))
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
                abis.forEach { addAll(listOf("-t", it)) }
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

// Robolectric would download its android-all jars with its own resolver, outside Gradle's sha256
// verification. Resolve them through Gradle instead (covered by verification-metadata.xml) and run offline.
// Keep this list in step with the SDK levels used in @Config(sdk = ...) in the tests (26 and 35).
// One configuration per SDK level: both artifacts share group and name, so one configuration would keep only
// the newer version.
val robolectricSdks =
    mapOf(
        "Sdk26" to "org.robolectric:android-all-instrumented:8.0.0_r4-robolectric-r1-i7",
        "Sdk35" to "org.robolectric:android-all-instrumented:15-robolectric-14663667-2-i7",
    )
val robolectricRuntimes =
    robolectricSdks.map { (suffix, coordinates) ->
        configurations.create("robolectricRuntime$suffix") {
            isCanBeConsumed = false
            isTransitive = false
            dependencies.add(project.dependencies.create(coordinates))
        }
    }

val robolectricDepsDir: Provider<Directory> = layout.buildDirectory.dir("robolectric-deps")

val syncRobolectricRuntime =
    tasks.register<Sync>("syncRobolectricRuntime") {
        description = "Copies the verified Robolectric android-all jars where Robolectric looks for them offline."
        from(robolectricRuntimes)
        into(robolectricDepsDir)
    }

tasks.withType<Test>().configureEach {
    dependsOn(buildHostKorinJni, syncRobolectricRuntime)
    inputs.files(buildHostKorinJni).withPropertyName("hostKorinJni")
    inputs.dir(robolectricDepsDir).withPropertyName("robolectricDeps").withPathSensitivity(PathSensitivity.NONE)
    systemProperty("robolectric.offline", "true")
    systemProperty("robolectric.dependency.dir", robolectricDepsDir.get().asFile.path)
    systemProperty("korin.jni.libdir", hostLibDir.path)
    jvmArgs("-Djava.library.path=${hostLibDir.path}")
}

// --- Bundled lists snapshot ----------------------------------------------------------------------
// The APK ships a snapshot of the threat lists: the real `lists-current` release, verified by the korin
// CLI (signature against data/keys/lists.pub, then size and sha256 of every list) before it is packaged.
// There is no way to skip that verification. Offline builds point -PlistsSnapshotDir=<dir> at a local
// folder, which goes through the very same checks (fetch_snapshot.py --from).

val listsRepo = "Egt17baa/EgtKorin"
val listsPublicKey: File = rootDir.resolve("../data/keys/lists.pub").canonicalFile
val listsKeysDir: File = rootDir.resolve("../data/keys").canonicalFile
val listsSnapshotLock: File = rootDir.resolve("lists-snapshot.lock")
val fetchSnapshotScript: File = rootDir.resolve("../scripts/fetch_snapshot.py").canonicalFile
val korinCli: File = coreDir.resolve("target/release/korin")

abstract class FetchListsSnapshot : DefaultTask() {
    @get:Input
    abstract val repo: Property<String>

    /**
     * CRY-004: android/lists-snapshot.lock pins the manifest (SHA-256 and generated_at). It is also the
     * cache key: the task is up to date while the lock is unchanged, with no network request.
     */
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val lock: RegularFileProperty

    /** Local mode only: folder to verify and copy instead of downloading. */
    @get:InputDirectory
    @get:Optional
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val localDir: DirectoryProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val publicKey: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val script: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val korin: RegularFileProperty

    /** Assets root; the verified snapshot lands in its `lists/` folder. */
    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @get:Inject
    abstract val exec: ExecOperations

    @TaskAction
    fun fetch() {
        val root = outputDir.get().asFile

        // The assets root must only ever hold lists/: drop anything a crashed earlier run left beside it.
        fun removeStrays() = root.listFiles()?.filter { it.name != "lists" }?.forEach { it.deleteRecursively() }
        removeStrays()
        try {
            run()
        } finally {
            removeStrays()
        }
    }

    private fun run() {
        exec.exec {
            commandLine(
                buildList {
                    add("python3")
                    add(script.get().asFile.path)
                    addAll(listOf("--repo", repo.get()))
                    addAll(listOf("--public", publicKey.get().asFile.path))
                    addAll(listOf("--korin", korin.get().asFile.path))
                    addAll(listOf("--lock", lock.get().asFile.path))
                    addAll(
                        listOf(
                            "--out",
                            outputDir
                                .get()
                                .asFile
                                .resolve("lists")
                                .path,
                        ),
                    )
                    if (localDir.isPresent) addAll(listOf("--from", localDir.get().asFile.path))
                },
            )
        }
    }
}

/**
 * Generates `ListsKeys.kt` (`PUBLIC_KEYS_HEX`) from every `data/keys/*.pub`, sorted by file name, so the
 * keys the app trusts are never copied by hand and are compiled in as constants (CRY-005).
 */
abstract class GenerateListsKeys : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val publicKeys: ConfigurableFileCollection

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun generate() {
        val files = publicKeys.files.sortedBy { it.name }
        // 1 to 8 keys: the limit of nativeVerifyManifest (docs/formats.md, "Interfaz JNI").
        if (files.size !in 1..8) throw GradleException("data/keys must hold 1 to 8 *.pub files, found ${files.size}")
        val keys =
            files.map { file ->
                val hex = file.readText().trim()
                if (!Regex("[0-9a-f]{64}").matches(hex)) {
                    throw GradleException("${file.name} is not 64 lowercase hex characters")
                }
                hex
            }
        if (keys.toSet().size != keys.size) throw GradleException("data/keys holds the same key twice")
        val dir = outputDir.get().asFile
        dir.deleteRecursively()
        val pkg = dir.resolve("io/github/egt17baa/egtkorin/lists")
        pkg.mkdirs()
        pkg.resolve("ListsKeys.kt").writeText(
            buildString {
                append("// SPDX-License-Identifier: Apache-2.0\n")
                append("// Generated by the generateListsKeys task from data/keys/*.pub. Do not edit.\n")
                append("package io.github.egt17baa.egtkorin.lists\n\n")
                append("/** Ed25519 public keys (hex) that may sign the lists manifest: ")
                append(files.joinToString(", ") { it.name })
                append(". */\n")
                append("object ListsKeys {\n")
                append("    val PUBLIC_KEYS_HEX: List<String> =\n")
                append("        listOf(\n")
                keys.forEach { append("            \"").append(it).append("\",\n") }
                append("        )\n")
                append("}\n")
            },
        )
    }
}

val buildKorinCli =
    tasks.register<Exec>("buildKorinCli") {
        group = "build"
        description = "Builds the host korin CLI that verifies the bundled lists snapshot."
        workingDir = coreDir
        inputs.files(rustSources).withPropertyName("rustSources").withPathSensitivity(PathSensitivity.RELATIVE)
        outputs.file(korinCli)
        cleanCargoEnvironment()
        commandLine("cargo", "build", "-p", "korin-cli", "--release", "--locked")
    }

val localSnapshotDir: String? = providers.gradleProperty("listsSnapshotDir").orNull

val fetchListsSnapshot =
    tasks.register<FetchListsSnapshot>("fetchListsSnapshot") {
        group = "build"
        description = "Downloads (or, with -PlistsSnapshotDir, reads) the lists snapshot and verifies it."
        repo.set(listsRepo)
        lock.set(listsSnapshotLock)
        publicKey.set(listsPublicKey)
        script.set(fetchSnapshotScript)
        korin.set(layout.file(buildKorinCli.map { korinCli }))
        dependsOn(buildKorinCli)
        outputDir.set(layout.buildDirectory.dir("generated/assets/lists"))
        if (localSnapshotDir != null) {
            // A relative path is relative to the root project directory (android/), not the daemon's cwd.
            localDir.set(rootProject.file(localSnapshotDir))
        }
    }

val generateListsKeys =
    tasks.register<GenerateListsKeys>("generateListsKeys") {
        group = "build"
        description = "Generates ListsKeys.kt (the trusted list signing keys) from data/keys/*.pub."
        publicKeys.from(fileTree(listsKeysDir) { include("*.pub") })
        outputDir.set(layout.buildDirectory.dir("generated/source/listsKeys"))
    }

extensions.getByType<ApplicationAndroidComponentsExtension>().onVariants { variant ->
    // Generated source directories make every merge*Assets / merge*Resources / lint task depend on them.
    variant.sources.assets?.addGeneratedSourceDirectory(fetchListsSnapshot, FetchListsSnapshot::outputDir)
    variant.sources.kotlin?.addGeneratedSourceDirectory(generateListsKeys, GenerateListsKeys::outputDir)
}

// --- Static analysis and licences ----------------------------------------------------------------

detekt {
    buildUponDefaultConfig = true
    config.setFrom(rootDir.resolve("detekt.yml"))
    source.setFrom("src/main/kotlin", "src/test/kotlin", "src/androidTest/kotlin")
}

ktlint {
    // Room's KSP output (build/generated/ksp) is not our code.
    filter { exclude { it.file.path.contains("${File.separator}build${File.separator}generated${File.separator}") } }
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
