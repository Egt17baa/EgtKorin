// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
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
// CI only: the debug build made not debuggable, so that CheckJNI is off as in what
// ships, for the real-time matrix's non-UTF-8 name probe. Never set for a build that is published.
val e2eNotDebuggable: Boolean = providers.gradleProperty("egtkorin.e2eNotDebuggable").isPresent
val appVersionName: String = providers.gradleProperty("egtkorin.versionName").orElse("0.0.0-dev").get()
val appVersionCode: Int =
    providers.gradleProperty("egtkorin.versionCode").orElse("1").get().let { raw ->
        val code = raw.toIntOrNull()
        check(code != null && code in 1..2_100_000_000) { "egtkorin.versionCode is not in 1..2100000000: $raw" }
        code
    }

val generatedJniLibs: Provider<Directory> = layout.buildDirectory.dir("generated/jniLibs")

// The debug build (the APK of the instrumented tests) gets its own libkorin_jni.so with the `heap-stats`
// feature (the engine's Rust heap counted, for FilterSoakTest) and the analyzer's crash and hang hooks (Plan 5b, for
// the end-to-end tests of the isolated process); release and prueba never carry either (core.yml and android.yml
// check it).
val generatedJniLibsHeapStats: Provider<Directory> = layout.buildDirectory.dir("generated/jniLibsHeapStats")

/** The public keys of the lists: what the app accepts ([listsPublicKeysHex]) and what the build accepts are the same. */
val listsPublicKeyFiles: List<File> =
    rootDir
        .resolve("../data/keys")
        .canonicalFile
        .listFiles { f -> f.isFile && f.name.endsWith(".pub") }
        .orEmpty()
        .sortedBy { it.name }

/**
 * The Ed25519 keys that may sign the lists manifest: every `.pub` file in `data/keys`, sorted by file name, 1 to 8 (the
 * limit of nativeVerifyManifest), 64 lowercase hex characters each, no duplicates. They reach the app as the
 * BuildConfig constant read by `ListsKeys`, so they are never copied by hand (CRY-005).
 */
val listsPublicKeysHex: List<String> =
    listsPublicKeyFiles
        .map { file ->
            val hex = file.readText().trim()
            check(Regex("[0-9a-f]{64}").matches(hex)) { "data/keys/${file.name} is not 64 lowercase hex characters" }
            hex
        }.also { keys ->
            check(keys.size in 1..8) { "data/keys must hold 1 to 8 *.pub files, found ${keys.size}" }
            check(keys.toSet().size == keys.size) { "data/keys holds the same key twice" }
        }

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
        buildConfigField("String", "LISTS_PUBLIC_KEYS_HEX", "\"${listsPublicKeysHex.joinToString(",")}\"")
    }

    buildTypes {
        debug {
            if (e2eNotDebuggable) isDebuggable = false
        }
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
        buildConfig = true // LISTS_PUBLIC_KEYS_HEX (ListsKeys.kt) and VERSION_NAME (licences screen: source link)
        aidl = true // IFileAnalyzer, the isolated analyzer's interface (Plan 5b)
    }

    testOptions {
        unitTests.isIncludeAndroidResources = true // Robolectric needs the merged resources and manifest
    }

    // Android 14 (API 34) is the lowest supported version (minSdk): a version check that is always true or always
    // false there is an error, so no branch for an older version can come back.
    lint {
        error += "ObsoleteSdkInt"
    }

    // F-Droid rejects the signed dependency-metadata blob AGP adds by default.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    sourceSets
        .getByName("debug")
        .jniLibs.directories
        .add(generatedJniLibsHeapStats.get().asFile.path)
    listOf("release", "prueba").forEach { type ->
        sourceSets
            .getByName(type)
            .jniLibs.directories
            .add(generatedJniLibs.get().asFile.path)
    }
    // Test code both the JVM tests and the instrumented tests run (R15: row 8's accounting, BurstAccount, is proven on
    // the JVM before the emulator runs it). Never part of the app.
    listOf("test", "androidTest").forEach { type ->
        sourceSets
            .getByName(type)
            .kotlin.directories
            .add("src/sharedTest/kotlin")
    }
}

kotlin {
    jvmToolchain(21)
}

// Room writes the database schema of each version here (app/schemas/<AppDatabase>/<version>.json, from version 6 on,
// lane D step 0), so every later migration can be checked against the exact schema it starts from. Committed.
ksp {
    arg("room.schemaLocation", "$projectDir/schemas")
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
    implementation(libs.zxing.core) // QR of an image, read only in the isolated :analyzer (Plan 5c Task 21)
    // The live camera QR scan, only in the :scan process (Plan 5c Task 21b); no androidx.fragment (see proguard-rules).
    implementation(libs.zxing.embedded)
    constraints {
        implementation("com.google.zxing:core") {
            version { strictly(libs.versions.zxing.get()) }
            because("zxing-android-embedded 4.3.0 asks for core 3.4.1; the image and the camera read with the C4 pin")
        }
    }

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

/** cargo-ndk build of libkorin_jni.so into [outDirectory], with the cargo [features] (none for release). */
fun registerRustLibs(
    name: String,
    outDirectory: Provider<Directory>,
    features: List<String>,
) = tasks.register<Exec>(name) {
    group = "build"
    description = "Builds libkorin_jni.so for the Android ABIs with cargo-ndk (core/.cargo/config.toml applies)."
    workingDir = coreDir
    inputs.files(rustSources).withPropertyName("rustSources").withPathSensitivity(PathSensitivity.RELATIVE)
    inputs.property("abis", abis.joinToString(","))
    inputs.property("ndk", sdkVersion("ndk"))
    inputs.property("minSdk", sdkVersion("minSdk"))
    inputs.property("features", features.joinToString(","))
    outputs.dir(outDirectory)
    cleanCargoEnvironment()
    // cargo-ndk finds the NDK through ANDROID_NDK_HOME; derive it from the SDK when not exported.
    if (System.getenv("ANDROID_NDK_HOME").isNullOrEmpty()) {
        val sdkDir =
            loadProperties(rootDir.resolve("local.properties")).getProperty("sdk.dir")
                ?: System.getenv("ANDROID_HOME")
        if (sdkDir != null) environment("ANDROID_NDK_HOME", "$sdkDir/ndk/${sdkVersion("ndk")}")
    }
    val outDir = outDirectory.get().asFile
    doFirst { delete(outDir) }
    commandLine(
        buildList {
            add("cargo")
            add("ndk")
            abis.forEach { addAll(listOf("-t", it)) }
            addAll(listOf("--platform", sdkVersion("minSdk"), "-o", outDir.path))
            addAll(listOf("build", "--locked", "--release", "-p", "korin-jni"))
            if (features.isNotEmpty()) addAll(listOf("--features", features.joinToString(",")))
        },
    )
}

val buildRustLibs = registerRustLibs("buildRustLibs", generatedJniLibs, emptyList())

// Same cargo target directory: one at a time, each copying its own output before the other builds.
val buildRustLibsHeapStats =
    registerRustLibs("buildRustLibsHeapStats", generatedJniLibsHeapStats, listOf("heap-stats", "test-hooks")).also {
        it.configure { mustRunAfter(buildRustLibs) }
    }

tasks.matching { it.name == "preBuild" }.configureEach { dependsOn(buildRustLibs, buildRustLibsHeapStats) }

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
// Keep this list in step with the SDK levels used in @Config(sdk = ...) in the tests (35).
// One configuration per SDK level: the artifacts of every level share group and name, so one configuration would
// keep only the newest version.
val robolectricSdks =
    mapOf(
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
    // SafeLogTest compares it with the list of SafeLog.kt.
    inputs.file("proguard-rules.pro").withPropertyName("r8Rules").withPathSensitivity(PathSensitivity.NONE)
    // ReportFileTest compares it with the lambdas of the report, as scripts/check_r8_names.py does.
    inputs.file("../../scripts/report_lambdas.txt").withPropertyName("reportLambdas").withPathSensitivity(PathSensitivity.NONE)
    inputs.dir(robolectricDepsDir).withPropertyName("robolectricDeps").withPathSensitivity(PathSensitivity.NONE)
    systemProperty("robolectric.offline", "true")
    systemProperty("robolectric.dependency.dir", robolectricDepsDir.get().asFile.path)
    systemProperty("korin.jni.libdir", hostLibDir.path)
    jvmArgs("-Djava.library.path=${hostLibDir.path}")
    // Robolectric's ParcelFileDescriptor reads and closes java.io.FileDescriptor's private fd (the analyzer tests).
    jvmArgs("--add-opens=java.base/java.io=ALL-UNNAMED")
    // CI logs show only "AssertionError at Foo.kt:89" by default; print the message and the stack.
    testLogging { exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}

// --- Bundled lists snapshot ----------------------------------------------------------------------
// The APK ships a snapshot of the threat lists: the real `lists-current` release, verified by the korin
// CLI (signature against the keys of data/keys, then size and sha256 of every list) before it is packaged.
// There is no way to skip that verification. Offline builds point -PlistsSnapshotDir=<dir> at a local
// folder, which goes through the very same checks (fetch_snapshot.py --from).

val listsRepo = "Egt17baa/EgtKorin"
val listsSnapshotLock: File = rootDir.resolve("lists-snapshot.lock")
val fetchSnapshotScript: File = rootDir.resolve("../scripts/fetch_snapshot.py").canonicalFile
val strictJsonScript: File = rootDir.resolve("../scripts/strict_json.py").canonicalFile
val korinCli: File = coreDir.resolve("target/release/korin")

abstract class FetchListsSnapshot : DefaultTask() {
    @get:Input
    abstract val repo: Property<String>

    /**
     * CRY-004: android/lists-snapshot.lock is the floor for the bundled manifest (never older than its
     * generated_at; that generated_at only with its SHA-256). It is also the cache key: the task is up to
     * date while the lock is unchanged, with no network request, so a clean build (as in CI) is what picks
     * up a newer published snapshot. fetch_snapshot.py prints the bundled manifest's SHA-256 and generated_at.
     */
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val lock: RegularFileProperty

    /** Local mode only: folder to verify and copy instead of downloading. */
    @get:InputDirectory
    @get:Optional
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val localDir: DirectoryProperty

    /** The manifest must be signed with one of them: in a rotation the published one still has the old key's signature. */
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val publicKeys: ConfigurableFileCollection

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val script: RegularFileProperty

    /** Imported by the script (its manifest reader): a change to it alone re-runs the task too. */
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val strictJson: RegularFileProperty

    /** Imported by the script (the output licence of each list, and what it imports): a change re-runs the task. */
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val publishLists: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val planPublish: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val carryLists: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val korin: RegularFileProperty

    /** Assets root; the verified snapshot lands in its `lists/` folder, and `list-licences.json` next to it. */
    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    /**
     * Plan 5c Task 13: list-licences.json and the source assets of the snapshot's copyleft lists, checked by
     * fetch_snapshot.py --legal-out, next to the snapshot and outside the APK (the APK release attaches them).
     */
    @get:OutputDirectory
    abstract val legalDir: DirectoryProperty

    @get:Inject
    abstract val exec: ExecOperations

    @TaskAction
    fun fetch() {
        val root = outputDir.get().asFile

        val licences = "list-licences.json"

        // The assets root must only ever hold lists/ and list-licences.json: drop anything a crashed earlier run left.
        fun removeStrays() {
            val strays = root.listFiles()?.filter { it.name != "lists" && it.name != licences }.orEmpty()
            strays.forEach { it.deleteRecursively() }
        }
        root.resolve(licences).delete()
        removeStrays()
        try {
            run()
            // Copied to the assets for the "Licencias" screen; without it the screen points to the release.
            val kept = legalDir.get().asFile.resolve(licences)
            if (kept.isFile) kept.copyTo(root.resolve(licences))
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
                    add("--public")
                    addAll(publicKeys.files.map { it.path }.sorted())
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
                    addAll(listOf("--legal-out", legalDir.get().asFile.path))
                    // release.yml attaches the sources of the copyleft lists, as the Licencias screen says. If it ever
                    // stops doing it, `--refuse-copyleft` goes here (scripts/test_check_list_sources.py).
                    if (localDir.isPresent) addAll(listOf("--from", localDir.get().asFile.path))
                },
            )
        }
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
        publicKeys.from(listsPublicKeyFiles)
        script.set(fetchSnapshotScript)
        strictJson.set(strictJsonScript)
        publishLists.set(fetchSnapshotScript.resolveSibling("publish_lists.py"))
        planPublish.set(fetchSnapshotScript.resolveSibling("plan_publish.py"))
        carryLists.set(fetchSnapshotScript.resolveSibling("carry_lists.py"))
        korin.set(layout.file(buildKorinCli.map { korinCli }))
        dependsOn(buildKorinCli)
        outputDir.set(layout.buildDirectory.dir("generated/assets/lists"))
        legalDir.set(layout.buildDirectory.dir("lists-legal"))
        if (localSnapshotDir != null) {
            // A relative path is relative to the root project directory (android/), not the daemon's cwd.
            localDir.set(rootProject.file(localSnapshotDir))
        }
    }

// The never-block list (data/never-block.txt) ships as the asset `never-block.txt`: the DNS filter always passes
// it to the engine as allow-list, together with the user's exceptions (spec Plan 4 §6.3).
abstract class CopyNeverBlock : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val source: RegularFileProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun copy() {
        val out = outputDir.get().asFile
        out.listFiles()?.forEach { it.deleteRecursively() }
        source.get().asFile.copyTo(out.resolve("never-block.txt"))
    }
}

val copyNeverBlock =
    tasks.register<CopyNeverBlock>("copyNeverBlock") {
        group = "build"
        description = "Copies data/never-block.txt into the app assets."
        source.set(rootDir.resolve("../data/never-block.txt").canonicalFile)
        outputDir.set(layout.buildDirectory.dir("generated/assets/neverBlock"))
    }

// The project's tracker signatures (data/trackers.json) ship as the asset `trackers.json`, byte for byte: the app reads
// it with TrackerSignatures and the engine validates it when a scan context is opened (Plan 5a).
abstract class CopyTrackers : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val source: RegularFileProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun copy() {
        val out = outputDir.get().asFile
        out.listFiles()?.forEach { it.deleteRecursively() }
        source.get().asFile.copyTo(out.resolve("trackers.json"))
    }
}

val copyTrackers =
    tasks.register<CopyTrackers>("copyTrackers") {
        group = "build"
        description = "Copies data/trackers.json into the app assets."
        source.set(rootDir.resolve("../data/trackers.json").canonicalFile)
        outputDir.set(layout.buildDirectory.dir("generated/assets/trackers"))
    }

// The link checker's own data (Plan 5c Task 14) ships as assets, byte for byte, like trackers.json: `marcas.json`
// (data/marcas.json, the brands and their official domains) and `parametros-de-rastreo.txt`
// (data/parametros-de-rastreo.txt, the tracking parameters «Copiar enlace limpio» removes). The engine validates both
// when a checker context is opened (Task 20) and treats a file that fails as unreadable, never as empty.
abstract class CopyCheckerData : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val source: RegularFileProperty

    @get:Input
    abstract val assetName: Property<String>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun copy() {
        val out = outputDir.get().asFile
        out.listFiles()?.forEach { it.deleteRecursively() }
        source.get().asFile.copyTo(out.resolve(assetName.get()))
    }
}

val copyBrands =
    tasks.register<CopyCheckerData>("copyBrands") {
        group = "build"
        description = "Copies data/marcas.json into the app assets."
        source.set(rootDir.resolve("../data/marcas.json").canonicalFile)
        assetName.set("marcas.json")
        outputDir.set(layout.buildDirectory.dir("generated/assets/brands"))
    }

val copyTrackingParams =
    tasks.register<CopyCheckerData>("copyTrackingParams") {
        group = "build"
        description = "Copies data/parametros-de-rastreo.txt into the app assets."
        source.set(rootDir.resolve("../data/parametros-de-rastreo.txt").canonicalFile)
        assetName.set("parametros-de-rastreo.txt")
        outputDir.set(layout.buildDirectory.dir("generated/assets/trackingParams"))
    }

// The repository's legal texts ship as assets, byte for byte, in every build type, and CI compares each one with `cmp`:
// `NOTICE` (Plan 5b Task 7b), `LICENSE` (the GNU GPL v3 text: GPLv3 sections 4 and 6 ask for a copy with the program)
// and LICENSES/: the Apache License 2.0 text and the generated third-party licence texts of the Rust engine and of the
// Android libraries (scripts/third_party_licenses.py). The "Licencias" screen shows them all (dictamen
// 2026-12-11-cambio-a-gpl-3.0-only, sections 4.6 and 4.8).
abstract class CopyNotice : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val source: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val license: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val apacheLicense: RegularFileProperty

    /** Plan 5c Task 13 Step 3b: the licence texts of bundled data (PSL, CC BY-SA lists, Unicode confusables). */
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val dataLicenses: ConfigurableFileCollection

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val rustThirdParty: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val androidThirdParty: RegularFileProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun copy() {
        val out = outputDir.get().asFile
        out.listFiles()?.forEach { it.deleteRecursively() }
        source.get().asFile.copyTo(out.resolve("NOTICE"))
        license.get().asFile.copyTo(out.resolve("LICENSE"))
        apacheLicense.get().asFile.copyTo(out.resolve("LICENSES/Apache-2.0.txt"))
        dataLicenses.forEach { it.copyTo(out.resolve("LICENSES/${it.name}")) }
        rustThirdParty.get().asFile.copyTo(out.resolve("LICENSES/third-party-rust.txt"))
        androidThirdParty.get().asFile.copyTo(out.resolve("LICENSES/third-party-android.txt"))
    }
}

val copyNotice =
    tasks.register<CopyNotice>("copyNotice") {
        group = "build"
        description = "Copies NOTICE, LICENSE and the LICENSES/ texts of the repository into the app assets."
        val repo = rootDir.resolve("..").canonicalFile
        source.set(repo.resolve("NOTICE"))
        license.set(repo.resolve("LICENSE"))
        apacheLicense.set(repo.resolve("LICENSES/Apache-2.0.txt"))
        val dataTexts = listOf("MPL-2.0.txt", "CC-BY-SA-4.0.txt", "Unicode-3.0.txt")
        dataLicenses.from(dataTexts.map { repo.resolve("LICENSES/$it") })
        rustThirdParty.set(repo.resolve("LICENSES/third-party-rust.txt"))
        androidThirdParty.set(repo.resolve("LICENSES/third-party-android.txt"))
        outputDir.set(layout.buildDirectory.dir("generated/assets/notice"))
    }

// Debug build only (the APK of the emulator tests, Plan 5b Task 7): the asset `trackers.json` is data/trackers.json
// plus the e2e target's own signature (android/e2e-target/tracker.json), so the isolated analyzer, which reads only
// the APK's asset, finds the `e2e-test` tracker in the target. The merge is deterministic: trackers sorted by id, keys
// in a fixed order, one tracker per line. Release and prueba keep copyTrackers (byte for byte, checked in CI), and
// this task is not in their task graph.
abstract class MergeDebugTrackers : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val source: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val extra: RegularFileProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun merge() {
        val slurper = groovy.json.JsonSlurper()

        @Suppress("UNCHECKED_CAST")
        val doc = slurper.parse(source.get().asFile, "UTF-8") as Map<String, Any?>

        @Suppress("UNCHECKED_CAST")
        val added = slurper.parse(extra.get().asFile, "UTF-8") as Map<String, Any?>
        check(added["format"] == doc["format"] && added["license"] == doc["license"]) {
            "android/e2e-target/tracker.json: format or license differs from data/trackers.json"
        }
        // The merge writes only the keys it knows: any other key fails the build, never silently dropped.
        for ((file, d) in listOf("data/trackers.json" to doc, "android/e2e-target/tracker.json" to added)) {
            check(d.keys == DOC_KEYS) { "$file: keys ${d.keys} differ from $DOC_KEYS" }
        }

        @Suppress("UNCHECKED_CAST")
        val trackers = (doc["trackers"] as List<Map<String, Any?>>) + (added["trackers"] as List<Map<String, Any?>>)
        for (t in trackers) {
            check(t.keys == TRACKER_KEYS) { "tracker ${t["id"]}: keys ${t.keys} differ from $TRACKER_KEYS" }
        }
        val ids = trackers.map { it["id"] as String }
        check(ids.toSet().size == ids.size) { "duplicate tracker id in the debug trackers.json: $ids" }

        fun str(v: Any?): String = groovy.json.JsonOutput.toJson(v as String)
        val lines =
            trackers.sortedBy { it["id"] as String }.map { t ->
                @Suppress("UNCHECKED_CAST")
                val prefixes = (t["prefixes"] as List<String>).joinToString(", ") { str(it) }
                "    {\"id\": ${str(t["id"])}, \"name\": ${str(t["name"])}, \"category\": ${str(t["category"])}, " +
                    "\"prefixes\": [$prefixes]}"
            }
        val text =
            "{\n  \"format\": ${doc["format"]},\n  \"license\": ${str(doc["license"])},\n  \"trackers\": [\n" +
                lines.joinToString(",\n") + "\n  ]\n}\n"
        val out = outputDir.get().asFile
        out.listFiles()?.forEach { it.deleteRecursively() }
        out.resolve("trackers.json").writeText(text, Charsets.UTF_8)
    }

    private companion object {
        val DOC_KEYS = setOf("format", "license", "trackers")
        val TRACKER_KEYS = setOf("id", "name", "category", "prefixes")
    }
}

val mergeDebugTrackers =
    tasks.register<MergeDebugTrackers>("mergeDebugTrackers") {
        group = "build"
        description = "Writes data/trackers.json plus the e2e target's signature into the debug APK's assets."
        source.set(rootDir.resolve("../data/trackers.json").canonicalFile)
        extra.set(rootDir.resolve("e2e-target/tracker.json").canonicalFile)
        outputDir.set(layout.buildDirectory.dir("generated/assets/debugTrackers"))
    }

extensions.getByType<ApplicationAndroidComponentsExtension>().onVariants { variant ->
    // Generated source directories make every merge*Assets / merge*Resources / lint task depend on them.
    variant.sources.assets?.addGeneratedSourceDirectory(fetchListsSnapshot, FetchListsSnapshot::outputDir)
    variant.sources.assets?.addGeneratedSourceDirectory(copyNeverBlock, CopyNeverBlock::outputDir)
    variant.sources.assets?.addGeneratedSourceDirectory(copyNotice, CopyNotice::outputDir)
    variant.sources.assets?.addGeneratedSourceDirectory(copyBrands, CopyCheckerData::outputDir)
    variant.sources.assets?.addGeneratedSourceDirectory(copyTrackingParams, CopyCheckerData::outputDir)
    if (variant.buildType == "debug") {
        variant.sources.assets?.addGeneratedSourceDirectory(mergeDebugTrackers, MergeDebugTrackers::outputDir)
    } else {
        variant.sources.assets?.addGeneratedSourceDirectory(copyTrackers, CopyTrackers::outputDir)
    }
}

// --- Static analysis and licences ----------------------------------------------------------------

// Build tooling only, never in the APK: AGP 9.5.3's lint tool (lint-gradle 32.5.3, configuration androidLintTool)
// resolves its own copies of these vulnerable modules; this raises them to fixed versions, like the buildscript block
// in android/build.gradle.kts. Delete this whole block when AGP is 9.6.0 or later. Advisory IDs as reported by OSV on
// 2026-12-08.
dependencies {
    constraints {
        "androidLintTool"("org.bouncycastle:bcprov-jdk18on:1.86") {
            because("GHSA-9pwp-9qqc-pr26, GHSA-qp49-qgx5-5m26; 1.86 is what AGP 9.6.0-alpha08 uses")
        }
        "androidLintTool"("org.bouncycastle:bcpkix-jdk18on:1.86") {
            because("GHSA-wg6q-6289-32hp; 1.86 is what AGP 9.6.0-alpha08 uses")
        }
        "androidLintTool"("org.bouncycastle:bcutil-jdk18on:1.86") {
            because("Must match bcprov-jdk18on and bcpkix-jdk18on")
        }
        "androidLintTool"("com.google.guava:guava:33.7.2-jre") {
            because("GHSA-xxph-c9ww-hj94; 33.7.2-jre is what AGP 9.6.0-alpha08 uses")
        }
        "androidLintTool"("org.apache.httpcomponents:httpclient:4.5.14") {
            because("GHSA-7r82-7xv7-xcpj (via httpmime 4.5.6); 4.5.14 is what AGP 9.6.0-alpha08 uses")
        }
        "androidLintTool"("org.apache.commons:commons-lang3:3.18.0") {
            because("GHSA-j288-q9x7-2f5v (via commons-compress)")
        }
    }
}

// Build time only (Room's KSP processor classpath, not packaged in the APK): room-compiler 2.8.5 brings Guava
// 33.2.1-jre through room-compiler-processing. Delete this block when room-compiler resolves Guava 33.7.2 or later
// by itself (check at every Room update). Not tied to AGP 9.6. If the dependency report shows it does not reach
// the per-variant KSP classpaths that AGP creates internally, name kspDebug, kspPrueba and kspRelease instead
// (never one of those internal configurations).
dependencies {
    constraints {
        "ksp"("com.google.guava:guava:33.7.2-jre") {
            because("GHSA-xxph-c9ww-hj94 (via room-compiler 2.8.5)")
        }
    }
}

detekt {
    buildUponDefaultConfig = true
    config.setFrom(rootDir.resolve("detekt.yml"))
    source.setFrom(
        "src/main/kotlin",
        "src/debug/kotlin",
        "src/release/kotlin",
        "src/prueba/kotlin",
        "src/test/kotlin",
        "src/testDebug/kotlin",
        "src/androidTest/kotlin",
        "src/sharedTest/kotlin",
    )
}

ktlint {
    // Pinned for logback-core 1.3.16 (the ktlint 1.5.0 default pulls a vulnerable logback); remove only when the
    // plugin's effective default (the one the plugin uses without ktlint-plugins.properties, 1.5.0 in 15.0.0) is
    // >= 1.8.0. The extension's own 1.8.0 value is not the effective default.
    version.set(libs.versions.ktlint.get())
    // Room's KSP output (build/generated/ksp) is not our code.
    filter { exclude { it.file.path.contains("${File.separator}build${File.separator}generated${File.separator}") } }
}
// The plugin reads each source set's folders when it is made, before src/sharedTest/kotlin is added: its check over
// the JVM tests also reads that folder. This source() replaces the folders of the task, unlike the one of Gradle's
// SourceTask, so it names all of them.
tasks.withType<org.jlleitschuh.gradle.ktlint.tasks.BaseKtLintCheckTask>().configureEach {
    if (name.endsWith("OverTestSourceSet")) source("src/test/java", "src/test/kotlin", "src/sharedTest/kotlin")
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
    // Plan 5c Task 21b: the POM's licence is «The Apache License, Version 2.0», with a URL to the project's COPYING
    // file that licensee does not identify. Apache-2.0 (step 0 report: the POM, and the Apache-2.0 headers in the
    // AAR's manifest and layout). Only this exact version; never allowUrl, which would accept any artifact there.
    allowDependency("com.journeyapps", "zxing-android-embedded", "4.3.0") {
        because("Apache-2.0: the POM points at its COPYING file by URL only (Plan 5c Task 21b, step 0)")
    }
}
