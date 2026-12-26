import dev.p2pkit.build.GitCommitValueSource
import dev.p2pkit.build.BuildAndroidLanSocketsTask
import java.io.File
import dev.p2pkit.build.GitDirtyValueSource
import dev.p2pkit.build.P2pPomMetadata
import dev.p2pkit.build.RestoreEmbeddedJmdnsAarTask
import dev.p2pkit.build.VerifyXcframeworkProvenanceTask
import dev.p2pkit.build.WriteXcframeworkProvenanceTask
import com.android.build.api.artifact.SingleArtifact
import com.android.build.api.variant.KotlinMultiplatformAndroidComponentsExtension
import org.gradle.api.tasks.compile.JavaCompile
import org.gradle.api.tasks.testing.Test
import org.gradle.jvm.tasks.Jar
import org.gradle.jvm.toolchain.JavaLanguageVersion
import org.gradle.jvm.toolchain.JavaToolchainService
import org.jetbrains.kotlin.gradle.plugin.mpp.apple.XCFramework
import kotlinx.validation.KotlinApiBuildTask
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.android.kmp.library)
    alias(libs.plugins.dokka)
    `maven-publish`
}

// JmDNS is a private source component, not a replacement published under the
// upstream coordinate. One Java8 producer supplies both JVM and Android; a
// local file dependency alone would not embed it in the published JVM JAR.
val embeddedJmdnsVendor = layout.projectDirectory.dir("vendor/jmdns")
val embeddedJmdnsFollowupPatches = listOf(
    "patches/415-opt-rcode.patch",
    "patches/416-reverse-domain.patch",
    "patches/414-service-port.patch",
    "patches/417-response-continuation.patch",
    "patches/418-teardown-budget.patch",
    "patches/503-cache-bounds.patch",
    "patches/516-txt-readiness.patch",
    "patches/597-rebind-async-resolve.patch",
)
val embeddedJmdnsSlf4j = "org.slf4j:slf4j-api:2.0.7"
val embeddedJmdnsCompileClasspath = configurations.create("embeddedJmdnsCompileClasspath") {
    isCanBeConsumed = false
    isCanBeResolved = true
    description = "Compile classpath for the private Java8 JmDNS source component."
}
dependencies {
    add(embeddedJmdnsCompileClasspath.name, embeddedJmdnsSlf4j)
}

val compileEmbeddedJmdnsJava = tasks.register<JavaCompile>("compileEmbeddedJmdnsJava") {
    description = "Compiles the reviewed, privately relocated JmDNS production sources."
    source(embeddedJmdnsVendor.dir("src/main/java"))
    classpath = embeddedJmdnsCompileClasspath
    destinationDirectory.set(layout.buildDirectory.dir("classes/embeddedJmdns/main"))
    options.release.set(8)
    options.encoding = "UTF-8"
}
val embeddedJmdnsResources = copySpec {
    from(embeddedJmdnsVendor.dir("src/main/resources"))
    from(embeddedJmdnsVendor) {
        include("NOTICE.txt", "MODIFICATIONS.txt", "PROVENANCE.json", "patches/410-lifecycle.patch")
        include(embeddedJmdnsFollowupPatches)
        into("META-INF/p2pkit/third-party/jmdns")
    }
}

fun Jar.includeEmbeddedJmdnsResources() {
    with(embeddedJmdnsResources)
    // CopySpec ignores missing files; these required inputs must not. No
    // artifact may claim a source identity before its real patch is recorded.
    inputs.file(embeddedJmdnsVendor.file("PROVENANCE.json"))
        .withPropertyName("embeddedJmdnsProvenance")
    inputs.file(embeddedJmdnsVendor.file("patches/410-lifecycle.patch"))
        .withPropertyName("embeddedJmdnsLifecyclePatch")
    embeddedJmdnsFollowupPatches.forEachIndexed { index, path ->
        inputs.file(embeddedJmdnsVendor.file(path))
            .withPropertyName("embeddedJmdnsFollowupPatch$index")
    }
}

val embeddedJmdnsJar = tasks.register<Jar>("embeddedJmdnsJar") {
    description = "Builds the private embedded JmDNS component, not a Maven publication."
    archiveFileName.set("p2pkit-internal-jmdns.jar")
    destinationDirectory.set(layout.buildDirectory.dir("embedded-jmdns"))
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    from(compileEmbeddedJmdnsJava.flatMap { it.destinationDirectory })
    includeEmbeddedJmdnsResources()
    // The existing root Jar rule supplies exactly one canonical META-INF/LICENSE.
}
val embeddedJmdnsDependency = files(embeddedJmdnsJar.flatMap { it.archiveFile })
    .builtBy(embeddedJmdnsJar)

// AGP splits a local dependency into a classes-only libs JAR and resources in
// classes.jar. Restore the declared publication layout without changing the
// implementation dependency used by project consumers and Android host tests.
extensions.configure<KotlinMultiplatformAndroidComponentsExtension> {
    val nativeSockets = tasks.register<BuildAndroidLanSocketsTask>("buildAndroidLanSockets") {
        sdkDirectory.set(sdkComponents.sdkDirectory)
        ndkSourceProperties.set(
            sdkComponents.sdkDirectory.map {
                it.file("ndk/${BuildAndroidLanSocketsTask.NDK_VERSION}/source.properties")
            }
        )
        sourceDirectory.set(layout.projectDirectory.dir("src/nativeInterop/androidSockets"))
        jniDirectory.set(layout.buildDirectory.dir("generated/android-lan-sockets/jni"))
    }
    onVariants(selector().all()) { variant ->
        checkNotNull(variant.sources.jniLibs).addGeneratedSourceDirectory(nativeSockets) { it.jniDirectory }
        val restore = tasks.register<RestoreEmbeddedJmdnsAarTask>(
            "restore${variant.name.replaceFirstChar { it.uppercaseChar() }}EmbeddedJmdnsAar"
        ) {
            producerJar.set(embeddedJmdnsJar.flatMap { it.archiveFile })
        }
        variant.artifacts.use(restore)
            .wiredWithFiles({ it.inputAar }, { it.outputAar })
            .toTransform(SingleArtifact.AAR)
    }
}

kotlin {
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation()

    // Bundles all three iOS arch slices (device arm64 + sim arm64 + sim x64)
    // into a single .xcframework so the Xcode app at samples/iosApp/ can pick the
    // right slice automatically based on SDKROOT. Generated by the Gradle
    // task `assembleP2pKitSharedXCFramework`.
    val xcf = XCFramework("P2pKitShared")

    jvmToolchain(17)
    // Kotlin 2.4 defaults JVM module names to `<group>:<project>`. Preserve
    // the published META-INF/p2p-transport-lan.kotlin_module identity.
    jvm {
        compilerOptions.moduleName.set(project.name)
    }

    android {
        // Android KMP also emits JVM-style module metadata. Keep the rc2 name.
        compilerOptions.moduleName.set(project.name)
        namespace = "dev.p2pkit.transport.lan"
        compileSdk = libs.versions.android.compileSdk.get().toInt()
        minSdk = libs.versions.android.minSdk.get().toInt()
        optimization.consumerKeepRules.file("src/nativeInterop/androidSockets/consumer-rules.pro")
        withHostTest { }
        // Declare the compilation on every host so dependency maintenance sees its graph. Execution
        // is still explicit, never a connected-device prerequisite of portable check. This uses the
        // platform Instrumentation class rather than another third-party test dependency.
        withDeviceTest {
            instrumentationRunner = "dev.p2pkit.transport.lan.LanReadinessInstrumentation"
        }
    }

    // iOS LAN/TCP via Bonjour + Network.framework. Same public API as
    // JVM/Android (`transports { lan() }`), backed by NWBrowser / NWListener
    // / NWConnection. Requires iOS 13+; minimum is enforced by the Network
    // framework symbols themselves.
    val iosMinimumVersion = providers.gradleProperty("IOS_MIN_VERSION").get()
    require(iosMinimumVersion.matches(Regex("[0-9]+\\.[0-9]+"))) {
        "IOS_MIN_VERSION must be a major.minor version"
    }
    val iosMinimumVersionOverride =
        "-Xoverride-konan-properties=minVersion.ios=$iosMinimumVersion"
    val iosTargets = listOf(iosX64(), iosArm64(), iosSimulatorArm64())
    iosTargets.forEach { target ->
        // Kotlin 2.4 raises the default iOS floor to 15. Apply the documented
        // Kotlin/Native override to every framework and test binary so the
        // repository's iOS 14 compatibility contract remains explicit.
        target.binaries.configureEach {
            freeCompilerArgs += iosMinimumVersionOverride
        }
        // Wraps NW_PARAMETERS_DISABLE_PROTOCOL / NW_PARAMETERS_DEFAULT_CONFIGURATION
        // in a static-inline C helper so Kotlin never has to box those
        // void-returning block globals as kotlin.Any. See
        // src/nativeInterop/cinterop/p2pkit_nw.h for the rationale.
        target.compilations.getByName("main") {
            cinterops.create("p2pkit_nw") {
                definitionFile.set(
                    project.layout.projectDirectory.file("src/nativeInterop/cinterop/p2pkit_nw.def")
                )
            }
        }
        // Sample-app consumers want a single Swift-importable framework that
        // bundles :p2p-core's types alongside the LAN transport extension.
        // `export(project(":p2p-core"))` lifts the dependency's public API
        // into the framework's Swift surface so consumers can reference
        // P2pKit / AppId / Peer / P2pMessage / ... directly.
        // Run `./gradlew :p2p-transport-lan:linkDebugFrameworkIosSimulatorArm64`
        // (or `linkReleaseFrameworkIosArm64` for device builds) and drop the
        // resulting `.framework` into Xcode — see the maintained sample at samples/iosApp/.
        target.binaries.framework {
            baseName = "P2pKitShared"
            isStatic = false
            export(project.dependencies.project(":p2p-core"))
            xcf.add(this)
        }
    }

    applyDefaultHierarchyTemplate()
    sourceSets {
        // Public Java NIO and readiness ownership are identical on JVM17 and Android API24+.
        // One real intermediate source set: adding the same files to two leaf roots makes Dokka
        // reject ambiguous source ownership. Native scoped adapters remain platform-specific.
        val jvmAndroidMain = create("jvmAndroidMain") { dependsOn(commonMain.get()) }
        jvmMain { dependsOn(jvmAndroidMain) }
        androidMain { dependsOn(jvmAndroidMain) }
        commonMain.dependencies {
            // `api` rather than `implementation`: the iOS framework's
            // `export(project(":p2p-core"))` above requires the dependency to
            // be in the public API surface. It also matters for JVM/Android
            // consumers — `api` puts p2p-core's public types (P2pKit, Peer,
            // P2pSession, …) on their compile classpath, which the transport's
            // own public `lan()` DSL returns; `implementation` would hide them.
            api(project(":p2p-core"))
            api(libs.kotlinx.coroutines.core)
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation(libs.kotlinx.coroutines.test)
        }
        jvmAndroidMain.dependencies {
            implementation(embeddedJmdnsDependency)
        }
        jvmMain.dependencies {
            implementation(embeddedJmdnsSlf4j)
        }
        // Task #25 (v0.5): Android uses JmDNS instead of NsdManager to own the
        // mDNS cache in-process and unblock per-peer record invalidation that
        // the system NSD daemon does not expose. Pure-Java jar, no native
        // bits, so Android bundles the same private producer via jvmAndroidMain.
        androidMain.dependencies {
            implementation(embeddedJmdnsSlf4j)
        }
        getByName("androidHostTest").dependencies {
            implementation(kotlin("test"))
            implementation(libs.kotlinx.coroutines.test)
        }
    }
}

// Portable check does not assemble this opt-in device APK. The full maintained lock writer must,
// otherwise its compile/runtime/plugin configuration memberships would never enter the lockfile.
val readinessDeviceApkTaskPath = "$path:assembleAndroidDeviceTest"
rootProject.tasks.named("resolveAndLockAll") { dependsOn(readinessDeviceApkTaskPath) }

val embeddedJmdnsToolchains = extensions.getByType<JavaToolchainService>()
compileEmbeddedJmdnsJava.configure {
    javaCompiler.set(embeddedJmdnsToolchains.compilerFor {
        languageVersion.set(JavaLanguageVersion.of(17))
    })
}

tasks.named<Jar>("jvmJar") {
    // Flatten only the owned classes and declared resources, never the private
    // JAR's manifest/license or a nested JAR invisible to the JVM classloader.
    from(compileEmbeddedJmdnsJava.flatMap { it.destinationDirectory })
    includeEmbeddedJmdnsResources()
}
tasks.withType<Jar>().matching { it.name in setOf("jvmSourcesJar", "androidSourcesJar") }.configureEach {
    from(embeddedJmdnsVendor.dir("src/main/java"))
    includeEmbeddedJmdnsResources()
}
val jmdnsCloseFixtureReports = layout.buildDirectory.dir("reports/jmdns-close")
tasks.named<Test>("jvmTest") {
    outputs.dir(jmdnsCloseFixtureReports).withPropertyName("jmdnsCloseFixtureReports")
    // Gradle's worker java.class.path need not contain the test runtime. The
    // owned real-resource child fixture must receive this task's exact graph.
    doFirst {
        systemProperty("p2pkit.jmdns.fixture.classpath", classpath.asPath)
        systemProperty("p2pkit.jmdns.fixture.outputDir", jmdnsCloseFixtureReports.get().asFile.absolutePath)
    }
}

// Keep the supplemental BCV view alongside Kotlin's built-in Android dump.
// Feed it from the compiler's declared output; flatMap retains producer
// ownership if Kotlin relocates that output.
val compileAndroidMain = tasks.named<KotlinCompile>("compileAndroidMain")
tasks.named<KotlinApiBuildTask>("buildAndroidAbi") {
    inputClassesDirs.from(compileAndroidMain.flatMap { it.destinationDirectory })
}

dokka {
    dokkaPublications.html {
        moduleName.set(project.name)
        moduleVersion.set(project.version.toString())
        outputDirectory.set(layout.buildDirectory.dir("dokka/html"))
        failOnWarning.set(true)
        // Release artifacts must not depend on remote package-list availability.
        offlineMode.set(true)
    }
}

// XCFramework provenance is a typed post-assembly task with declared inputs
// and outputs. Deleting any sidecar reruns the writer; source/config changes
// (including untracked files) update the fingerprint; and an unresolvable git
// identity fails instead of writing "unknown". A normal dependsOn edge orders
// the writer after successful assembly, so a failed framework is not attested.
val xcframeworkProvenancePaths = listOf(
    "buildSrc/src",
    "library/p2p-core/src",
    "library/p2p-transport-lan/src",
    "library/p2p-core/build.gradle.kts",
    "library/p2p-transport-lan/build.gradle.kts",
    "library/p2p-core/gradle.lockfile",
    "library/p2p-transport-lan/gradle.lockfile",
    "build.gradle.kts",
    "settings.gradle.kts",
    "settings-gradle.lockfile",
    "gradle.lockfile",
    "gradle.properties",
    "gradle/libs.versions.toml",
    "gradle/verification-metadata.xml",
    "gradle/wrapper",
)
val xcframeworkProvenanceInputs = files(
    xcframeworkProvenancePaths.map(rootProject::file),
).asFileTree
val xcframeworkCommit = providers.of(GitCommitValueSource::class) {
    parameters.rootDirectory.set(rootProject.layout.projectDirectory)
}
val xcframeworkDirty = providers.of(GitDirtyValueSource::class) {
    parameters.rootDirectory.set(rootProject.layout.projectDirectory)
    parameters.relevantPaths.set(xcframeworkProvenancePaths)
}

fun registerXcframeworkProvenanceVerification(config: String) {
    val capitalized = config.replaceFirstChar(Char::uppercaseChar)
    val outDir = layout.buildDirectory.dir("XCFrameworks/$config")
    val frameworkBinaries = outDir.map { directory ->
        listOf(
            directory.file("P2pKitShared.xcframework/ios-arm64/P2pKitShared.framework/P2pKitShared").asFile,
            directory.file("P2pKitShared.xcframework/ios-arm64_x86_64-simulator/P2pKitShared.framework/P2pKitShared").asFile,
        )
    }
    val frameworkArtifacts = outDir.map { directory ->
        directory.dir("P2pKitShared.xcframework").asFileTree.matching {
            include("**/*.framework/P2pKitShared")
            include("**/*.framework/Headers/**")
        }
    }
    val writeTask = tasks.register<WriteXcframeworkProvenanceTask>(
        "writeP2pKitShared${capitalized}XCFrameworkProvenance",
    ) {
        group = "build"
        description = "Writes declared provenance for the $config P2pKitShared XCFramework."
        dependsOn("assembleP2pKitShared${capitalized}XCFramework")
        provenanceInputs.from(xcframeworkProvenanceInputs)
        this.frameworkBinaries.from(frameworkBinaries)
        this.frameworkArtifacts.from(frameworkArtifacts)
        rootDirectory.set(rootProject.layout.projectDirectory)
        sourceCommit.set(xcframeworkCommit)
        relevantSourceDirty.set(xcframeworkDirty)
        commitFile.set(outDir.map { it.file("BUILD_COMMIT.txt") })
        stateFile.set(outDir.map { it.file("BUILD_SOURCE_STATE.txt") })
        fingerprintFile.set(outDir.map { it.file("BUILD_INPUTS_SHA256.txt") })
        artifactFingerprintFile.set(outDir.map { it.file("BUILD_ARTIFACTS_SHA256.txt") })
    }
    tasks.register<VerifyXcframeworkProvenanceTask>(
        "verifyP2pKitShared${capitalized}XCFrameworkProvenance",
    ) {
        group = "verification"
        description = "Verifies the $config P2pKitShared XCFramework provenance sidecars."
        dependsOn(writeTask)
        provenanceInputs.from(xcframeworkProvenanceInputs)
        this.frameworkBinaries.from(frameworkBinaries)
        this.frameworkArtifacts.from(frameworkArtifacts)
        rootDirectory.set(rootProject.layout.projectDirectory)
        sourceCommit.set(xcframeworkCommit)
        relevantSourceDirty.set(xcframeworkDirty)
        commitFile.set(writeTask.flatMap { it.commitFile })
        stateFile.set(writeTask.flatMap { it.stateFile })
        fingerprintFile.set(writeTask.flatMap { it.fingerprintFile })
        artifactFingerprintFile.set(writeTask.flatMap { it.artifactFingerprintFile })
    }
}

registerXcframeworkProvenanceVerification("release")
registerXcframeworkProvenanceVerification("debug")

// Maven publishing (fixes no-publishing-plugin / no-pom-metadata). See
// :p2p-core build for rationale. Auto-created KMP publications; POM enriched
// for Central-readiness; signing wired centrally in the root build (conditional
// on a PGP key being supplied).
publishing {
    publications.withType<MavenPublication>().configureEach {
        pom {
            name.set("P2pKit ${project.name}")
            description.set("P2pKit LAN transport — Bonjour/JmDNS discovery + TCP data over Network.framework/sockets.")
            P2pPomMetadata.configure(this)
        }
    }
}

// Scoped TCP/Bonjour macOS adapters. Ordinary compilation stays native-toolchain-free.
// Only explicit local producer tasks stage JNI.
val macTcpCommit = providers.of(GitCommitValueSource::class) {
    parameters.rootDirectory.set(rootProject.layout.projectDirectory)
}
val macTcpDirty = providers.of(GitDirtyValueSource::class) {
    parameters.rootDirectory.set(rootProject.layout.projectDirectory)
    parameters.relevantPaths.set(
        listOf(
            "buildSrc/src",
            "scripts/build-macos-jvm-tcp.py",
            "library/p2p-transport-lan/build.gradle.kts",
            "library/p2p-transport-lan/src/jvmMain",
            "library/p2p-transport-lan/src/jvmAndroidMain",
            "library/p2p-transport-lan/src/nativeInterop/macosJvm",
        )
    )
}
val macTcpStamp = tasks.register("generateMacTcpBuildStamp") {
    val output = layout.buildDirectory.dir("generated/mac-tcp-stamp")
    inputs.property("sourceCommit", macTcpCommit)
    inputs.property("sourceDirty", macTcpDirty)
    outputs.dir(output)
    doLast {
        val commit = macTcpCommit.get()
        check(commit.matches(Regex("[a-f0-9]{40}")))
        val file = output.get().file("dev/p2pkit/transport/lan/MacLanBuildStamp.kt").asFile
        check(file.parentFile.isDirectory || file.parentFile.mkdirs())
        file.writeText("""
            package dev.p2pkit.transport.lan
            internal object MacLanBuildStamp {
                const val SOURCE_COMMIT: String = "$commit"
                const val SOURCE_CLEAN: Boolean = ${!macTcpDirty.get()}
            }
        """.trimIndent() + "\n")
    }
}
kotlin.sourceSets.named("jvmMain") { kotlin.srcDir(macTcpStamp) }
val macTcpDirectory = layout.buildDirectory.dir(macTcpCommit.map { "macos-tcp/$it" })
val macTcpProducerRoot = rootProject.projectDir
val macTcpProducerScript = rootProject.file("scripts/build-macos-jvm-tcp.py")
val macTcpJdk = extensions.getByType<JavaToolchainService>().launcherFor {
    languageVersion.set(JavaLanguageVersion.of(17))
}
val stageMacTcp = tasks.register<Exec>("stageMacTcp") {
    group = "application"
    description = "Explicit clean-source macOS ARM64 JNI producer for scoped TCP/Bonjour; not a peer qualification."
    inputs.files(rootProject.file("scripts/build-macos-jvm-tcp.py"),
        file("src/nativeInterop/macosJvm/p2pkit_lan_socket.c"),
        file("src/nativeInterop/macosJvm/p2pkit_lan_socket.h"),
        file("src/nativeInterop/macosJvm/p2pkit_lan_jni.c"),
        file("src/nativeInterop/macosJvm/p2pkit_bonjour.c"),
        file("src/nativeInterop/macosJvm/p2pkit_bonjour.h"),
        file("src/nativeInterop/macosJvm/p2pkit_bonjour_jni.c"))
    inputs.property("sourceCommit", macTcpCommit)
    inputs.property("sourceDirty", macTcpDirty)
    outputs.dir(macTcpDirectory)
    executable = "python3"
    argumentProviders.add(CommandLineArgumentProvider {
        listOf("-I", "-B", macTcpProducerScript.absolutePath,
            "--root", macTcpProducerRoot.absolutePath,
            "--jdk", macTcpJdk.get().metadata.installationPath.asFile.absolutePath,
            "--output", macTcpDirectory.get().asFile.absolutePath)
    })
    // The producer checks clean source independently before allocating output.
    // Keep this Exec free of script actions so unchanged stages can remain up-to-date.
}
// Opt-in tests load the real stage; no test is silently skipped or auto-selected on unsupported hosts.
tasks.register<Test>("macTcpNativeTest") {
    group = "verification"
    description = "Explicit scoped JNI loopback ownership and readback tests, not physical LAN qualification."
    dependsOn(stageMacTcp, "jvmTestClasses")
    val standard = tasks.named<Test>("jvmTest")
    testClassesDirs = files(standard.map { it.testClassesDirs })
    classpath = files(standard.map { it.classpath }, macTcpDirectory.map { it.file("p2pkit-macos-tcp-manifest.jar") })
    filter {
        includeTestsMatching("dev.p2pkit.transport.lan.MacLanNativeIntegrationTest")
        includeTestsMatching("dev.p2pkit.transport.lan.MacLanArtifactTest")
        includeTestsMatching("dev.p2pkit.transport.lan.MacBonjourNativeIntegrationTest")
    }
    jvmArgumentProviders.add(CommandLineArgumentProvider {
        listOf("-Ddev.p2pkit.lan.macos.nativeDir=${macTcpDirectory.get().asFile.absolutePath}")
    })
}
// Explicit native suite is separate from portable check; absence of a native stage is never reported as a pass.
tasks.named<Test>("jvmTest") {
    exclude("**/MacLanNativeIntegrationTest.class", "**/MacLanArtifactTest.class",
        "**/MacBonjourNativeIntegrationTest.class", "**/MacLanInstalledBundleNativeTest.class")
}

// Explicit signed synthetic bundles, never an installed-app or peer qualification.
// The caller owns fixture production/retention; missing inputs fail rather than skip.
tasks.register<Test>("macInstalledBundleTest") {
    group = "verification"
    description = "Checks development-bundle signatures, pinned bytes and admission with owned Mac ARM64 fixtures."
    dependsOn("jvmTestClasses")
    val standard = tasks.named<Test>("jvmTest")
    testClassesDirs = files(standard.map { it.testClassesDirs })
    classpath = files(standard.map { it.classpath })
    filter {
        includeTestsMatching("dev.p2pkit.transport.lan.MacLanInstalledBundleNativeTest")
        includeTestsMatching("dev.p2pkit.transport.lan.MacLanInstalledBundlePolicyTest")
        includeTestsMatching("dev.p2pkit.transport.lan.MacLanVerificationCommandTest")
    }
    val fixtures = providers.gradleProperty("p2pkit.macos.bundleFixtures")
    inputs.property("ownedFixtureDirectory", fixtures.orElse(""))
    inputs.dir(fixtures.map { file(it) }).optional().withPropertyName("ownedBundleFixtureBytes")
    doFirst {
        check(System.getProperty("os.name") == "Mac OS X" &&
            System.getProperty("os.arch") in setOf("aarch64", "arm64")) {
            "Signed bundle fixture checks require macOS ARM64"
        }
        val directory = File(checkNotNull(fixtures.orNull) {
            "Owned bundle fixtures must be provided explicitly"
        })
        check(directory.isAbsolute && directory.isDirectory && directory.canonicalFile == directory) {
            "Owned bundle fixture directory must be canonical and present"
        }
        systemProperty("dev.p2pkit.test.macos.bundleFixtures", directory.absolutePath)
    }
}

// Explicit diagnostic only: does not run in check/jvmTest or replace release/interop evidence.
tasks.register<JavaExec>("protocolPingLatency") {
    group = "verification"
    description = "Measure actual secure-v2 PING/PONG over controlled real TCP with NODELAY off/on."
    val test = kotlin.targets.getByName("jvm").compilations.getByName("test")
    dependsOn(test.compileTaskProvider)
    classpath = files(test.output.allOutputs, test.runtimeDependencyFiles)
    javaLauncher.set(project.extensions.getByType<JavaToolchainService>().launcherFor {
        languageVersion.set(JavaLanguageVersion.of(17))
    })
    mainClass.set("dev.p2pkit.transport.lan.ProtocolPingLatency")
    workingDir(rootProject.projectDir)
    maxHeapSize = "384m"
    jvmArgs("-XX:ActiveProcessorCount=2")
    doFirst {
        args(listOf("protocolLatencyReport", "protocolLatencyCommit", "protocolLatencyTree").map {
            providers.gradleProperty(it).get()
        })
    }
}
