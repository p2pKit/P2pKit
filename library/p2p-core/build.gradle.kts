import dev.p2pkit.build.GenerateBuildInfoTask
import dev.p2pkit.build.GenerateWireGoldensTask
import dev.p2pkit.build.GitCommitTimeValueSource
import dev.p2pkit.build.GitCommitValueSource
import dev.p2pkit.build.GitDirtyValueSource
import dev.p2pkit.build.P2pPomMetadata
import dev.p2pkit.build.VerifyBuildInfoTask
import kotlinx.validation.KotlinApiBuildTask
import org.gradle.api.tasks.testing.Test
import org.gradle.process.CommandLineArgumentProvider
import org.jetbrains.kotlin.gradle.targets.native.tasks.KotlinNativeTest
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile
import java.time.Duration

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.android.kmp.library)
    alias(libs.plugins.cryptography)
    alias(libs.plugins.dokka)
    `maven-publish`
}

cryptography {
    // cryptography-kotlin's CryptoKit provider is implemented through Swift
    // interop. Resolve the active Xcode toolchain rather than baking in an
    // /Applications/Xcode.app linker path.
    configureSwiftLinkerOpts = true
}

// V0.4-PROVENANCE (L1): generate a BuildInfo Kotlin object containing the
// current git commit / relevant dirty flag / commit time. The constants are
// compiled into the framework binary, so they identify the artifact
// unambiguously regardless of how it was packaged. Wired into commonMain
// below via `kotlin.srcDir(generateBuildInfo)`.
//
// Git values are declared task inputs. Gradle therefore checks them when it
// evaluates task freshness, but does not rewrite the generated source or
// invalidate Kotlin compilation when the commit and relevant source state are
// unchanged. Checkout-local branch names and wall-clock build times are not
// embedded: two clean builds of the same commit produce the same BuildInfo.
val buildInfoGitCommit = providers.of(GitCommitValueSource::class) {
    parameters.rootDirectory.set(rootProject.layout.projectDirectory)
}

val buildInfoCommitTime = providers.of(GitCommitTimeValueSource::class) {
    parameters.rootDirectory.set(rootProject.layout.projectDirectory)
}

val buildInfoRelevantPaths = listOf(
    "buildSrc/src",
    "library/p2p-core/src",
    "library/p2p-core/build.gradle.kts",
    "library/p2p-core/gradle.lockfile",
    "build.gradle.kts",
    "settings.gradle.kts",
    "settings-gradle.lockfile",
    "gradle.lockfile",
    "gradle.properties",
    "gradle/libs.versions.toml",
    "gradle/verification-metadata.xml",
    "gradle/wrapper",
)
val buildInfoDirty = providers.of(GitDirtyValueSource::class) {
    parameters.rootDirectory.set(rootProject.layout.projectDirectory)
    parameters.relevantPaths.set(buildInfoRelevantPaths)
}

val generateBuildInfo = tasks.register<GenerateBuildInfoTask>("generateBuildInfo") {
    sourceCommit.set(buildInfoGitCommit)
    sourceCommitTime.set(buildInfoCommitTime)
    relevantSourceDirty.set(buildInfoDirty)
    outputDirectory.set(layout.buildDirectory.dir("generated/buildinfo/commonMain/kotlin"))
}

val verifyBuildInfoReproducibility =
    tasks.register<VerifyBuildInfoTask>("verifyBuildInfoReproducibility") {
        group = "verification"
        description = "Verifies that generated BuildInfo contains only stable source provenance."
        dependsOn(generateBuildInfo)
        generatedFile.set(
            generateBuildInfo.flatMap { task ->
                task.outputDirectory.file("dev/p2pkit/core/BuildInfo.kt")
            },
        )
        sourceCommit.set(buildInfoGitCommit)
        sourceCommitTime.set(buildInfoCommitTime)
        relevantSourceDirty.set(buildInfoDirty)
    }

tasks.named("check") {
    dependsOn(verifyBuildInfoReproducibility)
}

// Native has no classpath resource loader. Transcribe the same committed bytes
// into test-only literals for every target, without regenerating their values.
val generateWireGoldens = tasks.register<GenerateWireGoldensTask>("generateWireGoldens") {
    fixtureDirectory.set(layout.projectDirectory.dir("src/commonTest/resources/wire-goldens"))
    outputDirectory.set(layout.buildDirectory.dir("generated/wire-goldens/commonTest/kotlin"))
}

kotlin {
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation()

    jvmToolchain(17)
    // Kotlin 2.4 defaults JVM module names to `<group>:<project>`. Preserve
    // the published META-INF/p2p-core.kotlin_module identity used by rc2.
    jvm {
        compilerOptions.moduleName.set(project.name)
    }

    android {
        // Android KMP also emits JVM-style module metadata. Keep the rc2 name.
        compilerOptions.moduleName.set(project.name)
        namespace = "dev.p2pkit.core"
        compileSdk = libs.versions.android.compileSdk.get().toInt()
        minSdk = libs.versions.android.minSdk.get().toInt()
        withHostTest { }
    }

    // Core types compile for iOS; the iOS LAN/TCP transport (Bonjour +
    // Network.framework) ships in :p2p-transport-lan's appleMain source set.
    val iosMinimumVersion = providers.gradleProperty("IOS_MIN_VERSION").get()
    require(iosMinimumVersion.matches(Regex("[0-9]+\\.[0-9]+"))) {
        "IOS_MIN_VERSION must be a major.minor version"
    }
    val iosMinimumVersionOverride =
        "-Xoverride-konan-properties=minVersion.ios=$iosMinimumVersion"
    listOf(iosX64(), iosArm64(), iosSimulatorArm64()).forEach { target ->
        // Kotlin 2.4 raises the default iOS floor to 15. Apply the documented
        // Kotlin/Native override to every linked test/framework binary so the
        // repository's iOS 14 compatibility contract remains explicit.
        target.binaries.configureEach {
            freeCompilerArgs += iosMinimumVersionOverride
        }
    }

    applyDefaultHierarchyTemplate()
    sourceSets {
        val jvmAndroidMain = create("jvmAndroidMain") { dependsOn(commonMain.get()) }
        jvmMain { dependsOn(jvmAndroidMain) }
        androidMain { dependsOn(jvmAndroidMain) }
        commonMain {
            kotlin.srcDir(generateBuildInfo)
            dependencies {
                api(libs.kotlinx.coroutines.core)
                implementation(libs.kotlinx.serialization.json)
                implementation(libs.cryptography.core)
                api(libs.kotlinx.io.core)
            }
        }
        jvmMain.dependencies {
            implementation(libs.cryptography.provider.jdk)
            implementation(libs.bouncycastle.provider)
        }
        androidMain.dependencies {
            implementation(libs.cryptography.provider.jdk)
            implementation(libs.bouncycastle.provider)
        }
        getByName("androidHostTest").dependencies {
            implementation(kotlin("test"))
            implementation(libs.robolectric.runner)
        }
        iosMain.dependencies {
            implementation(libs.cryptography.provider.cryptokit)
        }
        commonTest {
            kotlin.srcDir(generateWireGoldens)
            dependencies {
                implementation(kotlin("test"))
                implementation(libs.kotlinx.coroutines.test)
            }
        }
    }
}

// AGP 9.3 copies KMP source roots as plain files; its lint inputs also exclude
// variant-API generated entries. Neither path retains the commonTest producer.
// Give the two host-test lint consumers a real dependency (not mustRunAfter),
// without adding test fixtures to production sources or disabling lint.
tasks.matching {
    it.name == "generateAndroidHostTestLintModel" || it.name == "lintAnalyzeAndroidHostTest"
}.configureEach {
    dependsOn(generateWireGoldens)
}

// Keep the supplemental BCV view alongside Kotlin's built-in Android dump.
// Feed it from the compiler's declared output; flatMap retains producer
// ownership if Kotlin relocates that output.
val compileAndroidMain = tasks.named<KotlinCompile>("compileAndroidMain")
tasks.named<KotlinApiBuildTask>("buildAndroidAbi") {
    inputClassesDirs.from(compileAndroidMain.flatMap { it.destinationDirectory })
}

// Resolve the pinned pre-instrumented Robolectric SDK 35 jar through Gradle's
// locked/verified dependency graph so Android host tests run completely offline.
val robolectricSdk35 = configurations.create("robolectricSdk35") {
    isCanBeConsumed = false
    isCanBeResolved = true
    isTransitive = false
    dependencies.add(project.dependencies.create(libs.robolectric.sdk35.get()))
}
val prepareRobolectricSdks = tasks.register<Sync>("prepareRobolectricSdks") {
    from(robolectricSdk35)
    into(layout.buildDirectory.dir("robolectric-sdks"))
}

// Run Android-source-set host suites (including offline Robolectric SDK 35
// storage suites); common tests run in full on JVM and the iOS simulator instead.
tasks.withType<Test>().configureEach {
    if (name == "testAndroidHostTest") {
        filter {
            includeTestsMatching("*AndroidHostTest")
            isFailOnNoMatchingTests = true
        }
        dependsOn(prepareRobolectricSdks)
        // Task dependencies alone do not invalidate a cached Test result when an
        // SDK changes: the framework JAR bytes must also be explicit test inputs.
        inputs.files(robolectricSdk35)
            .withPropertyName("robolectricFrameworks")
            .withNormalizer(ClasspathNormalizer::class.java)
        // Robolectric must not download unchecked runtime JARs outside Gradle.
        systemProperty("robolectric.offline", "true")
        systemProperty("robolectric.usePreinstrumentedJars", "true")
        val robolectricDir = prepareRobolectricSdks.map { it.destinationDir }
        val temporaryFiles = layout.buildDirectory.dir("host-test-tmp")
        jvmArgumentProviders.add(
            CommandLineArgumentProvider {
                listOf(
                    "-Drobolectric.dependency.dir=${robolectricDir.get().absolutePath}",
                    "-Djava.io.tmpdir=${temporaryFiles.get().asFile.absolutePath}",
                )
            }
        )
        doFirst {
            val directory = temporaryFiles.get().asFile
            check(directory.isDirectory || directory.mkdirs()) {
                "Cannot create host-test temporary directory"
            }
        }
        maxParallelForks = 1
        maxHeapSize = "1g"
        timeout.set(Duration.ofMinutes(4))
    }
}

// Exclude the broker-driven iOS independent secure-v2 interop suite from default
// Gradle KotlinNativeTest tasks; scripts/darwinkit-ios-linux.sh launches the
// Python interop broker and invokes test.kexe directly inside x86sim.
tasks.withType<KotlinNativeTest>().configureEach {
    filter.excludeTestsMatching("dev.p2pkit.core.security.IosIndependentSecureV2PeerInteropTest")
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

// Maven publishing (fixes no-publishing-plugin / no-pom-metadata). The KMP +
// Android-KMP-library plugins auto-create the per-target publications once
// `maven-publish` is applied; group/version come from the root `allprojects`
// block (io.github.p2pkit / VERSION_NAME). We enrich the POM here so artifacts carry
// the metadata Maven Central requires. Signing is wired centrally in the root
// build (conditional on a PGP key being supplied), so local `publishToMavenLocal`
// stays keyless while a Central release just sets the signing properties.
publishing {
    publications.withType<MavenPublication>().configureEach {
        pom {
            name.set("P2pKit ${project.name}")
            description.set("P2pKit — cross-platform peer-to-peer local-network library (Android, iOS, JVM/desktop).")
            P2pPomMetadata.configure(this)
        }
    }
}
