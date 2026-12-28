package dev.p2pkit.transport.lan

import java.net.JarURLConnection
import java.net.URL
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest

/**
 * Opt-in installed macOS bundle native admission policies:
 * - [DEVELOPMENT_POLICY] (`development-adhoc-v1`): checksum-bound ad-hoc development bundles.
 * - [DEVELOPER_ID_POLICY] (`developer-id-v1`): Apple Developer ID Application + Hardened Runtime
 *   bundles where outer `.app` and nested `libp2pkit_lan_socket.dylib` share the same verified
 *   Apple TeamIdentifier (optionally pinned via [EXPECTED_TEAM_ID_PROPERTY]).
 * Root/admin installation is an explicit trust boundary. This never weakens the private producer verifier.
 */
internal object MacLanInstalledBundle {
    const val POLICY_PROPERTY = "dev.p2pkit.lan.macos.installedPolicy"
    const val DEVELOPMENT_POLICY = "development-adhoc-v1"
    const val DEVELOPER_ID_POLICY = "developer-id-v1"
    const val EXPECTED_TEAM_ID_PROPERTY = "dev.p2pkit.lan.macos.expectedTeamId"
    const val NATIVE_RELATIVE = "Contents/app/resources/p2pkit-native/macos-arm64"

    private const val TEAM_ID_PATTERN = "[A-Z0-9]{10}"
    private const val DEVELOPER_ID_AUTHORITY_PREFIX = "Developer ID Application: "
    private const val DEVELOPER_ID_INTERMEDIATE_AUTHORITY = "Developer ID Certification Authority"
    private const val APPLE_ROOT_AUTHORITY = "Apple Root CA"
    private const val CODESIGN_FLAG_ADHOC = 0x2L
    private const val CODESIGN_FLAG_HARDENED_RUNTIME = 0x10000L

    fun currentExecutable(): Path = Path.of(checkNotNull(ProcessHandle.current().info().command().orElse(null)) {
        "Cannot establish the actual application executable"
    })

    fun bundleDirectory(executable: Path): Path {
        canonical(executable)
        check(executable.parent?.fileName.toString() == "MacOS" &&
            executable.parent?.parent?.fileName.toString() == "Contents") { "Not a packaged application launcher" }
        return checkNotNull(executable.parent?.parent?.parent).also {
            check(it.fileName.toString().endsWith(".app")) { "Not an application bundle" }
        }
    }

    fun nativeDirectory(executable: Path): Path = bundleDirectory(executable).resolve(NATIVE_RELATIVE)

    /** Testable file/signature preflight for [DEVELOPMENT_POLICY]; never loads the candidate dylib. */
    fun verify(
        executable: Path,
        codeSource: URL,
        manifestResource: URL,
        trusted: ByteArray,
        expectedSource: String,
        command: (List<String>) -> String = ::runCommand,
    ): MacLanArtifact {
        check(System.getProperty("os.name") == "Mac OS X" &&
            System.getProperty("os.arch") in setOf("aarch64", "arm64"))
        val bundle = bundleDirectory(executable)
        val directory = nativeDirectory(executable)
        check(codeSource.protocol == "file")
        val codeJar = Path.of(codeSource.toURI())
        check(manifestResource.protocol == "jar") { "Installed manifest must belong to a bundle JAR" }
        val connection = manifestResource.openConnection() as? JarURLConnection
            ?: error("Not a JAR manifest resource")
        connection.useCaches = false
        check(connection.jarFileURL.protocol == "file" && connection.entryName == MacLanNativeLoader.RESOURCE)
        val manifestJar = Path.of(connection.jarFileURL.toURI())
        for (jar in listOf(codeJar, manifestJar)) {
            canonical(jar)
            check(jar.parent == bundle.resolve("Contents/app") && jar.fileName.toString().endsWith(".jar")) {
                "Native authority is outside the actual executable's application bundle"
            }
        }
        val uid = command(listOf("/usr/bin/id", "-u")).trim().toLongOrNull()
        check(uid != null && uid >= 0)
        val files = listOf(executable, codeJar, manifestJar, bundle.resolve("Contents/Info.plist"),
            directory.resolve("macos-tcp.properties"), directory.resolve("libp2pkit_lan_socket.dylib"))
        val checkedDirectories = linkedSetOf<Path>()
        for (file in files) {
            canonical(file)
            check(file.startsWith(bundle))
            var ancestor = file.parent
            while (ancestor != null) {
                if (checkedDirectories.add(ancestor)) verifyDirectory(ancestor, uid, bundle)
                ancestor = ancestor.parent
            }
            regularFile(file, uid)
        }
        // POSIX bits do not describe allow ACLs. Reject every allow ACL rather than infer effective permissions.
        val acl = command(listOf("/bin/ls", "-lde", "--") + (checkedDirectories + files).map(Path::toString))
        verifyAclListing(acl, (checkedDirectories + files).map(Path::toString).toSet())
        val verified = MacLanArtifact.verifyPinnedFiles(directory, trusted, expectedSource) { regularFile(it, uid) }
        // Verify the complete resource seal and nested code, not only a conveniently signed dylib.
        command(listOf("/usr/bin/codesign", "--verify", "--strict", "--deep", "--all-architectures", bundle.toString()))
        requireAdHoc(command(listOf("/usr/bin/codesign", "--display", "--verbose=4", bundle.toString())))
        command(listOf("/usr/bin/codesign", "--verify", "--strict", "--all-architectures", verified.library.toString()))
        requireAdHoc(command(listOf("/usr/bin/codesign", "--display", "--verbose=4", verified.library.toString())))
        return verified
    }

    /**
     * Testable file/signature preflight for [DEVELOPER_ID_POLICY]; never loads the candidate dylib.
     * Supports Developer ID Application–signed, Hardened Runtime bundles (including notarized apps
     * that re-sign the bundled dylib with their own Developer ID certificate).
     */
    fun verifyDeveloperId(
        executable: Path,
        codeSource: URL,
        expectedSource: String,
        expectedTeamId: String? = null,
        manifestResource: URL? = null,
        trusted: ByteArray? = null,
        command: (List<String>) -> String = ::runCommand,
    ): MacLanArtifact {
        check(System.getProperty("os.name") == "Mac OS X" &&
            System.getProperty("os.arch") in setOf("aarch64", "arm64"))
        if (expectedTeamId != null) {
            check(expectedTeamId.matches(Regex(TEAM_ID_PATTERN))) {
                "Expected Developer ID TeamIdentifier must be 10 uppercase alphanumeric characters"
            }
        }
        val bundle = bundleDirectory(executable)
        val directory = nativeDirectory(executable)
        check(codeSource.protocol == "file")
        val codeJar = Path.of(codeSource.toURI())
        canonical(codeJar)
        val allowedJarParents = setOf(bundle.resolve("Contents/app"), bundle.resolve("Contents/Java"))
        check(codeJar.parent in allowedJarParents && codeJar.fileName.toString().endsWith(".jar")) {
            "Native authority is outside the actual executable's application bundle"
        }
        val dylib = directory.resolve("libp2pkit_lan_socket.dylib")
        val files = mutableListOf(executable, codeJar, bundle.resolve("Contents/Info.plist"), dylib)
        val hasManifest = manifestResource != null && trusted != null &&
            Files.exists(directory.resolve("macos-tcp.properties"), NOFOLLOW_LINKS)
        if (hasManifest) {
            check(manifestResource.protocol == "jar") { "Installed manifest must belong to a bundle JAR" }
            val connection = manifestResource.openConnection() as? JarURLConnection
                ?: error("Not a JAR manifest resource")
            connection.useCaches = false
            check(connection.jarFileURL.protocol == "file" && connection.entryName == MacLanNativeLoader.RESOURCE)
            val manifestJar = Path.of(connection.jarFileURL.toURI())
            canonical(manifestJar)
            check(manifestJar.parent in allowedJarParents && manifestJar.fileName.toString().endsWith(".jar")) {
                "Native manifest authority is outside the actual executable's application bundle"
            }
            files.add(manifestJar)
            files.add(directory.resolve("macos-tcp.properties"))
        }
        val uid = command(listOf("/usr/bin/id", "-u")).trim().toLongOrNull()
        check(uid != null && uid >= 0)
        val checkedDirectories = linkedSetOf<Path>()
        for (file in files) {
            canonical(file)
            check(file.startsWith(bundle))
            var ancestor = file.parent
            while (ancestor != null) {
                if (checkedDirectories.add(ancestor)) verifyDirectory(ancestor, uid, bundle)
                ancestor = ancestor.parent
            }
            regularFile(file, uid)
        }
        val acl = command(listOf("/bin/ls", "-lde", "--") + (checkedDirectories + files).map(Path::toString))
        verifyAclListing(acl, (checkedDirectories + files).map(Path::toString).toSet())
        val verified = if (hasManifest) {
            MacLanArtifact.verifyPinnedFiles(directory, trusted, expectedSource) {
                regularFile(it, uid)
            }
        } else {
            verifySignedArm64Dylib(dylib, expectedSource) { regularFile(it, uid) }
        }
        val bundleTeamId = requireDeveloperId(
            command(listOf("/usr/bin/codesign", "--display", "--verbose=4", bundle.toString())),
            expectedTeamId = expectedTeamId,
        )
        val requirement = developerIdRequirement(bundleTeamId)
        command(
            listOf(
                "/usr/bin/codesign", "--verify", "--strict", "--deep", "--all-architectures",
                "-R", requirement, bundle.toString(),
            ),
        )
        requireDeveloperId(
            command(listOf("/usr/bin/codesign", "--display", "--verbose=4", verified.library.toString())),
            expectedTeamId = bundleTeamId,
        )
        command(
            listOf(
                "/usr/bin/codesign", "--verify", "--strict", "--all-architectures",
                "-R", requirement, verified.library.toString(),
            ),
        )
        return verified
    }

    internal fun developerIdRequirement(teamId: String): String {
        check(teamId.matches(Regex(TEAM_ID_PATTERN))) {
            "Expected Developer ID TeamIdentifier must be 10 uppercase alphanumeric characters"
        }
        return "=anchor apple generic and " +
            "certificate 1[field.1.2.840.113635.100.6.2.6] exists and " +
            "certificate leaf[field.1.2.840.113635.100.6.1.13] exists and " +
            "certificate leaf[subject.OU] = \"$teamId\""
    }

    internal fun verifySignedArm64Dylib(
        file: Path,
        expectedSource: String,
        secureFile: (Path) -> Unit,
    ): MacLanArtifact {
        check(expectedSource.matches(Regex("[a-f0-9]{40}")))
        secureFile(file)
        val size = Files.size(file)
        check(size in 32..4_194_304) { "Native library size out of bounds" }
        val bytes = Files.readAllBytes(file)
        val header = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        check(header.int == 0xfeedfacf.toInt() && header.int == 0x0100000c) {
            "Native file is not an ARM64 Mach-O binary"
        }
        header.int // CPU subtype may be ARM64_ALL.
        check(header.int == 6) { "Native file is not an ARM64 Mach-O dylib" }
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        val key = checkNotNull(
            Files.readAttributes(file, java.nio.file.attribute.BasicFileAttributes::class.java, NOFOLLOW_LINKS)
                .fileKey(),
        )
        return MacLanArtifact(file, expectedSource, tree = "", key = key, digest = digest)
    }

    internal fun verifyAclListing(listing: String, expected: Set<String>) {
        val headers = mutableSetOf<String>()
        var hasHeader = false
        for (line in listing.lineSequence().filter { it.isNotEmpty() }) {
            if (line.first().isWhitespace()) {
                check(hasHeader && line.matches(Regex("\\s+[0-9]+: .+ deny .+")) && " allow " !in line) {
                    "Installed native ancestry has an unsupported ACL"
                }
            } else {
                check(line.matches(Regex("[d-][rwxStTs-]{9}[+@ ]\\s+.+"))) { "Invalid ACL listing header" }
                val matches = expected.filter { line.endsWith(" $it") }
                check(matches.size == 1 && headers.add(matches.single())) { "Unexpected ACL listing path" }
                hasHeader = true
            }
        }
        check(expected.isNotEmpty() && headers == expected) { "Incomplete ACL ancestry inspection" }
    }

    internal fun requireAdHoc(metadata: String) {
        val fields = metadata.lineSequence().filter { '=' in it }
            .map { it.substringBefore('=') to it.substringAfter('=') }.toList()
        check(fields.count { it.first == "Signature" } == 1 &&
            fields.single { it.first == "Signature" }.second == "adhoc")
        check(fields.count { it.first == "TeamIdentifier" } == 1 &&
            fields.single { it.first == "TeamIdentifier" }.second == "not set")
        val flags = Regex("(?m)^CodeDirectory .* flags=0x([0-9a-fA-F]+)(?:\\([^\\r\\n]*\\))? ")
            .findAll(metadata).toList()
        check(flags.size == 1 && (flags.single().groupValues[1].toLong(16) and CODESIGN_FLAG_ADHOC) != 0L) {
            "Installed development policy requires an explicit ad-hoc signature"
        }
    }

    /**
     * Requires a genuine Apple Developer ID Application signature with Hardened Runtime,
     * rejecting ad-hoc signatures, missing/ambiguous TeamIdentifiers, and mismatched Team IDs.
     */
    internal fun requireDeveloperId(metadata: String, expectedTeamId: String? = null): String {
        if (expectedTeamId != null) {
            check(expectedTeamId.matches(Regex(TEAM_ID_PATTERN))) {
                "Expected Developer ID TeamIdentifier must be 10 uppercase alphanumeric characters"
            }
        }
        val fields = metadata.lineSequence().filter { '=' in it }
            .map { it.substringBefore('=') to it.substringAfter('=') }.toList()
        val signatures = fields.filter { it.first == "Signature" }.map { it.second }
        check(signatures.isEmpty()) {
            "Installed Developer ID policy rejects ad-hoc or unsigned Signature= entries"
        }
        val signatureSizes = Regex("(?m)^Signature size=([1-9][0-9]*)$").findAll(metadata).toList()
        check(signatureSizes.size == 1) {
            "Installed Developer ID policy requires a single positive CMS Signature size"
        }
        val teamIds = fields.filter { it.first == "TeamIdentifier" }.map { it.second }
        check(teamIds.size == 1) { "Installed Developer ID policy requires a single TeamIdentifier" }
        val teamId = teamIds.single()
        check(teamId.matches(Regex(TEAM_ID_PATTERN))) {
            "Installed Developer ID policy requires a valid 10-character Apple TeamIdentifier"
        }
        if (expectedTeamId != null) {
            check(teamId == expectedTeamId) { "Installed Developer ID TeamIdentifier mismatch" }
        }
        val authorities = fields.filter { it.first == "Authority" }.map { it.second }
        val validChain = authorities.size == 3 &&
            authorities[0].startsWith(DEVELOPER_ID_AUTHORITY_PREFIX) &&
            authorities[0].length > DEVELOPER_ID_AUTHORITY_PREFIX.length &&
            authorities[1] == DEVELOPER_ID_INTERMEDIATE_AUTHORITY &&
            authorities[2] == APPLE_ROOT_AUTHORITY
        check(validChain) {
            "Installed Developer ID policy requires a 3-certificate Apple Developer ID Application chain"
        }
        val flags = Regex("(?m)^CodeDirectory .* flags=0x([0-9a-fA-F]+)(?:\\([^\\r\\n]*\\))? ")
            .findAll(metadata).toList()
        check(flags.size == 1) { "Installed Developer ID policy requires a single CodeDirectory flags entry" }
        val bits = flags.single().groupValues[1].toLong(16)
        check((bits and CODESIGN_FLAG_ADHOC) == 0L) {
            "Installed Developer ID policy rejects ad-hoc CodeDirectory flags"
        }
        check((bits and CODESIGN_FLAG_HARDENED_RUNTIME) != 0L) {
            "Installed Developer ID policy requires Hardened Runtime"
        }
        return teamId
    }

    internal fun allowedDirectory(path: Path, owner: Long, group: Long, mode: Int, uid: Long, bundle: Path): Boolean {
        if (owner != 0L && owner != uid || mode and 0xe00 != 0) return false
        if (mode and 0b10010 == 0) return true
        // Only this exact OS installation directory can delegate replacement to the built-in admin group.
        return path == Path.of("/Applications") && !path.startsWith(bundle) && owner == 0L && group == 80L &&
            mode and 0xfff == 0x1fd // 0775; no special bits, world write, or generalized group-write exception.
    }

    private fun verifyDirectory(path: Path, uid: Long, bundle: Path) {
        check(!Files.isSymbolicLink(path) && Files.isDirectory(path, NOFOLLOW_LINKS))
        check(allowedDirectory(path, unix(path, "uid"), unix(path, "gid"), unix(path, "mode").toInt(), uid, bundle)) {
            "Installed native ancestor ownership or permissions are unsafe"
        }
    }

    private fun regularFile(path: Path, uid: Long) {
        check(!Files.isSymbolicLink(path) && Files.isRegularFile(path, NOFOLLOW_LINKS))
        check(unix(path, "uid") in setOf(0L, uid) && unix(path, "nlink") == 1L)
        check(unix(path, "mode").toInt() and (0b10010 or 0xe00) == 0) {
            "Installed native file is group/world writable"
        }
    }

    private fun canonical(path: Path) {
        check(path.isAbsolute && path.normalize() == path && path.toString().none { it.isISOControl() })
    }

    private fun unix(path: Path, key: String): Long =
        (Files.getAttribute(path, "unix:$key", NOFOLLOW_LINKS) as Number).toLong()

    /** Fixed system tools only; the bounded executor owns every owned process/stream cleanup path. */
    private fun runCommand(arguments: List<String>): String {
        check(arguments.first() in setOf("/usr/bin/id", "/bin/ls", "/usr/bin/codesign"))
        val process = ProcessBuilder(arguments).redirectErrorStream(true).apply {
            environment().clear()
            environment()["LC_ALL"] = "C"
            environment()["PATH"] = "/usr/bin:/bin"
        }.start()
        return MacLanVerificationCommand.collect(process)
    }
}
