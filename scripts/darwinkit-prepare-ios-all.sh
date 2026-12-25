#!/usr/bin/env bash
# Prepare a unified multi-target (ios_arm64 + ios_simulator_arm64 + ios_x64)
# DarwinKit Linux cross-compilation environment and wire it into GRADLE_USER_HOME
# so every Gradle invocation (ABI checks, publishing, signed bundles, XCFramework,
# and isolated consumers) runs natively on ubuntu-24.04 with zero macOS runners.
set -euo pipefail
umask 077

darwinkit_src="${1:?Usage: darwinkit-prepare-ios-all.sh <darwinkit_src_dir> <work_dir>}"
work="${2:?Missing work directory}"
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
kotlin_version="${KOTLIN_VERSION:-2.4.20}"
ios_min="${IOS_MIN:-14.0}"
xcode_app="${XCODE_APP:-/mnt/darwinkit/Xcode.app}"
llvm_home="${LLVM_HOME:-/usr/lib/llvm-20}"
gradle_home="${GRADLE_USER_HOME:-$HOME/.gradle}"

base="${darwinkit_src}/integrations/kotlin-linux-apple"
test -d "$base"
test -d "$xcode_app/Contents/Developer"

dev="$xcode_app/Contents/Developer"
device_sdk="$(find "$dev/Platforms/iPhoneOS.platform/Developer/SDKs" -maxdepth 1 -name 'iPhoneOS[0-9]*.sdk' | sort -V | tail -1)"
sim_sdk="$(find "$dev/Platforms/iPhoneSimulator.platform/Developer/SDKs" -maxdepth 1 -name 'iPhoneSimulator[0-9]*.sdk' | sort -V | tail -1)"
macos_sdk="$(find "$dev/Platforms/MacOSX.platform/Developer/SDKs" -maxdepth 1 -name 'MacOSX[0-9]*.sdk' | sort -V | tail -1)"
test -d "$device_sdk"
test -d "$sim_sdk"
test -d "$macos_sdk"

mkdir -p "$work/tc" "$work/konan-data" "$work/bin" "$work/patch-build"

# DarwinKit v1.2.0+ natively supports XTOOL_KONAN_TARGET=all_ios and
# XTOOL_KONAN_TARGETS=ios_arm64,ios_simulator_arm64,ios_x64 in kotlin-2.4.20.patch.
# However, DarwinKit v1.2.0's patch enables iOS targets on BOTH LINUX_X64 and
# MINGW_X64 in HostManager.enabledByHost. Because MACOS_X64 and MACOS_ARM64 also
# enable Apple targets, KGP's targetsEnabledOnAllHosts (intersection across all
# enabledByHost values) would then include iOS targets, causing KGP to treat
# iosMain as non-host-specific and omit all 9 iOS *-metadata.jar publications
# (issue #614). Keep MINGW_X64 at commonTargets on this Linux host so KGP
# publishes the canonical macOS-identical Maven Central artifact set.
konan_target="$(python3 - "$base/kotlin-${kotlin_version}.patch" <<'PY_PATCH'
from pathlib import Path
import sys

patch_path = Path(sys.argv[1])
text = patch_path.read_text(encoding="utf-8")
if '"all_ios"' in text:
    mingw_hunk = '''+        MINGW_X64 to commonTargets + ((System.getenv("XTOOL_KONAN_TARGETS")?.takeIf { it.isNotBlank() }
+            ?: System.getenv("XTOOL_KONAN_TARGET"))
+            ?.split(',')
+            ?.flatMap {
+                when (it.trim()) {
+                    "ios_arm64" -> listOf(IOS_ARM64)
+                    "ios_simulator_arm64" -> listOf(IOS_SIMULATOR_ARM64)
+                    "ios_x64" -> listOf(IOS_X64)
+                    "all_ios" -> listOf(IOS_ARM64, IOS_SIMULATOR_ARM64, IOS_X64)
+                    else -> emptyList()
+                }
+            }?.toSet() ?: emptySet()),'''
    if mingw_hunk in text:
        text = text.replace(mingw_hunk, "+        MINGW_X64 to commonTargets,", 1)
        assert "@@ -76,8 +76,30 @@" in text, "Expected HostManager hunk header in DarwinKit v1.2.0+ patch"
        text = text.replace("@@ -76,8 +76,30 @@", "@@ -76,8 +76,19 @@", 1)
        patch_path.write_text(text, encoding="utf-8")
    else:
        assert "+        MINGW_X64 to commonTargets," in text, \
            "Expected HostManager MINGW_X64 hunk in DarwinKit v1.2.0+ patch"
    print("all_ios")
elif '"ios_all"' in text:
    print("ios_all")
else:
    old_hm = '''+        LINUX_X64 to when (System.getenv("XTOOL_KONAN_TARGET")) {
+            "ios_arm64" -> commonTargets + IOS_ARM64
+            "ios_simulator_arm64" -> commonTargets + IOS_SIMULATOR_ARM64
+            "ios_x64" -> commonTargets + IOS_X64
+            else -> commonTargets
+        },'''
    new_hm = '''+        LINUX_X64 to when (System.getenv("XTOOL_KONAN_TARGET")) {
+            "ios_all" -> commonTargets + IOS_ARM64 + IOS_SIMULATOR_ARM64 + IOS_X64
+            "ios_arm64" -> commonTargets + IOS_ARM64
+            "ios_simulator_arm64" -> commonTargets + IOS_SIMULATOR_ARM64
+            "ios_x64" -> commonTargets + IOS_X64
+            else -> commonTargets
+        },'''
    assert old_hm in text, "Expected HostManager LINUX_X64 hunk in DarwinKit patch"
    text = text.replace(old_hm, new_hm, 1)
    text = text.replace("@@ -76,8 +76,18 @@", "@@ -76,8 +76,19 @@", 1)

    old_apple = '''+    private val usesXtool: Boolean
+        get() = (HostManager.host == KonanTarget.LINUX_X64 || HostManager.host == KonanTarget.MINGW_X64) &&
+                target.name == System.getenv("XTOOL_KONAN_TARGET") &&
+                (target == KonanTarget.IOS_ARM64 || target == KonanTarget.IOS_SIMULATOR_ARM64 ||
+                 target == KonanTarget.IOS_X64)'''
    new_apple = '''+    private val usesXtool: Boolean
+        get() = (HostManager.host == KonanTarget.LINUX_X64 || HostManager.host == KonanTarget.MINGW_X64) &&
+                (System.getenv("XTOOL_KONAN_TARGET") == "ios_all" || target.name == System.getenv("XTOOL_KONAN_TARGET")) &&
+                (target == KonanTarget.IOS_ARM64 || target == KonanTarget.IOS_SIMULATOR_ARM64 ||
+                 target == KonanTarget.IOS_X64)'''
    assert old_apple in text, "Expected Apple.kt usesXtool hunk in DarwinKit patch"
    text = text.replace(old_apple, new_apple, 1)
    patch_path.write_text(text, encoding="utf-8")
    print("ios_all")
PY_PATCH
)"

KOTLIN_VERSION="$kotlin_version" XTOOL_WORK="$work/patch-build" \
  bash "$base/scripts/build-fast.sh"
cp "$work/patch-build/patched-utils.jar" "$work/patched-utils.jar"

bash "${darwinkit_src}/qualification/scripts/setup/xtool-linker.sh" "$work/tc/darwin-toolset"

setup_apple_tc() {
  local name="$1" sdk="$2" swift_plat="$3"
  local tc="$work/tc/apple-${name}"
  LD64_LLD="$work/tc/darwin-toolset/bin/ld64.lld" bash "$base/scripts/toolchain.sh" \
    "$tc" "$llvm_home" "$dev/Toolchains/XcodeDefault.xctoolchain/usr"
  # Rewrite hardcoded /Applications/Xcode.app paths emitted by Swift-interop klibs
  # and search the staged SDK & toolchain Swift runtime library paths.
  cat > "$tc/bin/ld" <<EOF
#!/usr/bin/env bash
set -euo pipefail
args=()
for a in "\$@"; do
  a="\${a//\/Applications\/Xcode.app/$xcode_app}"
  args+=("\$a")
done
exec "$work/tc/darwin-toolset/bin/ld64.lld" "\${args[@]}" \
  -L"$sdk/usr/lib/swift" \
  -L"$tc/lib/swift/$swift_plat"
EOF
  chmod 755 "$tc/bin/ld"
}

setup_apple_tc iphoneos "$device_sdk" iphoneos
setup_apple_tc iphonesim "$sim_sdk" iphonesimulator

export DARWINKIT_SRC_DIR="$darwinkit_src"
export KOTLIN_VERSION="$kotlin_version"
export XTOOL_WORK="$work"
export XTOOL_KONAN_TARGET="$konan_target"
export XTOOL_KONAN_TARGETS="ios_arm64,ios_simulator_arm64,ios_x64"
export XTOOL_IOS_DEVICE_SDK="$device_sdk"
export XTOOL_IOS_SIM_SDK="$sim_sdk"
export XTOOL_MACOS_SDK="$macos_sdk"
export APPLE_TOOLCHAIN_IPHONEOS="$work/tc/apple-iphoneos"
export APPLE_TOOLCHAIN_IPHONESIM="$work/tc/apple-iphonesim"
export LD64_LLD="$work/tc/darwin-toolset/bin/ld64.lld"
export LLVM_HOME="$llvm_home"
export KONAN_DATA_DIR="$work/konan-data"
export IOS_MIN="$ios_min"

python3 -B "$repo_root/scripts/darwinkit_prepare_multi_kn.py"

# Provide xcodebuild, lipo, install_name_tool, and PlistBuddy shims so KGP's
# FatFrameworkTask and XCFrameworkTask execute natively on ubuntu-24.04.
cp "$repo_root/scripts/darwinkit-xcodebuild-shim.py" "$work/bin/xcodebuild"
chmod 755 "$work/bin/xcodebuild"
ln -sf "$llvm_home/bin/llvm-lipo" "$work/bin/lipo"
if [[ -x "$llvm_home/bin/llvm-install-name-tool" ]]; then
  ln -sf "$llvm_home/bin/llvm-install-name-tool" "$work/bin/install_name_tool"
fi
if command -v sudo >/dev/null 2>&1; then
  sudo ln -sf "$work/bin/xcodebuild" /usr/bin/xcodebuild
  sudo ln -sf "$llvm_home/bin/llvm-lipo" /usr/bin/lipo
  sudo install -d -m 755 /usr/libexec
  sudo install -m 755 "$repo_root/scripts/darwinkit-plistbuddy-shim.py" /usr/libexec/PlistBuddy
fi

# Wire init script and Kotlin/Native properties into GRADLE_USER_HOME so every
# Gradle invocation (including isolated consumers and bundle scripts) inherits them.
mkdir -p "$gradle_home/init.d"
cp "$repo_root/scripts/darwinkit-ios-all.init.gradle" "$gradle_home/init.d/darwinkit-ios-all.gradle"
cat > "$gradle_home/darwinkit-ios-all.properties" <<EOF
kotlin.native.home=$work/kn
kotlin.native.cacheKind=none
kotlin.native.binary.enableDebugTransparentStepping=false
kotlin.native.disableCompilerDaemon=true
kotlin.native.jvmArgs=-Xmx4g
kotlin.disableSwiftPMImport=true
EOF
touch "$gradle_home/gradle.properties"
grep -Fv 'kotlin.native.home=' "$gradle_home/gradle.properties" \
  | grep -Fv 'kotlin.native.cacheKind=' \
  | grep -Fv 'kotlin.native.binary.enableDebugTransparentStepping=' \
  | grep -Fv 'kotlin.native.disableCompilerDaemon=' \
  | grep -Fv 'kotlin.native.jvmArgs=' \
  | grep -Fv 'kotlin.disableSwiftPMImport=' \
  > "$gradle_home/gradle.properties.tmp" || true
cat "$gradle_home/gradle.properties.tmp" "$gradle_home/darwinkit-ios-all.properties" > "$gradle_home/gradle.properties"
rm -f "$gradle_home/gradle.properties.tmp" "$gradle_home/darwinkit-ios-all.properties"

if [[ -n "${GITHUB_PATH:-}" ]]; then
  echo "$work/bin" >> "$GITHUB_PATH"
fi

if [[ -n "${GITHUB_ENV:-}" ]]; then
  {
    echo "DARWINKIT_IOS_ALL_ACTIVE=1"
    echo "DARWINKIT_PATCHED_UTILS_JAR=$work/patched-utils.jar"
    echo "DARWINKIT_KN_HOME=$work/kn"
    echo "DARWINKIT_INIT_GRADLE=$gradle_home/init.d/darwinkit-ios-all.gradle"
    echo "KOTLIN_VERSION=$kotlin_version"
    echo "CLANG_RESOURCE_DIR=$work/tc/apple-iphonesim/lib/swift/clang"
    echo "XTOOL_WORK=$work"
    echo "XTOOL_KONAN_TARGET=$konan_target"
    echo "XTOOL_KONAN_TARGETS=ios_arm64,ios_simulator_arm64,ios_x64"
    echo "XTOOL_IOS_DEVICE_SDK=$device_sdk"
    echo "XTOOL_IOS_SIM_SDK=$sim_sdk"
    echo "XTOOL_MACOS_SDK=$macos_sdk"
    echo "XTOOL_APPLE_SDKROOT=$sim_sdk"
    echo "SDKROOT=$sim_sdk"
    echo "LD64_LLD=$work/tc/darwin-toolset/bin/ld64.lld"
    echo "LLVM_HOME=$llvm_home"
    echo "KONAN_DATA_DIR=$work/konan-data"
    echo "IOS_MIN=$ios_min"
  } >> "$GITHUB_ENV"
fi

echo "PASS: DarwinKit multi-target iOS overlay ready at $work"
