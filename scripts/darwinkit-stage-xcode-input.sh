#!/usr/bin/env bash
# Harvest the compact Xcode SDK subset + XcodeSystemResources.pkg on macOS
# for strictly private GHCR OCI storage used by ubuntu-24.04 darwinkit jobs.
# Never commit or publicly publish Apple SDK outputs.
set -euo pipefail
umask 077

if [[ $# -lt 2 ]]; then
    echo "Usage: $0 <out-dir> <path-to-Xcode.app> [stage_xctrunner=true]" >&2
    exit 2
fi

OUT_DIR="$1"
XCODE_APP="$2"
STAGE_XCTRUNNER="${3:-true}"

export DEVELOPER_DIR="$XCODE_APP/Contents/Developer"
VERSION_RAW="$(xcodebuild -version)"
XCODE_VERSION="$(sed -n 's/^Xcode //p' <<<"$VERSION_RAW")"
XCODE_BUILD="$(sed -n 's/^Build version //p' <<<"$VERSION_RAW")"
if [[ ! "$XCODE_VERSION" =~ ^[0-9]+(\.[0-9]+)*$ || ! "$XCODE_BUILD" =~ ^[0-9A-Za-z]+$ ]]; then
    echo "FATAL: unable to parse Xcode version from: $VERSION_RAW" >&2
    exit 1
fi

if ! command -v zstd >/dev/null 2>&1; then
    echo "FATAL: zstd is required to pack xcode-sdk-input.tar.zst" >&2
    exit 1
fi

mkdir -p "$(dirname "$OUT_DIR")"
rm -rf "$OUT_DIR"
mkdir -m 700 "$OUT_DIR"

PKG="$XCODE_APP/Contents/Resources/Packages/XcodeSystemResources.pkg"
if [[ ! -f "$PKG" ]]; then
    echo "FATAL: XcodeSystemResources.pkg not found at $PKG" >&2
    exit 1
fi
pkgutil --check-signature "$PKG" | grep -F 'Status: signed Apple Software' >/dev/null
install -m 600 "$PKG" "$OUT_DIR/XcodeSystemResources.pkg"

cd "$XCODE_APP"
PATHS=(Contents/Info.plist Contents/version.plist)
for platform in iPhoneOS iPhoneSimulator MacOSX WatchOS WatchSimulator; do
    root="Contents/Developer/Platforms/$platform.platform"
    [[ -d "$root/Developer/SDKs" ]] || continue
    PATHS+=("$root/Info.plist" "$root/Developer/SDKs")
    [[ ! -d "$root/Library/Application Support" ]] || PATHS+=("$root/Library/Application Support")
    for subtree in Library/Frameworks Library/PrivateFrameworks usr/lib; do
        [[ ! -d "$root/Developer/$subtree" ]] || PATHS+=("$root/Developer/$subtree")
    done
done

if [[ "$STAGE_XCTRUNNER" == "true" ]]; then
    agents="Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/Library/Xcode/Agents"
    [[ ! -d "$agents/XCTRunner.app" ]] || PATHS+=("$agents/XCTRunner.app")
    [[ ! -f "$agents/xctest" ]] || PATHS+=("$agents/xctest")
fi

toolchain="Contents/Developer/Toolchains/XcodeDefault.xctoolchain"
PATHS+=("$toolchain/usr/lib/swift")
for subtree in lib/swift_static lib/clang include \
    lib/swift-5.5/iphoneos lib/swift-5.5/iphonesimulator \
    lib/swift-6.2/iphoneos lib/swift-6.2/iphonesimulator; do
    [[ ! -d "$toolchain/usr/$subtree" ]] || PATHS+=("$toolchain/usr/$subtree")
done
[[ ! -f "$toolchain/Info.plist" ]] || PATHS+=("$toolchain/Info.plist")
[[ ! -f "$toolchain/usr/bin/swift-plugin-server" ]] || PATHS+=("$toolchain/usr/bin/swift-plugin-server")

export COPYFILE_DISABLE=1
tar --exclude '*/prebuilt-modules' --exclude '*.dSYM' -cf - "${PATHS[@]}" \
    | zstd -T0 -3 -o "$OUT_DIR/xcode-sdk-input.tar.zst"

cd "$OUT_DIR"
shasum -a 256 XcodeSystemResources.pkg > package.sha256
shasum -a 256 xcode-sdk-input.tar.zst > sdk.sha256

SDKS="$(ls "$XCODE_APP/Contents/Developer/Platforms/"*.platform/Developer/SDKs 2>/dev/null \
    | grep -E '^[A-Za-z]+[0-9.]+\.sdk$' | sort -u | paste -sd, - || true)"

cat > manifest.json <<JSON
{
  "xcode_version": "$XCODE_VERSION",
  "xcode_build": "$XCODE_BUILD",
  "host_arch": "$(uname -m)",
  "sdks": "$SDKS",
  "xctrunner_included": $([[ "$STAGE_XCTRUNNER" == "true" ]] && echo true || echo false),
  "package_sha256": "$(awk '{print $1}' package.sha256)",
  "sdk_sha256": "$(awk '{print $1}' sdk.sha256)",
  "staged_at_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
JSON

cat manifest.json
ls -lh "$OUT_DIR"
