#!/usr/bin/env bash
# Build samples/p2p-sample-rpc/phone-ios into an unsigned iOS Simulator .app
# bundle on ubuntu-24.04 using darwinkit's xtool Swift SDK and linking the
# Linux-compiled static P2pKitRpcExample.framework.
set -euo pipefail
umask 077

framework_dir="${1:?Usage: darwinkit-build-rpc-phone-app.sh <path/to/P2pKitRpcExample.framework> <output.app>}"
output_app="${2:?Missing output .app directory}"
xcode_app="${XCODE_APP:-/mnt/darwinkit/Xcode.app}"

test -d "$framework_dir"
test -f "$framework_dir/P2pKitRpcExample"
test -d "$xcode_app/Contents/Developer"

fw_parent="$(cd "$(dirname "$framework_dir")" && pwd)"
sources_dir="$PWD/samples/p2p-sample-rpc/phone-ios/Sources"
test -d "$sources_dir"

work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/p2pkit-xtool-rpc-phone.XXXXXX")"
trap 'rm -rf "$work"' EXIT

export XDG_CONFIG_HOME="$work/xdg/config"
export XDG_CACHE_HOME="$work/xdg/cache"
export XDG_DATA_HOME="$work/xdg/data"
mkdir -p "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" "$XDG_DATA_HOME"

echo "=== Installing slim Apple SDK into xtool ==="
xtool sdk install --slim "$xcode_app"
xtool sdk status

pkg_dir="$work/pkg"
mkdir -p "$pkg_dir/Sources/P2pKitRpcPhone"

cp "$sources_dir"/*.swift "$pkg_dir/Sources/P2pKitRpcPhone/"

cat > "$pkg_dir/App.entitlements" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>application-identifier</key>
  <string>dev.p2pkit.rpc.phonelab</string>
  <key>keychain-access-groups</key>
  <array>
    <string>dev.p2pkit.rpc.phonelab</string>
  </array>
</dict>
</plist>
PLIST

cat > "$pkg_dir/xtool.yml" <<'YAML'
version: 1
bundleID: dev.p2pkit.rpc.phonelab
YAML

cat > "$pkg_dir/Package.swift" <<SWIFT
// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "P2pKitRpcPhone",
    platforms: [.iOS(.v15)],
    products: [
        .library(name: "P2pKitRpcPhone", targets: ["P2pKitRpcPhone"]),
    ],
    targets: [
        .target(
            name: "P2pKitRpcPhone",
            swiftSettings: [
                .define("DEBUG"),
                .unsafeFlags([
                    "-warnings-as-errors",
                    "-F", "$fw_parent",
                ]),
            ],
            linkerSettings: [
                .linkedFramework("Foundation"),
                .linkedFramework("Network"),
                .linkedFramework("Security"),
                .linkedFramework("CoreImage"),
                .linkedFramework("CryptoKit"),
                .linkedLibrary("c++"),
                .linkedLibrary("z"),
                .unsafeFlags([
                    "-F", "$fw_parent",
                    "-framework", "P2pKitRpcExample",
                    "-Xlinker", "-sectcreate", "-Xlinker", "__TEXT", "-Xlinker", "__entitlements", "-Xlinker", "$pkg_dir/App.entitlements",
                ]),
            ]
        ),
    ]
)
SWIFT

echo "=== Building P2pKitRpcPhone.app via xtool dev build (arm64-apple-ios-simulator) ==="
(cd "$pkg_dir" && xtool dev build --triple arm64-apple-ios-simulator)

built_app="$(find "$pkg_dir" -maxdepth 3 -type d -name '*.app' | head -1)"
test -d "$built_app"

rm -rf "$output_app"
cp -a "$built_app" "$output_app"

python3 -B - "$output_app" <<'PY'
import plistlib
import struct
import sys
from pathlib import Path

app_dir = Path(sys.argv[1])
dst = app_dir / "Info.plist"
info = plistlib.loads(dst.read_bytes()) if dst.is_file() else {}
info.update({
    "CFBundleIdentifier": "dev.p2pkit.rpc.phonelab",
    "CFBundleDisplayName": "P2pKit RPC",
    "NSLocalNetworkUsageDescription": "Run explicitly selected, authenticated RPC tests inside your approved local network.",
    "NSBonjourServices": ["_p2pkit2._tcp"],
})
dst.write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY))

exe_name = str(info.get("CFBundleExecutable") or "P2pKitRpcPhone")
exe = app_dir / exe_name
assert exe.is_file(), f"Missing app executable: {exe}"
data = exe.read_bytes()
magic, cpu, _sub, ft, ncmds, _sc, _fl, _res = struct.unpack_from("<8I", data, 0)
assert magic == 0xFEEDFACF and cpu == 0x0100000C and ft == 2, (
    f"Unexpected Mach-O header magic={hex(magic)} cpu={hex(cpu)} ft={ft}"
)
platforms = set()
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", data, off)
    if cmd == 0x32:
        platforms.add(struct.unpack_from("<I", data, off + 8)[0])
    off += cmdsize
assert 7 in platforms, f"Expected PLATFORM_IOSSIMULATOR (7), got {sorted(platforms)}"
print(f"VERIFIED_IOS_SIMULATOR_APP: {exe}")
PY

echo "BUILT: $output_app"
ls -la "$output_app"
