#!/usr/bin/env bash
# Build samples/iosApp into an unsigned iOS Simulator .app bundle on ubuntu-24.04
# using darwinkit's xtool Swift SDK (handling SwiftShims + SDK alignment cleanly)
# and embedding the Linux-compiled P2pKitShared.framework.
set -euo pipefail
umask 077

framework_dir="${1:?Usage: darwinkit-build-ios-app.sh <path/to/P2pKitShared.framework> <output.app>}"
output_app="${2:?Missing output .app directory}"
xcode_app="${XCODE_APP:-/mnt/darwinkit/Xcode.app}"

test -d "$framework_dir"
test -f "$framework_dir/P2pKitShared"
test -d "$xcode_app/Contents/Developer"

fw_parent="$(cd "$(dirname "$framework_dir")" && pwd)"
ios_app_dir="$PWD/samples/iosApp"
work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/p2pkit-xtool-ios-app.XXXXXX")"
trap 'rm -rf "$work"' EXIT

export XDG_CONFIG_HOME="$work/xdg/config"
export XDG_CACHE_HOME="$work/xdg/cache"
export XDG_DATA_HOME="$work/xdg/data"
mkdir -p "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" "$XDG_DATA_HOME"

echo "=== Installing slim Apple SDK into xtool ==="
xtool sdk install --slim "$xcode_app"
xtool sdk status

pkg_dir="$work/pkg"
mkdir -p "$pkg_dir/Sources/P2pKitSample" "$pkg_dir/Sources/SampleTransferPOSIX/include"

for f in \
  P2pKitSampleApp.swift \
  ContentView.swift \
  LocalPairingView.swift \
  IosLanDiagnosticsLease.swift \
  SampleRunLifecycle.swift \
  SampleFilePreparation.swift \
  OwnedFlowCollection.swift \
  SampleConsole.swift \
  SampleP2pError.swift \
  SampleBackupPolicy.swift \
  SampleTransferStaging.swift \
  TestDiagnosticDetailPolicy.swift \
  TestDiagnostics.swift; do
  cp "$ios_app_dir/$f" "$pkg_dir/Sources/P2pKitSample/$f"
done

cp "$ios_app_dir/SampleTransferPOSIX.h" "$pkg_dir/Sources/SampleTransferPOSIX/include/SampleTransferPOSIX.h"
cat > "$pkg_dir/Sources/SampleTransferPOSIX/shim.c" <<'EOF'
#include "SampleTransferPOSIX.h"
void p2pkit_sample_posix_anchor(void) {}
EOF

cat > "$pkg_dir/App.entitlements" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>application-identifier</key>
  <string>dev.p2pkit.sample</string>
  <key>keychain-access-groups</key>
  <array>
    <string>dev.p2pkit.sample</string>
  </array>
</dict>
</plist>
PLIST

cat > "$pkg_dir/xtool.yml" <<'YAML'
version: 1
bundleID: dev.p2pkit.sample
YAML

cat > "$pkg_dir/Package.swift" <<SWIFT
// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "P2pKitSample",
    platforms: [.iOS(.v15)],
    products: [
        .library(name: "P2pKitSample", targets: ["P2pKitSample"]),
    ],
    targets: [
        .target(
            name: "SampleTransferPOSIX",
            publicHeadersPath: "include"
        ),
        .target(
            name: "P2pKitSample",
            dependencies: ["SampleTransferPOSIX"],
            swiftSettings: [
                .define("DEBUG"),
                .unsafeFlags([
                    "-F", "$fw_parent",
                    "-import-objc-header", "$ios_app_dir/SampleTransferPOSIX.h",
                ]),
            ],
            linkerSettings: [
                .linkedFramework("Network"),
                .unsafeFlags([
                    "-F", "$fw_parent",
                    "-framework", "P2pKitShared",
                    "-Xlinker", "-rpath", "-Xlinker", "@executable_path/Frameworks",
                    "-Xlinker", "-sectcreate", "-Xlinker", "__TEXT", "-Xlinker", "__entitlements", "-Xlinker", "$pkg_dir/App.entitlements",
                ]),
            ]
        ),
    ]
)
SWIFT

echo "=== Building P2pKitSample.app via xtool dev build (arm64-apple-ios-simulator) ==="
(cd "$pkg_dir" && xtool dev build --triple arm64-apple-ios-simulator)

built_app="$(find "$pkg_dir" -maxdepth 3 -type d -name '*.app' | head -1)"
test -d "$built_app"

rm -rf "$output_app"
cp -a "$built_app" "$output_app"
mkdir -p "$output_app/Frameworks"
cp -a "$framework_dir" "$output_app/Frameworks/P2pKitShared.framework"

python3 - "$output_app/Info.plist" <<'PY'
import plistlib
import sys
from pathlib import Path

dst = Path(sys.argv[1])
info = plistlib.loads(dst.read_bytes()) if dst.is_file() else {}
info.update({
    "CFBundleIdentifier": "dev.p2pkit.sample",
    "NSLocalNetworkUsageDescription": "P2pKit needs local network access to discover nearby devices over Bonjour and exchange messages over TCP.",
    "NSBonjourServices": ["_p2pkit2._tcp"],
})
dst.write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
PY

echo "BUILT: $output_app"
ls -la "$output_app" "$output_app/Frameworks"
