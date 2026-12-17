#!/usr/bin/env bash
# Execute the apple-x64 CI component on ubuntu-24.04 via ios-linux/darwinkit.
# Compiles iosX64 across all 4 modules + P2pKitShared.framework + all 4 debugTest
# binaries, and verifies Mach-O x86_64 iOSSimulator MinOS 14.0 headers.
set -euo pipefail
umask 077

profile="${1:-ios-x64}"
if [[ "$profile" != "ios-x64" ]]; then
  echo "Unsupported profile for run-darwinkit-apple-x64.sh: $profile" >&2
  exit 2
fi

: "${DARWINKIT_SRC_DIR:?Missing DARWINKIT_SRC_DIR}"
: "${DARWINKIT_PATCHED_UTILS_JAR:?Missing DARWINKIT_PATCHED_UTILS_JAR}"

DARWINKIT_RUN_X86SIM=false DARWINKIT_RUN_ABI=false \
  bash scripts/darwinkit-ios-linux.sh ios_x64 \
    "$DARWINKIT_SRC_DIR" "$DARWINKIT_PATCHED_UTILS_JAR"
