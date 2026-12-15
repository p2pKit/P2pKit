#!/usr/bin/env bash
# Execute the apple-arm64 CI component on ubuntu-24.04 via ios-linux/darwinkit.
# Compiles iosSimulatorArm64 & iosArm64 (all 4 modules + P2pKitShared.framework),
# verifies Mach-O slices (MinOS 14.0), and executes all 4 iOS test.kexe binaries
# inside the booted x86sim iOS Simulator on Linux.
set -euo pipefail
umask 077

profile="${1:-ios-arm64}"
if [[ "$profile" != "ios-arm64" ]]; then
  echo "Unsupported profile for run-darwinkit-apple-arm64.sh: $profile" >&2
  exit 2
fi

: "${DARWINKIT_SRC_DIR:?Missing DARWINKIT_SRC_DIR}"
: "${DARWINKIT_PATCHED_UTILS_JAR:?Missing DARWINKIT_PATCHED_UTILS_JAR}"
: "${X86SIM_DEVICE:?Missing X86SIM_DEVICE}"

DARWINKIT_RUN_X86SIM=true DARWINKIT_RUN_ABI=false \
  bash scripts/darwinkit-ios-linux.sh ios_simulator_arm64 \
    "$DARWINKIT_SRC_DIR" "$DARWINKIT_PATCHED_UTILS_JAR"

DARWINKIT_RUN_X86SIM=false DARWINKIT_RUN_ABI=false \
  bash scripts/darwinkit-ios-linux.sh ios_arm64 \
    "$DARWINKIT_SRC_DIR" "$DARWINKIT_PATCHED_UTILS_JAR"
