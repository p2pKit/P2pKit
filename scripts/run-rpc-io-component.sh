#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
verification="strict"
if [[ "${DARWINKIT_IOS_ALL_ACTIVE:-0}" == "1" ]]; then
  verification="lenient"
fi
flags=(--dependency-verification="$verification" --no-daemon --console=plain --max-workers=2)
case "${1:-}" in
  jvm-linux|jvm-windows)
    bash ./gradlew :p2p-core:jvmTest :p2p-transport-lan:jvmTest :p2p-rpc:jvmTest \
      :p2p-sample-rpc:jvmTest "${flags[@]}"
    ;;
  macos)
    bash scripts/tests/check-macos-lan-sockets.sh
    if [[ "$(uname -s)" == Darwin ]]; then
      bash ./gradlew :p2p-transport-lan:stageMacTcp :p2p-transport-lan:macTcpNativeTest "${flags[@]}"
      # Exercise the actual source-bound Mac generator producer, not just synthetic
      # staging/parser fixtures. No phone, network workload or signing is implied.
      bash ./gradlew :p2p-sample-rpc:prepareRpcCapacityLab "${flags[@]}"
    else
      # Linux DarwinKit cross-stage: verifies arm64 dylib build, ad-hoc signing,
      # manifest JAR, POSIX permissions, and pure-Java artifact verification.
      umask 022
      bash ./gradlew :p2p-transport-lan:stageMacTcp :p2p-transport-lan:macTcpNativeTest \
        --tests 'dev.p2pkit.transport.lan.MacLanArtifactTest' "${flags[@]}"
      bash ./gradlew :p2p-sample-rpc:prepareRpcCapacityLab \
        -Pp2pkit.rpc.capacityLab.macosNativeStage=true "${flags[@]}"
    fi
    python3 -B - <<'PY'
import importlib.util
import json
from pathlib import Path
import platform
import subprocess

root = Path.cwd().resolve()
spec = importlib.util.spec_from_file_location("rpc_mac_distribution", root / "scripts/run-rpc-capacity-lab.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
source = subprocess.check_output(["git", "rev-parse", "HEAD"]).decode().strip()
tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"]).decode().strip()
lab.need(not subprocess.check_output(["git", "status", "--porcelain=v1"]).strip(), "Clean Mac producer required")
directory, manifest, _ = lab.distribution(source)
is_darwin = platform.system() == "Darwin"
if is_darwin:
    options, native = lab.native_options(source)
    lab.need(native is not None and len(options) == 1, "Original native generator stage is required")
    scope = "MAC_GENERATOR_STAGING_NOT_PHYSICAL_OR_MOBILE_QUALIFICATION"
else:
    native = lab.macos_native_binding(source, directory, manifest)
    lab.need(native is not None, "Linux DarwinKit cross-staged macOS native binding is required")
    scope = "LINUX_DARWINKIT_MAC_GENERATOR_STAGING_NOT_DARWIN_KERNEL_OR_MOBILE_QUALIFICATION"
report = root / "build/reports/rpc-mac-capacity-distribution"
report.mkdir(parents=True, exist_ok=False)
(report / "result.json").write_text(json.dumps(dict(source=source, tree=tree,
    scope=scope, darwinKernelRuntimeExecuted=is_darwin,
    distribution=manifest, macosNative=native, stagingVerified=True, capacityQualified=False), indent=2) + "\n")
print("MAC_GENERATOR_STAGE_VERIFIED; no phone or physical capacity qualification")
PY
    bash ./gradlew :p2p-transport-lan:jvmTest \
      --tests 'dev.p2pkit.transport.lan.SocketReadinessTest' \
      --tests 'dev.p2pkit.transport.lan.SocketPathWatchdogTest' \
      --tests 'dev.p2pkit.transport.lan.JvmRawConnectionPathWatchTest' \
      --tests 'dev.p2pkit.transport.lan.JvmNioConnectionTest' \
      --tests 'dev.p2pkit.transport.lan.JvmRawCapacityTest' "${flags[@]}"
    ;;
  macos-abi)
    # The additive host256 baseline was generated on macOS and reviewed. Check it without rewriting.
    bash ./gradlew :p2p-rpc:internalDumpKotlinAbi :p2p-rpc:buildAndroidAbi "${flags[@]}"
    python3 -B - <<'PY'
from pathlib import Path
import shutil
root = Path('library/p2p-rpc/build')
output = Path('build/reports/rpc-io-proposed-api')
for path in root.rglob('*.api'):
    target = output / path.relative_to(root)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, target)
PY
    bash ./gradlew :p2p-rpc:checkKotlinAbi :p2p-rpc:checkAndroidAbi "${flags[@]}"
    ;;
  android-24|android-35)
    python3 -B scripts/run-android-readiness.py --api "${1#android-}"
    ;;
  ios-phone)
    python3 -B scripts/run-rpc-io-phone-controls.py
    ;;
  *) echo 'Unknown scoped I/O component' >&2; exit 2 ;;
esac
