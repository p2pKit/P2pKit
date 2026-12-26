#!/usr/bin/env bash
# Build and verify P2pKit iOS Kotlin/Native targets on ubuntu-24.04 via ios-linux/darwinkit.
# Usage:
#   bash scripts/darwinkit-ios-linux.sh <ios_simulator_arm64|ios_arm64|ios_x64> <darwinkit_src_dir> <patched_utils_jar>
set -euo pipefail
umask 077

target="${1:?Usage: darwinkit-ios-linux.sh <target> <darwinkit_src_dir> <patched_utils_jar>}"
darwinkit_src="${2:?Missing darwinkit source checkout path}"
patched_utils_jar="${3:?Missing patched-utils.jar path}"

kotlin_version="${KOTLIN_VERSION:-2.4.20}"
ios_min="${IOS_MIN:-14.0}"
xcode_app="${XCODE_APP:-/mnt/darwinkit/Xcode.app}"
llvm_home="${LLVM_HOME:-/usr/lib/llvm-20}"
run_abi="${DARWINKIT_RUN_ABI:-false}"
run_x86sim="${DARWINKIT_RUN_X86SIM:-false}"
x86sim_device="${X86SIM_DEVICE:-}"

base="${darwinkit_src}/integrations/kotlin-linux-apple"
test -d "$base"
test -f "$patched_utils_jar"
test -d "$xcode_app/Contents/Developer"

case "$target" in
  ios_arm64)
    plat="iPhoneOS"
    swift_plat="iphoneos"
    suffix="IosArm64"
    macho_platform="2"
    macho_arch="arm64"
    ;;
  ios_simulator_arm64)
    plat="iPhoneSimulator"
    swift_plat="iphonesimulator"
    suffix="IosSimulatorArm64"
    macho_platform="7"
    macho_arch="arm64"
    ;;
  ios_x64)
    plat="iPhoneSimulator"
    swift_plat="iphonesimulator"
    suffix="IosX64"
    macho_platform="7"
    macho_arch="x86_64"
    ;;
  *)
    echo "Unsupported target: $target" >&2
    exit 2
    ;;
esac

dev="$xcode_app/Contents/Developer"
sdk="$(find "$dev/Platforms/$plat.platform/Developer/SDKs" -maxdepth 1 -name "${plat}[0-9]*.sdk" | sort -V | tail -1)"
test -d "$sdk"

work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/p2pkit-darwinkit-${target}.XXXXXX")"
tc_root="$work/tc"
mkdir -p "$tc_root" "$work/konan-data"
cp "$patched_utils_jar" "$work/patched-utils.jar"

bash "${darwinkit_src}/qualification/scripts/setup/xtool-linker.sh" "$tc_root/darwin-toolset"
LD64_LLD="$tc_root/darwin-toolset/bin/ld64.lld" bash "$base/scripts/toolchain.sh" \
  "$tc_root/apple" "$llvm_home" "$dev/Toolchains/XcodeDefault.xctoolchain/usr"

# Workaround for darwinkit v1.1.1 ld wrapper: rewrite hardcoded macOS Xcode paths
# emitted by third-party Swift-interop klibs (e.g. dev.whyoleg.cryptography) and
# ensure ld64.lld searches staged SDK/toolchain Swift runtime library directories.
cat > "$tc_root/apple/bin/ld" <<EOF
#!/usr/bin/env bash
set -euo pipefail
args=()
for a in "\$@"; do
  a="\${a//\/Applications\/Xcode.app/$xcode_app}"
  args+=("\$a")
done
exec "$tc_root/darwin-toolset/bin/ld64.lld" "\${args[@]}" \
  -L"$sdk/usr/lib/swift" \
  -L"$tc_root/apple/lib/swift/$swift_plat"
EOF
chmod 755 "$tc_root/apple/bin/ld"

export KOTLIN_VERSION="$kotlin_version"
export XTOOL_KONAN_TARGET="$target"
export XTOOL_WORK="$work"
export SDKROOT="$sdk"
export XTOOL_APPLE_SDKROOT="$sdk"
export APPLE_TOOLCHAIN="$tc_root/apple"
export LD64_LLD="$tc_root/darwin-toolset/bin/ld64.lld"
export LLVM_HOME="$llvm_home"
export KONAN_DATA_DIR="$work/konan-data"
export IOS_MIN="$ios_min"

echo "=== Preparing DarwinKit Kotlin/Native $kotlin_version overlay for $target (SDK $(basename "$sdk"), iOS min $ios_min) ==="
bash "$base/scripts/prepare.sh"

# Gradle tasks per target
gradle_tasks=(
  ":p2p-core:compileKotlin${suffix}"
  ":p2p-transport-lan:compileKotlin${suffix}"
  ":p2p-rpc:compileKotlin${suffix}"
  ":p2p-sample-rpc:compileKotlin${suffix}"
  ":p2p-transport-lan:linkReleaseFramework${suffix}"
)

if [[ "$target" == "ios_simulator_arm64" || "$target" == "ios_x64" ]]; then
  gradle_tasks+=(
    ":p2p-core:linkDebugTest${suffix}"
    ":p2p-transport-lan:linkDebugTest${suffix}"
    ":p2p-rpc:linkDebugTest${suffix}"
    ":p2p-sample-rpc:linkDebugTest${suffix}"
  )
fi

if [[ "$target" == "ios_simulator_arm64" ]]; then
  gradle_tasks+=(":p2p-transport-lan:linkDebugFramework${suffix}")
fi

echo "=== Running Gradle via darwinkit native-tool for $target ==="
# Note: darwinkit overlays kotlin-native-utils & kotlin-compiler-embeddable locally (verified
# against release-maven.sha256 before patching in prepare.sh), so Gradle verification runs lenient
# while still checking every unmodified upstream artifact.
run_darwinkit_gradle() {
  local tasks=("$@")
  local gradle_cmd=(
    env XTOOL_FIXTURE_CENTRAL_MIRROR=1
    "$base/scripts/native-tool" gradle ./gradlew
    --no-daemon
    --console=plain
    --max-workers=2
    --no-parallel
    --dependency-verification=lenient
    -Dorg.gradle.jvmargs=-Xmx2g
    -Pkotlin.native.disableCompilerDaemon=true
    -Pkotlin.native.jvmArgs=-Xmx4g
    -Pkotlin.disableSwiftPMImport=true
    "${tasks[@]}"
  )
  local attempt
  for attempt in 1 2 3; do
    if "${gradle_cmd[@]}"; then
      return 0
    fi
    if [[ "$attempt" -lt 3 ]]; then
      echo "Gradle invocation failed (attempt $attempt/3); retrying after backoff..." >&2
      sleep $((attempt * 15))
    fi
  done
  return 1
}

run_darwinkit_gradle "${gradle_tasks[@]}"

# Verify Mach-O headers & minimum OS 14.0 using llvm-readobj
# (darwinkit v1.1.1 scripts/macho.py hardcodes minimum iOS 17.0 instead of honoring IOS_MIN=14.0).
verify_macho_slice() {
  local bin="$1"
  local expected_arch="$2"
  local expected_platform="$3"
  local report="$work/$(basename "$bin").macho.txt"
  "$llvm_home/bin/llvm-readobj" --file-headers --macho-version-min "$bin" | tee "$report"
  if [[ "$expected_arch" == "arm64" ]]; then
    grep -Eq 'Arch:[[:space:]]*aarch64' "$report"
  else
    grep -Eq 'Arch:[[:space:]]*x86_64' "$report"
  fi
  if [[ "$expected_platform" == "2" ]]; then
    grep -Eqi 'Platform:[[:space:]]*(iOS|2)([[:space:]]|$)' "$report"
  else
    grep -Eqi 'Platform:[[:space:]]*(iOSSimulator|7)([[:space:]]|$)' "$report"
  fi
  grep -Eq "MinOS:[[:space:]]*${ios_min}|Version:[[:space:]]*${ios_min}" "$report"
}

camel_target="${suffix,}"
fw_bin="library/p2p-transport-lan/build/bin/${camel_target}/releaseFramework/P2pKitShared.framework/P2pKitShared"
test -s "$fw_bin"
echo "=== Verifying Mach-O slice: $fw_bin (platform=$macho_platform arch=$macho_arch minOS=$ios_min) ==="
verify_macho_slice "$fw_bin" "$macho_arch" "$macho_platform"

if [[ "$target" == "ios_simulator_arm64" || "$target" == "ios_x64" ]]; then
  for mod in library/p2p-core library/p2p-transport-lan library/p2p-rpc samples/p2p-sample-rpc; do
    kexe="$mod/build/bin/${camel_target}/debugTest/test.kexe"
    test -s "$kexe"
    echo "=== Verifying test binary Mach-O: $kexe ==="
    verify_macho_slice "$kexe" "$macho_arch" "$macho_platform"
  done
fi

if [[ "$target" == "ios_simulator_arm64" && "$run_x86sim" == "true" ]]; then
  : "${x86sim_device:?X86SIM_DEVICE is required when DARWINKIT_RUN_X86SIM=true}"
  interop_broker_pid=""
  cleanup_interop_broker() {
    if [[ -n "${interop_broker_pid:-}" ]]; then
      kill "$interop_broker_pid" >/dev/null 2>&1 || true
      wait "$interop_broker_pid" >/dev/null 2>&1 || true
      interop_broker_pid=""
    fi
  }
  trap cleanup_interop_broker EXIT

  x86sim_failures=0
  for mod in library/p2p-core library/p2p-transport-lan library/p2p-rpc samples/p2p-sample-rpc; do
    kexe="$PWD/$mod/build/bin/${camel_target}/debugTest/test.kexe"
    interop_receipt=""
    if [[ "$mod" == "library/p2p-core" ]]; then
      interop_broker_port="${P2PKIT_INTEROP_BROKER_PORT:-47891}"
      interop_receipt="$PWD/build/reports/ios-independent-interop/result.json"
      mkdir -p "$(dirname "$interop_receipt")"
      rm -f "$interop_receipt"
      broker_out="$work/interop-broker.out"
      broker_err="$work/interop-broker.err"
      echo "=== Starting independent secure-v2 Python interop broker on 127.0.0.1:${interop_broker_port} ==="
      python3 -B "$PWD/scripts/independent_secure_v2_peer.py" broker \
        --host 127.0.0.1 \
        --port "$interop_broker_port" \
        --receipt "$interop_receipt" \
        >"$broker_out" 2>"$broker_err" &
      interop_broker_pid="$!"
      broker_ready=0
      for _ in $(seq 1 150); do
        if grep -q '^BROKER_READY_KV' "$broker_out" 2>/dev/null; then
          broker_ready=1
          break
        fi
        if ! kill -0 "$interop_broker_pid" 2>/dev/null; then
          break
        fi
        sleep 0.1
      done
      if [[ "$broker_ready" -ne 1 ]]; then
        echo "FAIL: independent secure-v2 interop broker failed to start" >&2
        cat "$broker_err" >&2 || true
        cleanup_interop_broker
        exit 1
      fi
      export P2PKIT_INTEROP_BROKER_PORT="$interop_broker_port"
    fi

    x86sim_log="$work/x86sim-$(basename "$mod").log"
    echo "=== Executing $kexe inside x86sim ($x86sim_device) ==="
    rc=0
    if timeout 1200 x86sim --phone "$x86sim_device" spawn --timeout 1140 "$kexe" >"$x86sim_log" 2>&1; then
      cat "$x86sim_log"
      echo "=== PASS: $mod ==="
    else
      rc=$?
      cat "$x86sim_log"
      echo "=== FAIL: $mod (exit=$rc) ===" >&2
      x86sim_failures=$((x86sim_failures + 1))
    fi

    # Emit standard JUnit XML from Kotlin/Native test runner output so ci_evidence.py's
    # source-matched junit_failures() reports the exact failing or aborted @Test method.
    python3 - "$x86sim_log" "$PWD/$mod/build/test-results/iosSimulatorArm64Test/TEST-x86sim.xml" "$mod" "$rc" <<'PY'
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

log_path = Path(sys.argv[1])
xml_path = Path(sys.argv[2])
mod_name = sys.argv[3]
exit_code = int(sys.argv[4])

run_re = re.compile(r"^\s*\[\s*RUN\s*\]\s+((?:[A-Za-z_]\w*\.)+[A-Za-z_]\w*)\.([A-Za-z_]\w+)\s*$")
ok_re = re.compile(r"^\s*\[\s*OK\s*\]\s+((?:[A-Za-z_]\w*\.)+[A-Za-z_]\w*)\.([A-Za-z_]\w+)\b")
fail_re = re.compile(r"^\s*\[\s*FAILED\s*\]\s+((?:[A-Za-z_]\w*\.)+[A-Za-z_]\w*)\.([A-Za-z_]\w+)\b")

cases = []
current = None
current_lines = []
passed = 0
failed = 0
incomplete = 0

if log_path.is_file():
    for raw in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = run_re.match(raw)
        if m:
            if current is not None:
                cases.append((current[0], current[1], "error", "X86SIM_ABORTED"))
                incomplete += 1
            current = (m.group(1), m.group(2))
            current_lines = []
            continue
        m = ok_re.match(raw)
        if m:
            cases.append((m.group(1), m.group(2), "ok", ""))
            passed += 1
            if current == (m.group(1), m.group(2)):
                current = None
                current_lines = []
            continue
        m = fail_re.match(raw)
        if m:
            if current != (m.group(1), m.group(2)):
                continue
            joined = "\n".join(current_lines)
            if "TimeoutCancellationException" in joined:
                kind = "kotlinx.coroutines.TimeoutCancellationException"
            elif "AssertionError" in joined or "AssertionFailedError" in joined:
                kind = "java.lang.AssertionError"
            else:
                kind = "X86SIM_TEST_FAILURE"
            cases.append((m.group(1), m.group(2), "failure", kind))
            failed += 1
            current = None
            current_lines = []
            continue
        if current is not None and len(current_lines) < 200:
            current_lines.append(raw)

if current is not None and exit_code != 0:
    kind = "kotlinx.coroutines.TimeoutCancellationException" if exit_code == 124 else "X86SIM_ABORTED"
    cases.append((current[0], current[1], "error", kind))
    incomplete += 1

xml_path.parent.mkdir(parents=True, exist_ok=True)
suite = ET.Element(
    "testsuite",
    name=mod_name.replace("/", "."),
    tests=str(len(cases)),
    failures=str(failed),
    errors=str(incomplete),
)
for cls, method, status, kind in cases:
    tc = ET.SubElement(suite, "testcase", classname=cls, name=method)
    if status == "failure":
        ET.SubElement(tc, "failure", type=kind)
    elif status == "error":
        ET.SubElement(tc, "error", type=kind)

xml_path.write_bytes(ET.tostring(suite, encoding="utf-8", xml_declaration=True) + b"\n")
print(f"=== x86sim summary for {mod_name}: passed={passed} failed={failed} incomplete={incomplete} rc={exit_code} ===")
PY

    if [[ "$mod" == "library/p2p-core" ]]; then
      python3 - "$interop_broker_port" <<'PY' || true
import json, socket, sys
port = int(sys.argv[1])
with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
    s.sendall((json.dumps({"op": "shutdown"}) + "\n").encode("utf-8"))
    s.recv(1024)
PY
      if [[ -n "$interop_broker_pid" ]]; then
        wait "$interop_broker_pid" >/dev/null 2>&1 || true
        interop_broker_pid=""
      fi
      if [[ "$x86sim_failures" -eq 0 ]]; then
        echo "=== Verifying iOS x86sim independent interop receipt: $interop_receipt ==="
        if ! python3 - "$interop_receipt" <<'PY'; then
import json, sys
from pathlib import Path

receipt_path = Path(sys.argv[1])
if not receipt_path.is_file():
    raise SystemExit(f"Missing iOS interop receipt: {receipt_path}")
data = json.loads(receipt_path.read_text(encoding="utf-8"))
events = data.get("events", [])
serve_events = [e for e in events if e.get("op") == "serve"]
dial_events = [e for e in events if e.get("op") == "dial"]

roundtrips = [e for e in serve_events if e.get("scenario") == "roundtrip" and e.get("exitCode") == 0]
assert roundtrips, "Missing passing iOS initiator roundtrip event"
rt = roundtrips[0]["result"]
assert rt.get("echoed") == 2, f"Expected echoed==2, got {rt}"
assert len(rt.get("committedFiles", [])) == 1, f"Expected 1 committed file, got {rt}"

init_dials = [e for e in dial_events if e.get("scenario") == "initiator-roundtrip" and e.get("exitCode") == 0]
assert init_dials, "Missing passing Python initiator -> iOS responder event"

rekey_serve = [e for e in serve_events if e.get("scenario") == "raw-rekey-roundtrip" and e.get("exitCode") == 0]
rekey_dial = [e for e in dial_events if e.get("scenario") == "raw-rekey-roundtrip" and e.get("exitCode") == 0]
assert rekey_serve and rekey_serve[0]["result"].get("rekeySendCount", 0) >= 3, f"Bad rekey serve: {rekey_serve}"
assert rekey_dial and rekey_dial[0]["result"].get("rekeySendCount", 0) >= 3, f"Bad rekey dial: {rekey_dial}"

required_neg_serve = {
    "downgrade-v1-preface",
    "bad-preface-version",
    "bad-preface-reserved",
    "wrong-appid",
    "tampered-flight2",
    "tampered-transport-tag",
    "duplicate-escaped-hello",
    "low-order-flight2",
    "replayed-transport-record",
    "wrong-envelope-sender",
}
seen_neg_serve = {e.get("scenario") for e in serve_events}
missing_neg = required_neg_serve - seen_neg_serve
assert not missing_neg, f"Missing iOS negative server scenarios in receipt: {sorted(missing_neg)}"

rejected_dials = [e for e in dial_events if e.get("exitCode", 0) != 0]
seen_neg_dial = {e.get("scenario") for e in rejected_dials}
assert {"initiator-roundtrip", "downgrade-v1-preface", "low-order-flight1"} <= seen_neg_dial, (
    f"Missing rejected inbound dial scenarios: {seen_neg_dial}"
)
print(f"PASS: verified {len(events)} live iOS x86sim CryptoKit <-> Python interop events")
PY
          x86sim_failures=$((x86sim_failures + 1))
        fi
      fi
    fi
  done
  if [[ "$x86sim_failures" -ne 0 ]]; then
    echo "FAIL: $x86sim_failures iOS test binary(ies) failed inside x86sim" >&2
    exit 1
  fi
fi

if [[ "$run_abi" == "true" ]]; then
  # Note: darwinkit v1.1.1 unlocks one XTOOL_KONAN_TARGET per Gradle invocation.
  # :p2p-core and :p2p-transport-lan pass checkKotlinAbi under single-target mode,
  # whereas :p2p-rpc (which depends on cinterop module :p2p-transport-lan) sees only
  # [iosSimulatorArm64] in single-target mode instead of all 3 iOS targets.
  echo "=== Running Kotlin ABI checks (:p2p-core, :p2p-transport-lan) ==="
  run_darwinkit_gradle ":p2p-core:checkKotlinAbi" ":p2p-transport-lan:checkKotlinAbi"
fi

echo "PASS: DarwinKit Linux iOS qualification succeeded for $target"
