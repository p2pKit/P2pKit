#!/usr/bin/env bash
# Verifies that every release XCFramework slice retains P2pKit's declared
# iOS deployment floor after Kotlin/Xcode toolchain changes.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IOS_MIN_VERSION="$(sed -n 's/^IOS_MIN_VERSION=//p' "$ROOT/gradle.properties" | tr -d '[:space:]')"
XCFRAMEWORK="${1:-$ROOT/library/p2p-transport-lan/build/XCFrameworks/release/P2pKitShared.xcframework}"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

HOST_OS="$(uname -s)"
if [[ "$HOST_OS" == "Darwin" ]]; then
    command -v xcrun >/dev/null 2>&1 || fail "xcrun is required"
elif [[ "$HOST_OS" == "Linux" ]]; then
    command -v python3 >/dev/null 2>&1 || fail "python3 is required on Linux"
else
    fail "XCFramework deployment inspection requires macOS or Linux"
fi
[[ "$IOS_MIN_VERSION" =~ ^[0-9]+\.[0-9]+$ ]] ||
    fail "IOS_MIN_VERSION must be a major.minor value"

check_binary() {
    local binary="$1" expected_platform="$2" expected_load_commands="$3"
    shift 3
    local expected_architectures=("$@")
    [[ -f "$binary" ]] || fail "missing XCFramework binary: $binary"

    local build_info platform_count minos_count invalid_platform invalid_minos architectures architecture
    if [[ "$HOST_OS" == "Darwin" ]]; then
        build_info="$(xcrun vtool -show-build "$binary")"
        platform_count="$(printf '%s\n' "$build_info" | awk '$1 == "platform" { count++ } END { print count + 0 }')"
        minos_count="$(printf '%s\n' "$build_info" | awk '$1 == "minos" { count++ } END { print count + 0 }')"
        invalid_platform="$(printf '%s\n' "$build_info" | awk -v expected="$expected_platform" '$1 == "platform" && $2 != expected { print $2 }')"
        invalid_minos="$(printf '%s\n' "$build_info" | awk -v expected="$IOS_MIN_VERSION" '$1 == "minos" && $2 != expected { print $2 }')"
        architectures="$(xcrun lipo -archs "$binary")"
    else
        python3 - "$binary" "$expected_platform" "$expected_load_commands" "$IOS_MIN_VERSION" "${expected_architectures[@]}" <<'PY_MACHO_XCFW' || fail "$(basename "$binary") failed Mach-O LC_BUILD_VERSION / architecture verification"
import struct
import sys
from pathlib import Path

path = Path(sys.argv[1])
expected_platform_name = sys.argv[2]
expected_count = int(sys.argv[3])
expected_minos = sys.argv[4]
expected_arches = sorted(sys.argv[5:])

PLATFORM_IDS = {"IOS": 2, "IOSSIMULATOR": 7}
CPU_NAMES = {0x0100000C: "arm64", 0x01000007: "x86_64"}
expected_platform_id = PLATFORM_IDS[expected_platform_name]

data = path.read_bytes()
slices = []
if len(data) < 8:
    sys.exit("truncated Mach-O")
magic_be = struct.unpack_from(">I", data, 0)[0]
if magic_be in (0xCAFEBABE, 0xCAFEBABF):
    nfat = struct.unpack_from(">I", data, 4)[0]
    width = 20 if magic_be == 0xCAFEBABE else 32
    for idx in range(nfat):
        pos = 8 + idx * width
        if width == 20:
            _cpu, _sub, off, size, _align = struct.unpack_from(">IIIII", data, pos)
        else:
            _cpu, _sub, off, size, _align, _res = struct.unpack_from(">IIQQII", data, pos)
        slices.append(data[off:off + size])
else:
    slices.append(data)

arches = []
records = []
for raw in slices:
    if len(raw) < 32:
        sys.exit("truncated thin Mach-O slice")
    magic, cpu, _sub, _ft, ncmds, sizeofcmds, _flags, _res = struct.unpack_from("<8I", raw, 0)
    if magic != 0xFEEDFACF or cpu not in CPU_NAMES:
        sys.exit(f"unexpected thin Mach-O header magic={hex(magic)} cpu={hex(cpu)}")
    arches.append(CPU_NAMES[cpu])
    offset = 32
    end = offset + sizeofcmds
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", raw, offset)
        if cmd == 0x32:
            platform_id, minos = struct.unpack_from("<II", raw, offset + 8)
            major, minor, patch = (minos >> 16) & 0xFFFF, (minos >> 8) & 0xFF, minos & 0xFF
            ver = f"{major}.{minor}" if patch == 0 else f"{major}.{minor}.{patch}"
            records.append((platform_id, ver))
        offset += cmdsize
    if offset != end:
        sys.exit("inconsistent Mach-O load command size")

if len(records) != expected_count:
    sys.exit(f"expected {expected_count} LC_BUILD_VERSION records, found {records}")
if any(pid != expected_platform_id or ver != expected_minos for pid, ver in records):
    sys.exit(f"unexpected platform/minOS in {records}; expected {(expected_platform_id, expected_minos)}")
if sorted(arches) != expected_arches:
    sys.exit(f"expected arches {expected_arches}, found {sorted(arches)}")
PY_MACHO_XCFW
        return 0
    fi

    [[ "$platform_count" == "$expected_load_commands" ]] ||
        fail "$(basename "$binary") has $platform_count platform records; expected $expected_load_commands"
    [[ "$minos_count" == "$expected_load_commands" ]] ||
        fail "$(basename "$binary") has $minos_count minimum-OS records; expected $expected_load_commands"
    [[ -z "$invalid_platform" ]] ||
        fail "$(basename "$binary") contains unexpected platforms: $invalid_platform"
    [[ -z "$invalid_minos" ]] ||
        fail "$(basename "$binary") contains an unexpected minimum OS: $invalid_minos"

    for architecture in "${expected_architectures[@]}"; do
        [[ " $architectures " == *" $architecture "* ]] ||
            fail "$(basename "$binary") is missing architecture $architecture ($architectures)"
    done
    [[ "$(wc -w <<<"$architectures" | tr -d '[:space:]')" == "${#expected_architectures[@]}" ]] ||
        fail "$(basename "$binary") contains unexpected architectures: $architectures"
}

check_binary \
    "$XCFRAMEWORK/ios-arm64/P2pKitShared.framework/P2pKitShared" \
    IOS \
    1 \
    arm64
check_binary \
    "$XCFRAMEWORK/ios-arm64_x86_64-simulator/P2pKitShared.framework/P2pKitShared" \
    IOSSIMULATOR \
    2 \
    arm64 \
    x86_64

echo "RESULT: PASS — release XCFramework device and simulator slices target iOS $IOS_MIN_VERSION"
