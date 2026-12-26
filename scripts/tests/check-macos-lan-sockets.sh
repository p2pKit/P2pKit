#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SOURCE="$ROOT/library/p2p-transport-lan/src/nativeInterop/macosJvm"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/p2pkit-macos-lan-sockets.XXXXXX")"
trap 'status=$?; rm -rf -- "$WORK"; exit "$status"' EXIT

if [[ "$(uname -s)" == Darwin ]]; then
    # No application install, system setting, non-loopback endpoint or dependency download.
    # Instrument the exact same core twice; failed attempts are not replaced with a non-sanitized pass.
    for mode in strict sanitized; do
        flags=(-g)
        if [[ "$mode" == sanitized ]]; then
            flags=(-fsanitize=address,undefined -fno-omit-frame-pointer)
        fi
        xcrun clang -DP2P_LAN_SOCKET_TESTING -std=c11 -Wall -Wextra -Werror -pedantic -pthread -g -O1 "${flags[@]}" \
            "$SOURCE/p2pkit_lan_socket.c" "$SOURCE/p2pkit_lan_socket_test.c" -o "$WORK/test-$mode"
        echo "MODE $mode"
        "$WORK/test-$mode"
    done
    exit 0
fi

if [[ "$(uname -s)" == Linux && -n "${XTOOL_MACOS_SDK:-}" && -d "${XTOOL_MACOS_SDK:-}" ]]; then
    clang_bin="${LLVM_HOME:-/usr/lib/llvm-20}/bin/clang"
    ld64_bin="${LD64_LLD:-$(command -v ld64.lld || true)}"
    test -x "$clang_bin"
    test -x "$ld64_bin"
    sdk_ver="$(python3 -B - "$XTOOL_MACOS_SDK" <<'PY'
import json, pathlib, plistlib, sys
s = pathlib.Path(sys.argv[1]).resolve()
if (s / "SDKSettings.json").is_file():
    print(json.loads((s / "SDKSettings.json").read_text()).get("Version", "14.0"))
elif (s / "SDKSettings.plist").is_file():
    print(plistlib.loads((s / "SDKSettings.plist").read_bytes()).get("Version", "14.0"))
else:
    print("14.0")
PY
)"
    extra_flags=()
    res_dir="${XCODE_APP:-/mnt/darwinkit/Xcode.app}/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/clang"
    if [[ -d "$res_dir" ]]; then
        extra_flags+=(-resource-dir "$res_dir")
    fi
    "$clang_bin" -target arm64-apple-macos14.0 -isysroot "$XTOOL_MACOS_SDK" "${extra_flags[@]}" \
        -DP2P_LAN_SOCKET_TESTING -std=c11 -Wall -Wextra -Werror -pedantic -pthread -g -O1 \
        -c "$SOURCE/p2pkit_lan_socket.c" -o "$WORK/p2pkit_lan_socket.o"
    "$clang_bin" -target arm64-apple-macos14.0 -isysroot "$XTOOL_MACOS_SDK" "${extra_flags[@]}" \
        -DP2P_LAN_SOCKET_TESTING -std=c11 -Wall -Wextra -Werror -pedantic -pthread -g -O1 \
        -c "$SOURCE/p2pkit_lan_socket_test.c" -o "$WORK/p2pkit_lan_socket_test.o"
    "$ld64_bin" -arch arm64 -platform_version macos 14.0 "${sdk_ver:-14.0}" \
        -syslibroot "$XTOOL_MACOS_SDK" \
        "$WORK/p2pkit_lan_socket.o" "$WORK/p2pkit_lan_socket_test.o" \
        -lSystem -o "$WORK/test-strict-arm64"
    python3 -B - "$WORK/test-strict-arm64" <<'PY'
import pathlib, struct, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
assert len(data) >= 32, "truncated Mach-O executable"
magic, cpu, _sub, filetype, ncmds, _sc, _fl, _res = struct.unpack_from("<8I", data, 0)
assert magic == 0xFEEDFACF, f"expected MH_MAGIC_64, got {hex(magic)}"
assert cpu == 0x0100000C, f"expected CPU_TYPE_ARM64, got {hex(cpu)}"
assert filetype == 2, f"expected MH_EXECUTE (2), got {filetype}"
platforms = set()
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", data, off)
    if cmd == 0x32:
        platforms.add(struct.unpack_from("<I", data, off + 8)[0])
    off += cmdsize
assert 1 in platforms, f"expected PLATFORM_MACOS (1), got {sorted(platforms)}"
print("MACOS_LAN_SOCKETS_CROSS_COMPILED_ARM64_VERIFIED; Darwin kernel runtime execution requires macOS")
PY
    exit 0
fi

echo 'NOT EXECUTABLE: Darwin native socket contract requires a Mac or Linux DarwinKit XTOOL_MACOS_SDK' >&2
exit 2
