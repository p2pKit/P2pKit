#!/usr/bin/env python3
"""Minimal Linux xcodebuild shim supporting `-version` and `-create-xcframework`.

Used on ubuntu-24.04 alongside ios-linux/darwinkit so Kotlin Gradle Plugin's
`assemble*XCFramework` and tool-version probes work with zero macOS runners.
"""
from __future__ import annotations

import os
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys


def llvm_tool(name: str) -> str:
    llvm_home = os.environ.get("LLVM_HOME", "/usr/lib/llvm-20")
    candidate = Path(llvm_home) / "bin" / name
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    found = shutil.which(name) or shutil.which(f"{name}-20") or shutil.which(f"{name}-18")
    if found:
        return found
    sys.exit(f"xcodebuild shim: required LLVM tool not found: {name}")


def handle_version() -> int:
    xcode_app = Path(os.environ.get("XCODE_APP", "/mnt/darwinkit/Xcode.app"))
    ver_plist = xcode_app / "Contents/version.plist"
    if ver_plist.is_file():
        data = plistlib.loads(ver_plist.read_bytes())
        version = str(data.get("CFBundleShortVersionString", "26.6"))
        build = str(data.get("ProductBuildVersion", "17F113"))
    else:
        version, build = "26.6", "17F113"
    print(f"Xcode {version}")
    print(f"Build version {build}")
    return 0


def inspect_framework(fw_dir: Path) -> tuple[str, str, list[str], str]:
    info_path = fw_dir / "Info.plist"
    if info_path.is_file():
        info = plistlib.loads(info_path.read_bytes())
        exec_name = str(info.get("CFBundleExecutable") or fw_dir.stem)
    else:
        exec_name = fw_dir.stem
    binary = fw_dir / exec_name
    if not binary.is_file():
        sys.exit(f"xcodebuild shim: framework binary missing: {binary}")

    cpu_names = {0x0100000C: "arm64", 0x01000007: "x86_64"}

    def extract_macho_members(raw: bytes) -> list[bytes]:
        if raw.startswith(b"!<arch>\n"):
            members: list[bytes] = []
            pos = 8
            while pos + 60 <= len(raw):
                header = raw[pos:pos + 60]
                if header[58:60] != b"`\n":
                    break
                name_field = header[0:16].decode("latin1").strip()
                size_str = header[48:58].decode("latin1").strip()
                try:
                    size = int(size_str)
                except ValueError:
                    break
                body_start = pos + 60
                body_end = body_start + size
                if body_end > len(raw):
                    break
                payload = raw[body_start:body_end]
                member_name = name_field
                if name_field.startswith("#1/"):
                    ext_len = int(name_field[3:])
                    member_name = payload[:ext_len].rstrip(b"\x00").decode("latin1", errors="replace")
                    payload = payload[ext_len:]
                if not member_name.startswith("__.SYMDEF") and len(payload) >= 32:
                    if struct.unpack_from("<I", payload, 0)[0] == 0xFEEDFACF:
                        members.append(payload)
                pos = body_end + (size & 1)
            return members
        return [raw]

    data = binary.read_bytes()
    if len(data) < 8:
        sys.exit(f"xcodebuild shim: truncated Mach-O binary {binary}")
    slices = []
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

    archs: list[str] = []
    platform_ids: set[int] = set()
    for raw in slices:
        members = extract_macho_members(raw)
        if not members:
            sys.exit(f"xcodebuild shim: no Mach-O objects found in archive slice of {binary}")
        slice_arch: str | None = None
        for obj in members:
            if len(obj) < 32:
                sys.exit(f"xcodebuild shim: truncated Mach-O slice in {binary}")
            magic, cpu, _sub, _ft, ncmds, sizeofcmds, _flags, _res = struct.unpack_from("<8I", obj, 0)
            if magic != 0xFEEDFACF or cpu not in cpu_names:
                sys.exit(f"xcodebuild shim: unsupported Mach-O slice magic={hex(magic)} cpu={hex(cpu)} in {binary}")
            slice_arch = cpu_names[cpu]
            offset = 32
            for _ in range(ncmds):
                if offset + 8 > len(obj):
                    break
                cmd, cmdsize = struct.unpack_from("<II", obj, offset)
                if cmdsize == 0:
                    break
                if cmd == 0x32 and offset + 12 <= len(obj):
                    platform_id = struct.unpack_from("<I", obj, offset + 8)[0]
                    platform_ids.add(platform_id)
                elif cmd == 0x25:
                    platform_ids.add(2)
                offset += cmdsize
            if platform_ids and slice_arch:
                break
        if slice_arch and slice_arch not in archs:
            archs.append(slice_arch)
    if not archs:
        sys.exit(f"xcodebuild shim: unable to detect architectures in {binary}")

    if 7 in platform_ids:
        variant = "simulator"
        lib_id = f"ios-{'_'.join(sorted(archs))}-simulator"
    elif 2 in platform_ids:
        variant = ""
        lib_id = f"ios-{'_'.join(sorted(archs))}"
    else:
        sys.exit(f"xcodebuild shim: unsupported Mach-O platform ID(s) {sorted(platform_ids)} in {binary}")

    return lib_id, exec_name, archs, variant


def handle_create_xcframework(args: list[str]) -> int:
    entries: list[dict[str, Path | None]] = []
    output: Path | None = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "-framework":
            if i + 1 >= len(args):
                sys.exit("xcodebuild shim: -framework requires a path")
            entries.append({"framework": Path(args[i + 1]).resolve(strict=True), "dsym": None})
            i += 2
        elif arg == "-debug-symbols":
            if i + 1 >= len(args) or not entries:
                sys.exit("xcodebuild shim: -debug-symbols requires a preceding -framework")
            entries[-1]["dsym"] = Path(args[i + 1]).resolve(strict=True)
            i += 2
        elif arg == "-output":
            if i + 1 >= len(args):
                sys.exit("xcodebuild shim: -output requires a path")
            output = Path(args[i + 1]).resolve()
            i += 2
        elif arg == "-allow-internal-distribution":
            i += 1
        else:
            sys.exit(f"xcodebuild shim: unsupported -create-xcframework argument: {arg}")

    if not entries or output is None:
        sys.exit("xcodebuild shim: -create-xcframework requires at least one -framework and -output")

    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True, exist_ok=True)

    available_libraries = []
    for entry in entries:
        fw_src = entry["framework"]
        assert fw_src is not None
        lib_id, exec_name, archs, variant = inspect_framework(fw_src)
        slice_dir = output / lib_id
        slice_dir.mkdir(parents=True, exist_ok=True)
        fw_dst = slice_dir / fw_src.name
        shutil.copytree(fw_src, fw_dst, symlinks=True)

        record: dict[str, object] = {
            "BinaryPath": f"{fw_src.name}/{exec_name}",
            "LibraryIdentifier": lib_id,
            "LibraryPath": fw_src.name,
            "SupportedArchitectures": archs,
            "SupportedPlatform": "ios",
        }
        if variant:
            record["SupportedPlatformVariant"] = variant
        dsym_src = entry["dsym"]
        if dsym_src is not None and dsym_src.exists():
            dsym_dir = slice_dir / "dSYMs"
            dsym_dir.mkdir(parents=True, exist_ok=True)
            dst_dsym = dsym_dir / dsym_src.name
            if dsym_src.is_dir():
                shutil.copytree(dsym_src, dst_dsym, symlinks=True)
            else:
                shutil.copy2(dsym_src, dst_dsym)
            record["DebugSymbolsPath"] = "dSYMs"
        available_libraries.append(record)

    plist = {
        "AvailableLibraries": sorted(available_libraries, key=lambda r: str(r["LibraryIdentifier"])),
        "CFBundlePackageType": "XFWK",
        "XCFrameworkFormatVersion": "1.0",
    }
    (output / "Info.plist").write_bytes(plistlib.dumps(plist, fmt=plistlib.FMT_XML))
    print(f"xcframework successfully written out to: {output}")
    return 0


def main() -> int:
    argv = sys.argv[1:]
    if argv == ["-version"]:
        return handle_version()
    if argv and argv[0] == "-create-xcframework":
        return handle_create_xcframework(argv[1:])
    sys.exit(f"xcodebuild shim: unsupported arguments: {argv!r}")


if __name__ == "__main__":
    raise SystemExit(main())
