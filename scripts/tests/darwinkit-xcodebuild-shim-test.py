#!/usr/bin/env python3
"""Unit tests for scripts/darwinkit-xcodebuild-shim.py including static BSD ar frameworks (#642)."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import plistlib
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("xcodebuild_shim", ROOT / "scripts/darwinkit-xcodebuild-shim.py")
SHIM = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(SHIM)


def _make_macho(cpu: int, platform_id: int, filetype: int = 1) -> bytes:
    lc_build_version = struct.pack("<6I", 0x32, 24, platform_id, 0x000F0000, 0x000F0000, 0)
    header = struct.pack("<8I", 0xFEEDFACF, cpu, 0, filetype, 1, len(lc_build_version), 0, 0)
    return header + lc_build_version


def _make_ar(members: list[tuple[str, bytes]]) -> bytes:
    chunks = [b"!<arch>\n"]
    for name, payload in members:
        if len(name) > 16 or " " in name:
            name_bytes = name.encode("latin1") + b"\x00"
            while len(name_bytes) % 4 != 0:
                name_bytes += b"\x00"
            body = name_bytes + payload
            header_name = f"#1/{len(name_bytes)}".ljust(16)
        else:
            body = payload
            header_name = name.ljust(16)
        header = (
            header_name.encode("latin1")
            + b"0           "  # mtime (12)
            + b"0     "        # uid (6)
            + b"0     "        # gid (6)
            + b"100644  "      # mode (8)
            + f"{len(body):<10}".encode("latin1")
            + b"`\n"
        )
        assert len(header) == 60
        chunks.append(header)
        chunks.append(body)
        if len(body) % 2 == 1:
            chunks.append(b"\n")
    return b"".join(chunks)


def _make_fat(slices: list[tuple[int, bytes]]) -> bytes:
    header_size = 8 + 20 * len(slices)
    offset = header_size
    entries = []
    bodies = []
    for cpu, raw in slices:
        entries.append(struct.pack(">IIIII", cpu, 0, offset, len(raw), 0))
        bodies.append(raw)
        offset += len(raw)
    return struct.pack(">II", 0xCAFEBABE, len(slices)) + b"".join(entries) + b"".join(bodies)


class DarwinKitXcodebuildShimTest(unittest.TestCase):
    def _write_framework(self, parent: Path, name: str, binary_bytes: bytes) -> Path:
        fw = parent / f"{name}.framework"
        fw.mkdir(parents=True)
        (fw / "Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": name}, fmt=plistlib.FMT_XML))
        (fw / name).write_bytes(binary_bytes)
        return fw

    def test_thin_static_ar_ios_device_framework(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ar = _make_ar([
                ("__.SYMDEF SORTED", b"\x00\x00\x00\x00"),
                ("result-object-file.o", _make_macho(0x0100000C, 2)),
            ])
            fw = self._write_framework(Path(tmp), "P2pKitRpcExample", ar)
            lib_id, exec_name, archs, variant = SHIM.inspect_framework(fw)
            self.assertEqual(lib_id, "ios-arm64")
            self.assertEqual(exec_name, "P2pKitRpcExample")
            self.assertEqual(archs, ["arm64"])
            self.assertEqual(variant, "")

    def test_fat_static_ar_ios_simulator_framework(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            arm_ar = _make_ar([("__.SYMDEF", b"\x00\x00"), ("arm.o", _make_macho(0x0100000C, 7))])
            x64_ar = _make_ar([("__.SYMDEF", b"\x00\x00"), ("x64.o", _make_macho(0x01000007, 7))])
            fat = _make_fat([(0x0100000C, arm_ar), (0x01000007, x64_ar)])
            fw = self._write_framework(Path(tmp), "P2pKitRpcExample", fat)
            lib_id, exec_name, archs, variant = SHIM.inspect_framework(fw)
            self.assertEqual(lib_id, "ios-arm64_x86_64-simulator")
            self.assertEqual(exec_name, "P2pKitRpcExample")
            self.assertEqual(sorted(archs), ["arm64", "x86_64"])
            self.assertEqual(variant, "simulator")

    def test_dynamic_thin_framework_still_supported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fw = self._write_framework(Path(tmp), "P2pKitShared", _make_macho(0x0100000C, 7, filetype=6))
            lib_id, exec_name, archs, variant = SHIM.inspect_framework(fw)
            self.assertEqual(lib_id, "ios-arm64-simulator")
            self.assertEqual(exec_name, "P2pKitShared")
            self.assertEqual(archs, ["arm64"])
            self.assertEqual(variant, "simulator")


if __name__ == "__main__":
    unittest.main()
