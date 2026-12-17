#!/usr/bin/env python3
"""Explicit clean-source ARM64 scoped TCP/Bonjour JNI producer; no network, dependencies, or system mutation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import zipfile


def run(args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--jdk', type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    host_system = platform.system()
    if host_system == 'Darwin':
        assert platform.machine() == 'arm64'
    elif host_system == 'Linux':
        assert os.environ.get('XTOOL_MACOS_SDK'), 'Linux cross-build requires XTOOL_MACOS_SDK'
    else:
        raise AssertionError(f'Unsupported host platform for macOS JNI build: {host_system}')
    if run(['git', 'status', '--porcelain', '--untracked-files=all'], root):
        raise SystemExit(21)
    source = run(['git', 'rev-parse', 'HEAD'], root)
    tree = run(['git', 'rev-parse', 'HEAD^{tree}'], root)
    output = args.output.absolute()
    assert output == output.resolve(strict=False), 'No symlink staging path'
    if output.exists():
        # Gradle precreates declared output directories. Only its still-empty directory may be retired.
        assert output.is_dir() and not output.is_symlink() and output.stat().st_uid == os.getuid()
        output.rmdir()  # Fails on any prior artifact/evidence; never recursive.

    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix='.macos-tcp-', dir=output.parent))
    os.chmod(stage, 0o700)
    # Retain failed staging directories for diagnosis, never overwrite a previous producer.
    native = root / 'library/p2p-transport-lan/src/nativeInterop/macosJvm'
    library = stage / 'libp2pkit_lan_socket.dylib'
    if host_system == 'Darwin':
        clang = run(['/usr/bin/xcrun', '--sdk', 'macosx', '--find', 'clang'])
        sdk = Path(run(['/usr/bin/xcrun', '--sdk', 'macosx', '--show-sdk-path'])).resolve(strict=True)
        sdk_version = run(['/usr/bin/xcrun', '--sdk', 'macosx', '--show-sdk-version'])
        assert all((sdk / 'usr/include' / name).is_file() for name in ('errno.h', 'dns_sd.h'))
        command = [clang, '-isysroot', str(sdk), '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wpedantic',
                   '-O2', '-fvisibility=hidden',
                   '-arch', 'arm64', '-dynamiclib', '-pthread', '-Wl,-install_name,@rpath/libp2pkit_lan_socket.dylib',
                   '-I' + str(args.jdk / 'include'), '-I' + str(args.jdk / 'include/darwin'),
                   '-DP2P_LAN_BUILD_SOURCE="' + source + '"', '-DP2P_LAN_BUILD_TREE="' + tree + '"',
                   str(native / 'p2pkit_lan_socket.c'), str(native / 'p2pkit_lan_jni.c'),
                   str(native / 'p2pkit_bonjour.c'), str(native / 'p2pkit_bonjour_jni.c'), '-o', str(library)]
        subprocess.run(command, check=True)
        subprocess.run(['/usr/bin/codesign', '--force', '--sign', '-', '--timestamp=none', str(library)], check=True)
        subprocess.run(['/usr/bin/codesign', '--verify', '--strict', str(library)], check=True)
        dependencies = run(['/usr/bin/otool', '-L', str(library)])
        deps = [line.strip().split(' (')[0] for line in dependencies.splitlines()[1:]]
    else:
        import plistlib as _plistlib
        llvm_home = Path(os.environ.get('LLVM_HOME', '/usr/lib/llvm-20'))
        clang = str(llvm_home / 'bin/clang') if (llvm_home / 'bin/clang').is_file() else (shutil.which('clang-20') or shutil.which('clang'))
        assert clang, 'clang is required for Linux macOS JNI cross-build'
        ld64_lld = os.environ.get('LD64_LLD') or shutil.which('ld64.lld') or str(llvm_home / 'bin/ld64.lld')
        sdk = Path(os.environ['XTOOL_MACOS_SDK']).resolve(strict=True)
        sdk_version = ''
        if (sdk / 'SDKSettings.json').is_file():
            sdk_version = str(json.loads((sdk / 'SDKSettings.json').read_text(encoding='utf-8')).get('Version', '')).strip()
        elif (sdk / 'SDKSettings.plist').is_file():
            sdk_version = str(_plistlib.loads((sdk / 'SDKSettings.plist').read_bytes()).get('Version', '')).strip()
        if not sdk_version:
            sdk_version = sdk.name.removeprefix('MacOSX').removesuffix('.sdk') or '14.0'
        if not all((sdk / 'usr/include' / name).is_file() for name in ('errno.h', 'dns_sd.h')):
            raise SystemExit(22)
        jni_md_inc = args.jdk / 'include/darwin'
        if not jni_md_inc.is_dir():
            jni_md_inc = args.jdk / 'include/linux'
        xcode_app = Path(os.environ.get('XCODE_APP', '/mnt/darwinkit/Xcode.app'))
        swift_clang_res = xcode_app / 'Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/clang'
        res_flags = ['-resource-dir', str(swift_clang_res)] if (swift_clang_res / 'include/float.h').is_file() else []
        sources = [
            native / 'p2pkit_lan_socket.c',
            native / 'p2pkit_lan_jni.c',
            native / 'p2pkit_bonjour.c',
            native / 'p2pkit_bonjour_jni.c',
        ]
        objs = []
        for src in sources:
            obj = stage / (src.stem + '.o')
            compile_cmd = [clang, '-target', 'arm64-apple-macos14.0', '-isysroot', str(sdk),
                           *res_flags, '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wpedantic',
                           '-O2', '-fPIC', '-fvisibility=hidden',
                           '-I' + str(args.jdk / 'include'), '-I' + str(jni_md_inc),
                           '-DP2P_LAN_BUILD_SOURCE="' + source + '"', '-DP2P_LAN_BUILD_TREE="' + tree + '"',
                           '-c', str(src), '-o', str(obj)]
            if subprocess.run(compile_cmd, check=False).returncode != 0:
                raise SystemExit(23)
            objs.append(obj)
        command = [ld64_lld, '-dylib', '-arch', 'arm64', '-platform_version', 'macos', '14.0', sdk_version,
                   '-syslibroot', str(sdk), '-install_name', '@rpath/libp2pkit_lan_socket.dylib',
                   *[str(o) for o in objs], '-lSystem', '-o', str(library)]
        if subprocess.run(command, check=False).returncode != 0:
            raise SystemExit(23)
        for obj in objs:
            obj.unlink()
        rcodesign = os.environ.get('IOS_ON_LINUX_RCODESIGN') or shutil.which('rcodesign')
        if rcodesign:
            rc_env = {k: v for k, v in os.environ.items() if k != 'RCODESIGN_BIN'}
            signed_tmp = stage / 'libp2pkit_lan_socket.signed.dylib'
            if subprocess.run([rcodesign, 'sign', str(library), str(signed_tmp)], check=False, env=rc_env).returncode != 0:
                raise SystemExit(24)
            os.replace(signed_tmp, library)
        import struct as _struct
        raw_macho = library.read_bytes()
        if len(raw_macho) < 32:
            raise SystemExit(25)
        magic, _cpu, _sub, _ft, ncmds, _sc, _fl, _res = _struct.unpack_from('<8I', raw_macho, 0)
        if magic != 0xFEEDFACF:
            raise SystemExit(25)
        dylib_id = []
        dylib_loads = []
        off = 32
        for _ in range(ncmds):
            cmd, cmdsize = _struct.unpack_from('<II', raw_macho, off)
            if cmd in (0x0C, 0x0D):  # LC_LOAD_DYLIB, LC_ID_DYLIB
                name_off = _struct.unpack_from('<I', raw_macho, off + 8)[0]
                end_pos = raw_macho.find(b'\x00', off + name_off, off + cmdsize)
                if end_pos < 0:
                    end_pos = off + cmdsize
                name_str = raw_macho[off + name_off:end_pos].decode('utf-8')
                (dylib_id if cmd == 0x0D else dylib_loads).append(name_str)
            off += cmdsize
        deps = dylib_id + dylib_loads
    if deps != ['@rpath/libp2pkit_lan_socket.dylib', '/usr/lib/libSystem.B.dylib']:
        raise SystemExit(25)
    values = dict(abi='1', platform='macos', arch='arm64', source=source, tree=tree, file=library.name,
                  bytes=str(library.stat().st_size), sha256=hashlib.sha256(library.read_bytes()).hexdigest())
    manifest = ''.join(f'{key}={value}\n' for key, value in values.items()).encode('ascii')
    (stage / 'macos-tcp.properties').write_bytes(manifest)
    with zipfile.ZipFile(stage / 'p2pkit-macos-tcp-manifest.jar', 'x', compression=zipfile.ZIP_STORED) as jar:
        info = zipfile.ZipInfo('META-INF/p2pkit/macos-tcp.properties', (1980, 1, 1, 0, 0, 0))
        jar.writestr(info, manifest)
    (stage / 'producer.json').write_text(json.dumps(dict(source=source, tree=tree, command=command,
        dependencies=deps, compiler=run([clang, '--version']), sdk=sdk_version,
        sdkPath=str(sdk),
        signing='local-ad-hoc-not-distribution-notarization', manifest=values), indent=2)+'\n')
    assert run(['git', 'rev-parse', 'HEAD'], root) == source
    assert not run(['git', 'status', '--porcelain', '--untracked-files=all'], root)
    for file in stage.iterdir():
        os.chmod(file, 0o500 if file == library else 0o400)
    os.rename(stage, output)
    print(json.dumps(dict(source=source, tree=tree, output=str(output), sha256=values['sha256'])))


if __name__ == '__main__':
    main()
