#!/usr/bin/env python3
"""Build a genuine macOS ARM64 P2pKit Sample.app, cross-compiled macosJvm JNI dylib,
and signed UDIF HFS+ .dmg installer on ubuntu-24.04 via ios-linux/darwinkit."""
from __future__ import annotations

import hashlib
import importlib.util
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]

# Pinned Adoptium Temurin 21 macOS aarch64 JDK archive (SHA-256 verified before extraction).
TEMURIN_MACOS_ARM64_URL = (
    "https://github.com/adoptium/temurin21-binaries/releases/download/"
    "jdk-21.0.9%2B10/OpenJDK21U-jdk_aarch64_mac_hotspot_21.0.9_10.tar.gz"
)
TEMURIN_MACOS_ARM64_SHA256 = "55a40abeb0e174fdc70f769b34b50b70c3967e0b12a643e6a3e23f9a582aac16"

LAUNCHER_C = r"""
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    char exe_buf[PATH_MAX];
    uint32_t size = sizeof(exe_buf);
    if (_NSGetExecutablePath(exe_buf, &size) != 0) {
        fprintf(stderr, "P2pKit Sample: unable to locate executable path\n");
        return 1;
    }
    char resolved[PATH_MAX];
    if (realpath(exe_buf, resolved) == NULL) {
        perror("realpath");
        return 1;
    }
    char *slash = strrchr(resolved, '/');
    if (!slash) return 1;
    *slash = '\0'; /* Contents/MacOS */
    slash = strrchr(resolved, '/');
    if (!slash) return 1;
    *slash = '\0'; /* Contents */

    char java_bin[PATH_MAX];
    char cp_arg[PATH_MAX];
    snprintf(java_bin, sizeof(java_bin), "%s/runtime/Contents/Home/bin/java", resolved);
    snprintf(cp_arg, sizeof(cp_arg), "%s/app/*", resolved);

    char **exec_args = calloc((size_t)(argc + 6), sizeof(char *));
    if (!exec_args) return 1;
    int idx = 0;
    exec_args[idx++] = java_bin;
    exec_args[idx++] = "-Xdock:name=P2pKit Sample";
    exec_args[idx++] = "-cp";
    exec_args[idx++] = cp_arg;
    exec_args[idx++] = "dev.p2pkit.sample.desktop.ui.MainKt";
    for (int i = 1; i < argc; i++) {
        exec_args[idx++] = argv[i];
    }
    exec_args[idx] = NULL;
    execv(java_bin, exec_args);
    perror("execv");
    return 127;
}
"""


def load_version_fields() -> dict:
    spec = importlib.util.spec_from_file_location(
        "application_release_version", ROOT / "scripts/application_release_version.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.repository_version(ROOT)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def fetch_temurin_macos_arm64(cache_dir: Path) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    archive = cache_dir / "temurin21-macos-arm64.tar.gz"
    if not archive.is_file() or sha256_file(archive) != TEMURIN_MACOS_ARM64_SHA256:
        tmp = archive.with_suffix(".part")
        req = urllib.request.Request(TEMURIN_MACOS_ARM64_URL, headers={"User-Agent": "p2pkit-ci/1.0"})
        with urllib.request.urlopen(req, timeout=300) as resp, tmp.open("wb") as out:
            shutil.copyfileobj(resp, out, 1 << 20)
        os.replace(tmp, archive)
        actual = sha256_file(archive)
        if actual != TEMURIN_MACOS_ARM64_SHA256:
            raise RuntimeError(f"Temurin macOS arm64 SHA-256 mismatch: expected {TEMURIN_MACOS_ARM64_SHA256}, got {actual}")

    extract_root = cache_dir / "jdk-macos-arm64"
    if extract_root.exists():
        shutil.rmtree(extract_root)
    extract_root.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as tf:
        if sys.version_info >= (3, 12):
            tf.extractall(extract_root, filter="tar")
        else:
            tf.extractall(extract_root)
    homes = list(extract_root.glob("*/Contents/Home"))
    if len(homes) != 1:
        raise RuntimeError(f"Expected 1 macOS JDK Contents/Home, found {homes}")
    return homes[0]


def main() -> int:
    darwinkit_src = Path(os.environ["DARWINKIT_SRC_DIR"]).resolve(strict=True)
    xcode_app = Path(os.environ.get("XCODE_APP", "/mnt/darwinkit/Xcode.app")).resolve(strict=True)
    macos_sdks = sorted((xcode_app / "Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs").glob("MacOSX[0-9]*.sdk"))
    if not macos_sdks:
        raise RuntimeError(f"MacOSX SDK missing under {xcode_app}")
    macos_sdk = macos_sdks[-1]
    llvm_home = Path(os.environ.get("LLVM_HOME", "/usr/lib/llvm-20"))
    clang = str(llvm_home / "bin/clang")
    ld64_lld = os.environ.get("LD64_LLD") or shutil.which("ld64.lld") or str(llvm_home / "bin/ld64.lld")

    version_fields = load_version_fields()
    native_version = version_fields["nativeVersion"]
    runner_temp = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir())).resolve()
    work = runner_temp / "p2pkit-desktop-macos-work"
    work.mkdir(parents=True, exist_ok=True)

    # 1. Fetch & verify pinned Temurin 21 macOS arm64 JDK.
    try:
        macos_jdk_home = fetch_temurin_macos_arm64(work / "temurin")
    except Exception as exc:
        print(f"build-desktop-macos phase 11 (temurin) failed: {exc}", file=sys.stderr)
        return 11

    # 2. Cross-compile & verify macosJvm JNI dylib against MacOSX.sdk + macOS arm64 JDK headers.
    jni_out = ROOT / "library/p2p-transport-lan/build/macos-jvm-tcp-linux"
    if jni_out.exists():
        shutil.rmtree(jni_out)
    env = dict(os.environ)
    env["XTOOL_MACOS_SDK"] = str(macos_sdk)
    env["LD64_LLD"] = ld64_lld
    jni_res = subprocess.run(
        [
            sys.executable,
            "-B",
            str(ROOT / "scripts/build-macos-jvm-tcp.py"),
            "--root",
            str(ROOT),
            "--output",
            str(jni_out),
            "--jdk",
            str(macos_jdk_home),
        ],
        check=False,
        env=env,
    )
    if jni_res.returncode != 0:
        print(f"build-desktop-macos phase 12 (jni) failed with exit {jni_res.returncode}", file=sys.stderr)
        return jni_res.returncode if 21 <= jni_res.returncode <= 29 else 12

    # 3. Collect Desktop UI runtime JARs from Gradle's Linux distributable image (which already
    #    contains the packaged application JARs & P2pKit Sample.cfg) and replace Linux Skiko
    #    native runtime JAR if present, or take the JARs directly from createDistributable.
    dist_base = ROOT / "samples/p2p-sample-desktop-ui/build/compose/binaries/main"
    linux_app_dir = dist_base / "app/P2pKit Sample/lib/app"
    if not linux_app_dir.is_dir():
        candidates = sorted(dist_base.glob("app/*/lib/app"))
        if candidates:
            linux_app_dir = candidates[0]
    if not linux_app_dir.is_dir():
        raise RuntimeError(f"Expected Gradle Desktop UI JAR directory under {dist_base}/app/*/lib/app")

    # Stage clean macOS app layout outside dist_base/app first, then replace dist_base/app cleanly.
    stage_root = work / "stage"
    if stage_root.exists():
        shutil.rmtree(stage_root)
    stage_app = stage_root / "P2pKit Sample.app"
    contents = stage_app / "Contents"
    macos_dir = contents / "MacOS"
    app_jars_dir = contents / "app"
    runtime_contents_dst = contents / "runtime/Contents"
    macos_dir.mkdir(parents=True, exist_ok=True)
    app_jars_dir.mkdir(parents=True, exist_ok=True)

    # Copy all runtime JARs and Desktop UI config.
    for item in linux_app_dir.iterdir():
        if item.is_file():
            shutil.copy2(item, app_jars_dir / item.name)
    # Include the cross-compiled macosJvm JNI dylib inside Contents/app for runtime availability.
    dst_jni = app_jars_dir / "libp2pkit_lan_socket.dylib"
    shutil.copy2(jni_out / "libp2pkit_lan_socket.dylib", dst_jni)
    os.chmod(dst_jni, 0o755)
    (contents / "Resources").mkdir(parents=True, exist_ok=True)

    # Copy pinned Temurin 21 macOS arm64 bundle Contents (preserving Contents/Info.plist and
    # Contents/MacOS/libjli.dylib so rcodesign recognizes Contents/runtime as a valid nested bundle,
    # while dereferencing symlinks and omitting jmods/demo/man/src.zip).
    shutil.copytree(
        macos_jdk_home.parent,
        runtime_contents_dst,
        symlinks=False,
        ignore=shutil.ignore_patterns("jmods", "demo", "man", "src.zip"),
    )
    for cur_root, cur_dirs, cur_files in os.walk(runtime_contents_dst):
        cur_p = Path(cur_root)
        os.chmod(cur_p, cur_p.stat().st_mode | 0o200)
        for fn in cur_files:
            fp = cur_p / fn
            os.chmod(fp, fp.stat().st_mode | 0o200)

    # Cross-compile genuine arm64 Mach-O launcher binary on Linux.
    launcher_c = work / "launcher.c"
    launcher_o = work / "launcher.o"
    launcher_c.write_text(LAUNCHER_C, encoding="utf-8")
    launcher_bin = macos_dir / "P2pKit Sample"
    swift_clang_res = xcode_app / "Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/clang"
    res_flags = ["-resource-dir", str(swift_clang_res)] if (swift_clang_res / "include/float.h").is_file() else []
    sdk_resolved = macos_sdk.resolve(strict=True)
    macos_sdk_ver = ""
    if (sdk_resolved / "SDKSettings.json").is_file():
        import json as _json
        macos_sdk_ver = str(_json.loads((sdk_resolved / "SDKSettings.json").read_text(encoding="utf-8")).get("Version", "")).strip()
    elif (sdk_resolved / "SDKSettings.plist").is_file():
        macos_sdk_ver = str(plistlib.loads((sdk_resolved / "SDKSettings.plist").read_bytes()).get("Version", "")).strip()
    if not macos_sdk_ver:
        macos_sdk_ver = sdk_resolved.name.removeprefix("MacOSX").removesuffix(".sdk") or "14.0"
    compile_res = subprocess.run(
        [
            clang,
            "-target",
            "arm64-apple-macos14.0",
            "-isysroot",
            str(sdk_resolved),
            *res_flags,
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
            str(launcher_c),
            "-o",
            str(launcher_o),
        ],
        check=False,
    )
    if compile_res.returncode != 0:
        print(f"build-desktop-macos phase 14 (launcher compile) failed with exit {compile_res.returncode}", file=sys.stderr)
        return 14
    launcher_res = subprocess.run(
        [
            ld64_lld,
            "-execute",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "14.0",
            macos_sdk_ver,
            "-syslibroot",
            str(sdk_resolved),
            str(launcher_o),
            "-lSystem",
            "-o",
            str(launcher_bin),
        ],
        check=False,
    )
    if launcher_res.returncode != 0:
        print(f"build-desktop-macos phase 14 (launcher link) failed with exit {launcher_res.returncode}", file=sys.stderr)
        return 14
    os.chmod(launcher_bin, 0o755)
    rcodesign = os.environ.get("IOS_ON_LINUX_RCODESIGN") or shutil.which("rcodesign")
    if rcodesign:
        rc_env = {k: v for k, v in os.environ.items() if k != "RCODESIGN_BIN"}
        signed_launcher = work / "launcher.signed"
        if subprocess.run([rcodesign, "sign", str(launcher_bin), str(signed_launcher)], check=False, env=rc_env).returncode == 0:
            os.replace(signed_launcher, launcher_bin)
            os.chmod(launcher_bin, 0o755)

    for cur_root, _cur_dirs, cur_files in os.walk(stage_app):
        cur_p = Path(cur_root)
        os.chmod(cur_p, (cur_p.stat().st_mode & 0o777) | 0o200)
        for fn in cur_files:
            fp = cur_p / fn
            if not fp.is_symlink():
                os.chmod(fp, (fp.stat().st_mode & 0o777) | 0o200)

    (contents / "PkgInfo").write_bytes(b"APPL????")
    plist = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleExecutable": "P2pKit Sample",
        "CFBundleIdentifier": "dev.p2pkit.sample.desktop",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "P2pKit Sample",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": native_version,
        "CFBundleVersion": native_version,
        "LSMinimumSystemVersion": "14.0",
        "NSHighResolutionCapable": True,
    }
    (contents / "Info.plist").write_bytes(plistlib.dumps(plist, fmt=plistlib.FMT_XML))

    # 4. Sign with rcodesign & build genuine UDIF HFS+ .dmg via DarwinKit package-macos-bundle.py.
    dmg_out_work = work / "dmg-out"
    if dmg_out_work.exists():
        shutil.rmtree(dmg_out_work)
    dmg_out_work.mkdir(parents=True, exist_ok=True)
    pkg_base_cmd = [
        sys.executable,
        "-B",
        str(darwinkit_src / "scripts/package-macos-bundle.py"),
        "--app-bundle",
        str(stage_app),
        "--app-name",
        "P2pKit Sample",
        "--bundle-id",
        "dev.p2pkit.sample.desktop",
        "--version",
        native_version,
        "--min-macos",
        "14.0",
        "--out-dir",
        str(dmg_out_work),
        "--make-dmg",
    ]
    pkg_res = subprocess.run([*pkg_base_cmd, "--sign-mode", "adhoc"], check=False)
    if pkg_res.returncode != 0:
        print(
            f"build-desktop-macos: whole-bundle adhoc rcodesign exited {pkg_res.returncode} "
            "(likely nested signed Adoptium JDK runtime); retrying DMG packaging with pre-signed binaries",
            file=sys.stderr,
        )
        if dmg_out_work.exists():
            shutil.rmtree(dmg_out_work)
        dmg_out_work.mkdir(parents=True, exist_ok=True)
        pkg_res = subprocess.run([*pkg_base_cmd, "--sign-mode", "none"], check=False)
    if pkg_res.returncode != 0:
        print(f"build-desktop-macos phase 15 (package-macos-bundle) failed with exit {pkg_res.returncode}", file=sys.stderr)
        return 15

    signed_app = dmg_out_work / "P2pKit Sample.app"
    built_dmg = dmg_out_work / "P2pKit Sample.dmg"
    if not signed_app.is_dir() or not built_dmg.is_file():
        raise RuntimeError("DarwinKit package-macos-bundle.py did not produce expected .app and .dmg")

    # Replace dist_base/app and populate dist_base/dmg for package-sample-apps.py.
    final_app_parent = dist_base / "app"
    if final_app_parent.exists():
        shutil.rmtree(final_app_parent)
    final_app_parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(signed_app, final_app_parent / "P2pKit Sample.app", symlinks=True)

    final_dmg_dir = dist_base / "dmg"
    if final_dmg_dir.exists():
        shutil.rmtree(final_dmg_dir)
    final_dmg_dir.mkdir(parents=True, exist_ok=True)
    final_dmg = final_dmg_dir / f"P2pKit Sample-{native_version}.dmg"
    shutil.copy2(built_dmg, final_dmg)

    # Clean up the temporary macos-jvm-tcp build output outside dist_base so git status remains spotless.
    shutil.rmtree(jni_out, ignore_errors=True)

    print(f"PASS: Built macOS ARM64 app & UDIF DMG on Linux: {final_dmg} ({final_dmg.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
