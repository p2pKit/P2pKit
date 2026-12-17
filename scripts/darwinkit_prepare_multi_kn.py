#!/usr/bin/env python3
"""Prepare a unified multi-target (ios_arm64 + ios_simulator_arm64 + ios_x64)
Kotlin/Native distribution on Linux using ios-linux/darwinkit's verified inputs."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> None:
    darwinkit_src = Path(os.environ["DARWINKIT_SRC_DIR"]).resolve(strict=True)
    base = darwinkit_src / "integrations/kotlin-linux-apple"
    work = Path(os.environ["XTOOL_WORK"]).resolve()
    version = os.environ["KOTLIN_VERSION"]
    ios_min = os.environ.get("IOS_MIN", "14.0")
    device_sdk = Path(os.environ["XTOOL_IOS_DEVICE_SDK"]).resolve(strict=True)
    sim_sdk = Path(os.environ["XTOOL_IOS_SIM_SDK"]).resolve(strict=True)
    tc_device = Path(os.environ["APPLE_TOOLCHAIN_IPHONEOS"]).resolve(strict=True)
    tc_sim = Path(os.environ["APPLE_TOOLCHAIN_IPHONESIM"]).resolve(strict=True)
    patched_jar = work / "patched-utils.jar"
    if not patched_jar.is_file():
        sys.exit(f"Missing patched-utils.jar at {patched_jar}")

    sys.path.insert(0, str(base / "patch-compiler"))
    prep = load_module("darwinkit_prepare", base / "scripts/prepare.py")
    from compile import fetch_maven  # noqa: E402

    releases = base / f"public-tool-inputs/kotlin-{version}.sha256"
    if not releases.is_file():
        sys.exit(f"Missing Kotlin/Native release manifest: {releases}")

    cache = work / "downloads"
    cache.mkdir(parents=True, exist_ok=True)
    host_archive = None
    darwin_archive = None
    for raw_line in releases.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        digest, spec = line.split()
        if spec.startswith(("http://", "https://")):
            url = spec
            name = spec.rsplit("/", 1)[-1]
        else:
            name = spec
            url = f"https://github.com/JetBrains/kotlin/releases/download/v{version}/{name}"
        dest = cache / name
        if not dest.is_file() or prep.sha256_file(dest) != digest:
            prep.download_url(url, dest)
            if prep.sha256_file(dest) != digest:
                sys.exit(f"SHA-256 mismatch for {name}")
        if "macos-aarch64" in name:
            darwin_archive = dest
        elif "linux-x86_64" in name:
            host_archive = dest

    if host_archive is None or darwin_archive is None:
        sys.exit(f"Manifest {releases} must list both linux-x86_64 and macos-aarch64 Kotlin/Native archives")

    kn_dir = work / "kn"
    prep.extract_host_archive(host_archive, kn_dir)
    for target in ("ios_arm64", "ios_simulator_arm64", "ios_x64"):
        prep.overlay_darwin_target_from_tar(darwin_archive, kn_dir, target)

    pins = {}
    for line in (base / "release-maven.sha256").read_text(encoding="utf-8").splitlines():
        if line.strip():
            d, n = line.split()
            pins[n] = d

    maven_jars = []
    for component in ("kotlin-native-utils", "kotlin-compiler-embeddable"):
        module = f"org/jetbrains/kotlin/{component}/{version}"
        artifact = f"{component}-{version}"
        mod_dir = work / "maven" / module
        mod_dir.mkdir(parents=True, exist_ok=True)
        for ext in ("pom", "jar"):
            fname = f"{artifact}.{ext}"
            dst = mod_dir / fname
            fetch_maven(f"{module}/{fname}", dst)
            if fname not in pins:
                sys.exit(f"Missing SHA-256 pin for {fname} in release-maven.sha256")
            if prep.sha256_file(dst) != pins[fname]:
                sys.exit(f"SHA-256 mismatch for Maven artifact {fname}")
        maven_jars.append(str(mod_dir / f"{artifact}.jar"))

    subprocess.run(
        [sys.executable, str(base / "scripts/overlay.py"), str(patched_jar), str(kn_dir), *maven_jars],
        check=True,
    )

    device_ver = subprocess.check_output(
        [sys.executable, str(base / "scripts/sdk.py"), str(device_sdk), "ios_arm64"],
        text=True,
    ).strip()
    sim_ver = subprocess.check_output(
        [sys.executable, str(base / "scripts/sdk.py"), str(sim_sdk), "ios_simulator_arm64"],
        text=True,
    ).strip()
    props_file = kn_dir / "konan/konan.properties"
    addition = (
        "\n# darwinkit linux_x64 multi-target iOS cross-compilation properties\n"
        f"targetSysRoot.ios_arm64={prep.prop_path(device_sdk)}\n"
        f"targetSysRoot.ios_simulator_arm64={prep.prop_path(sim_sdk)}\n"
        f"targetSysRoot.ios_x64={prep.prop_path(sim_sdk)}\n"
        f"targetToolchain.linux_x64-ios_arm64={prep.prop_path(tc_device)}\n"
        f"targetToolchain.linux_x64-ios_simulator_arm64={prep.prop_path(tc_sim)}\n"
        f"targetToolchain.linux_x64-ios_x64={prep.prop_path(tc_sim)}\n"
        f"additionalToolsDir.linux_x64={prep.prop_path(tc_sim)}\n"
        f"osVersionMin.ios_arm64={ios_min}\n"
        f"osVersionMin.ios_simulator_arm64={ios_min}\n"
        f"osVersionMin.ios_x64={ios_min}\n"
        f"sdkVersion.ios_arm64={device_ver}\n"
        f"sdkVersion.ios_simulator_arm64={sim_ver}\n"
        f"sdkVersion.ios_x64={sim_ver}\n"
    )
    with props_file.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(addition)

    print(
        f"Prepared multi-target Kotlin/Native {version} (ios_arm64/ios_simulator_arm64/ios_x64, "
        f"device SDK {device_ver}, sim SDK {sim_ver}, min iOS {ios_min}) at {kn_dir}",
        flush=True,
    )


if __name__ == "__main__":
    main()
