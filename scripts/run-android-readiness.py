#!/usr/bin/env python3
"""Opt-in real ART 128/256 raw-I/O probe; not authenticated RPC or physical/mobile capacity qualification."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("android_owner", ROOT / "scripts/run-android-ui-validation.py")
owner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owner)
need = owner.need
PACKAGE = "dev.p2pkit.transport.lan.test"
RUNNER = "dev.p2pkit.transport.lan.LanReadinessInstrumentation"
SCOPE = "RAW_ANDROID_IO_NOT_AUTHENTICATED_RPC_OR_PHYSICAL_QUALIFICATION"
INTEROP_SCOPE = "ANDROID_ART_INDEPENDENT_SECURE_V2_INTEROP"
REQUIRED_INTEROP_NEGATIVE_SERVER_SCENARIOS = frozenset({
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
})


def verify_installed_apk(device, installed, source_apk, report, run):
    """Hash actual installed bytes, without a guest hash utility or the adb sync STAT protocol."""
    size = source_apk.stat().st_size
    need(0 < size <= 256 * 1024 * 1024, "Missing/oversized source APK")
    need(re.fullmatch(r"package:/data/app/(?:[-A-Za-z0-9_.~+=]+/)+base\.apk", installed) and
         all(part not in (".", "..") for part in installed.removeprefix("package:").split("/")),
         "Ambiguous installed APK")
    # A new private destination prevents adb from accidentally reusing an earlier observation.
    # Do not retain a second APK in the evidence bundle; preserve its bound digest instead.
    with tempfile.TemporaryDirectory(prefix="installed-apk-", dir=report) as directory:
        pulled = Path(directory) / "base.apk"
        path = installed.removeprefix("package:")
        # Preserve the OS observation too: API24's adb sync pull reported ENOENT for pm's path.
        # exec-out streams exact binary bytes through the public shell API, without text conversion
        # or dependency on an older device's file-transfer metadata protocol. A failed cat still fails.
        run([*device, "shell", "ls", "-ldn", str(Path(path).parent), path], check=False)
        run([*device, "exec-out", "cat", path], timeout=90, stdout_file=pulled, stdout_limit=size)
        need(pulled.is_file() and not pulled.is_symlink() and
             pulled.stat().st_size == source_apk.stat().st_size, "Incomplete installed APK observation")
        actual = hashlib.sha256(pulled.read_bytes()).hexdigest()
        need(actual == hashlib.sha256(source_apk.read_bytes()).hexdigest(),
             "Installed bytes differ from the source-built APK")
        return actual


def result(raw):
    fields, codes = {}, []
    for line in raw.decode("utf-8").splitlines():
        if line.startswith("INSTRUMENTATION_RESULT: "):
            key, value = line.removeprefix("INSTRUMENTATION_RESULT: ").split("=", 1)
            need(key not in fields, "Duplicate instrumentation field")
            fields[key] = value
        elif line.startswith("INSTRUMENTATION_CODE: "):
            codes.append(line.removeprefix("INSTRUMENTATION_CODE: "))
    need(raw.endswith(b"\n") and codes == ["-1"] and fields.get("outcome") == "PASS" and
         fields.get("completed") == "4" and fields.get("scope") == SCOPE and
         not any(key.startswith("failure") for key in fields), "Incomplete/failed Android I/O probe")
    measures = json.loads(fields["measurements"])
    need(len(measures) == 4 and {(m["backend"], m["clients"]) for m in measures} ==
         {(backend, clients) for backend in ("nio-selector", "native-os-poll") for clients in (128, 256)},
         "Wrong Android backend/capacity inventory")
    for m in measures:
        need(m["responses"] == m["clients"] * 300 and m["bytesPerResponse"] == 1024 and
             m["readinessThreads"] == (2 if m["backend"] == "native-os-poll" else 1) and
             m["threadsIdle"] - m["threadsBefore"] < 80 and
             m["idleWallNs"] >= 5_000_000_000 and m["activeWallNs"] > 0,
             "Incomplete Android workload/resource evidence")
    return measures


def interop_result(raw, receipt, expected_api):
    fields, codes = {}, []
    for line in raw.decode("utf-8").splitlines():
        if line.startswith("INSTRUMENTATION_RESULT: "):
            key, value = line.removeprefix("INSTRUMENTATION_RESULT: ").split("=", 1)
            need(key not in fields, "Duplicate interop instrumentation field")
            fields[key] = value
        elif line.startswith("INSTRUMENTATION_CODE: "):
            codes.append(line.removeprefix("INSTRUMENTATION_CODE: "))
    need(raw.endswith(b"\n") and codes == ["-1"] and fields.get("outcome") == "PASS" and
         fields.get("scope") == INTEROP_SCOPE and
         not any(key.startswith("failure") for key in fields),
         "Incomplete/failed Android ART secure-v2 interop instrumentation")
    summary = json.loads(fields["summary"])
    need(summary.get("apiLevel") == expected_api and
         summary.get("rekeyKatVerified") is True and
         summary.get("durableDestinationVerified") is True and
         summary.get("initiatorEchoed") == 2 and
         summary.get("initiatorFileSize") == 128 * 1024 and
         re.fullmatch(r"[0-9a-f]{64}", str(summary.get("initiatorFileSha256", ""))) and
         summary.get("responderTexts") == "ready-from-android-art-responder,reply-from-android-art-responder" and
         summary.get("inboundRejectionsPassed") == 3 and
         summary.get("negativeScenariosPassed") == 10,
         "Incomplete Android ART secure-v2 interop summary")
    if expected_api >= 28:
        need(summary.get("aeadProvider") == "AndroidOpenSSL",
             "Android API 28+ interop must verify AndroidOpenSSL (Conscrypt) AEAD provider")
    events = receipt.get("events")
    need(isinstance(events, list) and len(events) >= 15, "Incomplete broker interop receipt")
    serve_events = [e for e in events if e.get("op") == "serve"]
    dial_events = [e for e in events if e.get("op") == "dial"]
    roundtrips = [e for e in serve_events if e.get("scenario") == "roundtrip" and e.get("exitCode") == 0]
    need(len(roundtrips) == 1, "Missing passing Android initiator roundtrip in broker receipt")
    rt = roundtrips[0]["result"]
    committed = rt.get("committedFiles", [])
    need(rt.get("echoed") == 2 and len(committed) == 1 and
         committed[0].get("sha256") == summary["initiatorFileSha256"] and
         committed[0].get("sizeBytes") == summary["initiatorFileSize"],
         "Broker roundtrip file commit disagrees with Android ART summary")
    seen_neg_serve = {e.get("scenario") for e in serve_events}
    need(REQUIRED_INTEROP_NEGATIVE_SERVER_SCENARIOS <= seen_neg_serve,
         "Missing negative server interop scenarios in broker receipt")
    passing_dials = [e for e in dial_events if e.get("scenario") == "initiator-roundtrip" and e.get("exitCode") == 0]
    need(len(passing_dials) == 1, "Missing passing Python initiator -> Android responder event")
    rejected_dials = {e.get("scenario") for e in dial_events if e.get("exitCode", 0) != 0}
    need({"initiator-roundtrip", "downgrade-v1-preface", "low-order-flight1"} <= rejected_dials,
         "Missing rejected inbound dial controls in broker receipt")
    return dict(scope=INTEROP_SCOPE, summary=summary, brokerEventCount=len(events))


def run_secure_v2_interop(sdk, device, server_port, console_port, expected_api, report, run, env):
    receipt_path = report / "android-interop-receipt.json"
    broker_log = report / "android-interop-broker.log"
    broker_cmd = [
        sys.executable, "-B", str(ROOT / "scripts/independent_secure_v2_peer.py"), "broker",
        "--host", "127.0.0.1", "--port", "0",
        "--adb-bin", str(sdk / "platform-tools/adb"),
        "--adb-port", str(server_port),
        "--adb-serial", f"emulator-{console_port}",
        "--receipt", str(receipt_path),
    ]
    broker_proc = None
    broker_port = 0
    with broker_log.open("xb") as err_capture:
        broker_proc = subprocess.Popen(
            broker_cmd, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=err_capture, text=True,
        )
        try:
            ready_line = broker_proc.stdout.readline().strip() if broker_proc.stdout else ""
            need(ready_line.startswith("BROKER_READY_KV\tport="),
                 f"Interop broker failed to start: {ready_line!r}")
            broker_port = int(ready_line.split("port=", 1)[1].split("\t", 1)[0])
            raw = run([
                *device, "shell", "am", "instrument", "-w", "-r",
                "-e", "mode", "secure-v2-interop",
                "-e", "brokerHost", "10.0.2.2",
                "-e", "brokerPort", str(broker_port),
                PACKAGE + "/" + RUNNER,
            ], timeout=300)[1]
            (report / "interop-instrumentation.txt").write_bytes(raw)
        finally:
            if broker_port:
                try:
                    with socket.create_connection(("127.0.0.1", broker_port), timeout=5.0) as sock:
                        sock.sendall((json.dumps({"op": "shutdown"}) + "\n").encode("utf-8"))
                        sock.recv(1024)
                except OSError:
                    pass
            if broker_proc is not None:
                try:
                    broker_proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    broker_proc.kill()
                    broker_proc.wait(timeout=10)
    need(receipt_path.is_file(), "Missing Android interop broker receipt")
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    return interop_result(raw, receipt, expected_api)


def sample_controls(sdk, device, report, run):
    """Existing real Keystore/app controls on the SAME owned API24 AVD, not an old handoff campaign."""
    def module(name, filename):
        spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
        value = importlib.util.module_from_spec(spec)
        sys.modules[name] = value
        spec.loader.exec_module(value)
        return value

    admission = module("rpc_io_sample_controls", "run-rpc-android-controls.py")
    manifest_check = module("rpc_io_sample_manifest", "run-android-art-smoke.py")
    outputs = ROOT / "samples/p2p-sample-android/build/outputs/apk"
    package = admission.PACKAGE
    apks = {
        package: outputs / "debug/p2p-sample-android-debug.apk",
        package + ".test": outputs / "androidTest/debug/p2p-sample-android-debug-androidTest.apk",
    }
    installed_hashes = {}
    for name, apk in apks.items():
        need(apk.is_file() and not apk.is_symlink(), "Source-built sample APK missing")
        raw = run([sdk / "cmdline-tools/latest/bin/apkanalyzer", "manifest", "print", apk], timeout=90)[1]
        (report / ("sample-test-manifest.xml" if name.endswith(".test") else "sample-manifest.xml")).write_bytes(raw)
        if name.endswith(".test"):
            manifest_check.verify_test_apk_manifest(raw)
        else:
            need(ET.fromstring(raw).get("package") == package, "Wrong sample app package")
        run([*device, "install", "--no-streaming", apk], timeout=120)
        installed = run([*device, "shell", "pm", "path", name])[1].decode().strip()
        installed_hashes[name] = verify_installed_apk(device, installed, apk, report, run)
    token = uuid.uuid4().hex
    raw = run([*device, "shell", "am", "instrument", "-w", "-r", "-e", "token", token,
               "-e", "scope", "supplemental-api24-rpc-controls",
               package + ".test/" + manifest_check.RPC_INSTRUMENTATION], timeout=120)[1]
    (report / "sample-instrumentation.txt").write_bytes(raw)
    observed = admission.assess_instrumentation(raw.decode(), token)
    for name in reversed(apks):
        run([*device, "uninstall", name], timeout=60)
    return dict(scope=admission.SCOPE, installedApkSha256=installed_hashes, instrumentation=observed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", type=int, choices=(24, 35), required=True)
    parser.add_argument("--interop-only", action="store_true",
                        help="Run only live Android ART secure-v2 interop against the independent Python peer.")
    args = parser.parse_args()
    need(sys.platform == "linux" and os.access("/dev/kvm", os.R_OK | os.W_OK), "Actual readable/writable KVM required")
    need(re.fullmatch(r"[0-9a-f]{32}", os.environ.get("P2PKIT_AUDIT_JOB_ID", "")) and
         os.environ.get("P2PKIT_CI_COMMAND_DEADLINE_NS"), "Use the maintained ci_evidence.py supervisor")
    sdk = Path(os.environ["ANDROID_HOME"]).resolve()
    image = f"system-images;android-{args.api};google_apis;x86_64"
    report = ROOT / f"build/reports/android-readiness-{args.api}"
    report.mkdir(parents=True, mode=0o700, exist_ok=False)
    env = dict(os.environ)
    counter = 0
    deadline = int(env["P2PKIT_CI_COMMAND_DEADLINE_NS"]) / 1_000_000_000

    def run(command, *, timeout=30, check=True, input_bytes=None, stdout_file=None, stdout_limit=16 * 1024 * 1024):
        nonlocal counter
        counter += 1
        log = report / f"command-{counter:03d}.log"
        end = min(deadline, time.monotonic() + timeout)
        with contextlib.ExitStack() as files:
            capture = files.enter_context(log.open("xb"))
            output = capture if stdout_file is None else files.enter_context(stdout_file.open("xb"))
            process = subprocess.Popen([str(item) for item in command], cwd=ROOT, env=env,
                                       stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                                       stdout=output, stderr=capture)
            try:
                if input_bytes is not None:
                    process.stdin.write(input_bytes)
                    process.stdin.close()
                while process.poll() is None:
                    need(time.monotonic() < end and log.stat().st_size <= 16 * 1024 * 1024 and
                         (stdout_file is None or stdout_file.stat().st_size <= stdout_limit),
                         f"Bounded command {counter} failed to settle")
                    time.sleep(0.1)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=10)  # Outer native scope also owns and observes descendants.
        need(not check or process.returncode == 0, f"Command {counter} failed; inspect original private evidence")
        return process.returncode, log.read_bytes()

    def git(*args):
        return run(["git", *args])[1].decode().strip()

    source, tree = git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
    need(not git("status", "--porcelain=v1"), "Clean exact source required")
    tasks = [":p2p-transport-lan:assembleAndroidDeviceTest"]
    if args.api == 24 and not args.interop_only:
        tasks += [":p2p-sample-android:testDebugUnitTest", ":p2p-sample-android:assembleDebug",
                  ":p2p-sample-android:assembleDebugAndroidTest"]
    run([ROOT / "gradlew", *tasks,
         "--dependency-verification=strict",
         "--no-daemon", "--max-workers=2", "--console=plain"], timeout=1800)
    apks = list((ROOT / "library/p2p-transport-lan/build/outputs/apk").rglob("*.apk"))
    need(len(apks) == 1, "Exactly one source-built device-test APK required")
    apk = apks[0]
    raw = run([sdk / "cmdline-tools/latest/bin/apkanalyzer", "manifest", "print", apk])[1]
    (report / "manifest.xml").write_bytes(raw)
    manifest = ET.fromstring(raw)
    ns = "{http://schemas.android.com/apk/res/android}"
    instrumentation = manifest.find("instrumentation")
    need(manifest.get("package") == PACKAGE and instrumentation is not None and
         instrumentation.get(ns + "name") == RUNNER and instrumentation.get(ns + "targetPackage") == PACKAGE,
         "Wrong instrumentation package/runner")
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    private = Path(tempfile.mkdtemp(prefix="android-readiness-", dir=os.environ.get("RUNNER_TEMP")))
    for name in ("home", "android", "avd"):
        (private / name).mkdir(mode=0o700)
    env.update(HOME=str(private / "home"), ANDROID_USER_HOME=str(private / "android"),
               ANDROID_EMULATOR_HOME=str(private / "android"), ANDROID_AVD_HOME=str(private / "avd"))
    server_port, console_port = owner.free_port(), owner.emulator_port()
    env.update(ANDROID_ADB_SERVER_PORT=str(server_port), ADB_SERVER_SOCKET=f"tcp:127.0.0.1:{server_port}")
    adb = [sdk / "platform-tools/adb", "-P", str(server_port)]
    device = [*adb, "-s", f"emulator-{console_port}"]
    avd = "p2pkit-readiness-" + uuid.uuid4().hex
    emulator = None
    measures = None
    sample = None
    interop = None
    try:
        run([sdk / "cmdline-tools/latest/bin/avdmanager", "create", "avd", "--name", avd,
             "--package", image, "--path", private / "avd" / avd], timeout=90, input_bytes=b"no\n")
        config = private / "avd" / avd / "config.ini"
        config.write_text(owner.configure_new_avd_userdata(config.read_text()))
        run([*adb, "start-server"])
        with (report / "emulator.log").open("xb") as capture:
            emulator = subprocess.Popen([str(sdk / "emulator/emulator"), "-avd", avd, "-port", str(console_port),
                "-accel", "on", "-gpu", "swiftshader", "-memory", "2048", "-cores", "2", "-no-window",
                "-no-audio", "-no-boot-anim", "-no-snapshot", "-no-metrics"],
                cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=capture, stderr=capture)
            owner.admit_android_guest(run, device, emulator, avd, args.api, report)
            run([*device, "install", "--no-streaming", apk], timeout=90)
            installed = run([*device, "shell", "pm", "path", PACKAGE])[1].decode().strip()
            need(verify_installed_apk(device, installed, apk, report, run) == digest,
                 "Source-built APK changed during installed-byte observation")
            if not args.interop_only:
                raw = run([*device, "shell", "am", "instrument", "-w", "-r", PACKAGE + "/" + RUNNER], timeout=390)[1]
                (report / "instrumentation.txt").write_bytes(raw)
                measures = result(raw)
                if args.api == 24:
                    sample = sample_controls(sdk, device, report, run)
            interop = run_secure_v2_interop(sdk, device, server_port, console_port, args.api, report, run, env)
    finally:
        if emulator is not None and emulator.poll() is None:
            emulator.terminate()
            try:
                emulator.wait(timeout=20)
            except subprocess.TimeoutExpired:
                emulator.kill()
                emulator.wait(timeout=10)
        run([*adb, "kill-server"])
    need(not git("status", "--porcelain=v1") and git("rev-parse", "HEAD") == source, "Source changed")
    owner.write_json(report / "result.json", dict(source=source, tree=tree, apkSha256=digest, api=args.api,
                     scope=INTEROP_SCOPE if args.interop_only else SCOPE, measurements=measures,
                     sampleControls=sample, secureV2Interop=interop, emulatorExit=emulator.returncode,
                     cleanup="Original leader exit observed; outer native scope must verify descendants"))
    if args.interop_only:
        print(f"ANDROID_SECURE_V2_INTEROP_COMPLETE api={args.api}; verified live ART <-> independent Python peer")
    else:
        print(f"ANDROID_RAW_IO_COMPLETE api={args.api}; inspect actual measurements; no RPC/mobile-capacity credit")


if __name__ == "__main__":
    main()
