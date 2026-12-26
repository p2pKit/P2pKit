#!/usr/bin/env python3
"""Create-only offline C/JNI controls; no Windows emulation, DLL load, installation or application action."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

LARGE_STACK_TOKENS = ("PWP_PATH_LIMIT", "PWP_DIRECTORY_BUFFER_LIMIT", "PWP_TOKEN_BUFFER_LIMIT")


def strip_c_comments_and_strings(source):
    """Strip C comments and string/char literals while preserving line structure."""
    pattern = re.compile(
        r'/\*.*?\*/|//[^\n]*|L?"(?:\\.|[^"\\])*"|L?\'(?:\\.|[^\'\\])*\'',
        re.DOTALL,
    )
    return pattern.sub(lambda match: "\n" * match.group(0).count("\n"), source)


def check_win32_stack_bounds(win32_path):
    """Verify profile_win32.c keeps all large path/directory/token buffers off the C stack."""
    raw = Path(win32_path).read_text(encoding="utf-8")
    code = strip_c_comments_and_strings(raw)
    if "pwp_scratch scratch;" not in code:
        raise ValueError("profile_win32.c must embed pwp_scratch inside static pwp_context")
    if "same_joined_path(" not in code:
        raise ValueError("profile_win32.c must use zero-buffer same_joined_path in held_lease_verify")
    # Locate the two static-context struct definitions that legitimately own large arrays:
    # pwp_entry (inside static pwp_context.entries) and pwp_scratch (inside static pwp_context.scratch).
    allowed_spans = []
    for typedef_name in ("pwp_entry", "pwp_scratch"):
        pattern = re.compile(r"typedef\s+struct\s*\{[^{}]*\}\s*" + typedef_name + r"\s*;", re.DOTALL)
        matches = list(pattern.finditer(code))
        if len(matches) != 1:
            raise ValueError(f"Expected exactly one typedef struct {typedef_name} in profile_win32.c")
        allowed_spans.append((matches[0].start(), matches[0].end()))
    array_decl = re.compile(
        r"\[\s*(?:PWP_PATH_LIMIT|PWP_DIRECTORY_BUFFER_LIMIT|PWP_TOKEN_BUFFER_LIMIT|4096u?)\s*\]"
    )
    violations = []
    for match in array_decl.finditer(code):
        pos = match.start()
        if any(start <= pos < end for start, end in allowed_spans):
            continue
        line_no = code.count("\n", 0, pos) + 1
        line_text = raw.splitlines()[line_no - 1].strip()
        violations.append(f"line {line_no}: disallowed stack/non-context buffer: {line_text}")
    if violations:
        raise ValueError("profile_win32.c large stack buffer violation(s):\n" + "\n".join(violations))
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stack-guard-only", action="store_true",
                        help="Run only the portable profile_win32.c stack-frame source guard")
    parser.add_argument("--output", type=Path, help="New private directory outside this checkout")
    parser.add_argument("--clang", type=Path, help="Existing trusted absolute Apple Clang path")
    parser.add_argument("--jdk", type=Path, help="Existing trusted JDK17 home; no download")
    args = parser.parse_args()
    source = Path(__file__).resolve().parent
    check_win32_stack_bounds(source / "profile_win32.c")
    if args.stack_guard_only:
        print(json.dumps({"passed": True, "scope": "WIN32_STACK_SOURCE_GUARD"}))
        return 0
    if not args.output or not args.clang or not args.jdk:
        parser.error("--output, --clang, and --jdk are required unless --stack-guard-only is set")
    repository = source.parents[3]
    if sys.platform != "darwin":
        parser.error("This maintained command is the Mac portable check, not Windows qualification")
    if not args.output.is_absolute() or repository in args.output.resolve().parents:
        parser.error("Use a new absolute output directory outside the checkout")
    if not args.clang.is_absolute() or not args.clang.is_file() or not args.jdk.is_absolute():
        parser.error("Existing absolute tool paths required")
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    inputs = sorted(source.glob("*.c")) + sorted(source.glob("*.h")) + sorted((source / "tests").rglob("*.c"))
    inputs += [Path(__file__).resolve()]
    def hashes():
        return {str(p.relative_to(source)): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
    before = hashes()
    executable = args.output / "profile-policy-test"
    stage = args.output / "profile-stage-test"
    lock = args.output / "profile-lock-test"
    deletion = args.output / "profile-delete-test"
    child = args.output / "profile-child-test"
    role = args.output / "profile-role-test"
    candidate = args.output / "profile-candidate-test"
    rename = args.output / "profile-rename-test"
    sync = args.output / "profile-sync-test"
    replace = args.output / "profile-replace-test"
    record_write = args.output / "profile-write-test"
    record_delete = args.output / "profile-record-delete-test"
    namespace = args.output / "profile-namespace-test"
    publication_probe = args.output / "profile-publication-probe-test"
    creation_result = args.output / "profile-creation-result-test"
    token_sid = args.output / "profile-token-sid-test"
    commands = [
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_policy_test.c"), "-o", str(executable)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic", "-fsyntax-only",
         "-I" + str(args.jdk / "include"), "-I" + str(args.jdk / "include/darwin"), str(source / "profile_jni.c")],
        [str(executable)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_stage_test.c"), "-o", str(stage)],
        [str(stage)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_lock_test.c"), "-o", str(lock)],
        [str(lock)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_delete_test.c"), "-o", str(deletion)],
        [str(deletion)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_child_test.c"), "-o", str(child)],
        [str(child)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_role_test.c"), "-o", str(role)],
        [str(role)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_candidate_test.c"), "-o", str(candidate)],
        [str(candidate)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_rename_test.c"), "-o", str(rename)],
        [str(rename)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_sync_test.c"), "-o", str(sync)],
        [str(sync)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_replace_test.c"), "-o", str(replace)],
        [str(replace)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_write_test.c"), "-o", str(record_write)],
        [str(record_write)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_record_delete_test.c"), "-o", str(record_delete)],
        [str(record_delete)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_namespace_test.c"), "-o", str(namespace)],
        [str(namespace)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_publication_probe_test.c"), "-o", str(publication_probe)],
        [str(publication_probe)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_creation_result_test.c"), "-o", str(creation_result)],
        [str(creation_result)],
        [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
         "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source / "profile_policy.c"),
         str(source / "tests/profile_token_sid_test.c"), "-o", str(token_sid)],
        [str(token_sid)],
    ]
    # The real shared controller/JNI TU are instrumented only at allocation and explicit wipe boundaries.
    # Backend and JNI vtable in this harness are mocks, not fake Windows headers or runtime proof.
    flags = [str(args.clang), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
             "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    jni_flags = ["-I" + str(args.jdk / "include"), "-I" + str(args.jdk / "include/darwin")]
    policy_object, jni_object = args.output / "buffer-policy.o", args.output / "buffer-jni.o"
    buffer_test, jni_test = args.output / "profile-buffer-test", args.output / "profile-jni-test"
    commands += [
        flags + ["-Dcalloc=pwp_test_calloc", "-Dfree=pwp_test_free", "-c", str(source / "profile_policy.c"),
                 "-o", str(policy_object)],
        flags + jni_flags + ["-Dmalloc=pwp_test_malloc", "-Dcalloc=pwp_test_calloc", "-Dfree=pwp_test_free",
                             "-Dpwp_clear=pwp_test_clear",
                             "-c", str(source / "profile_jni.c"), "-o", str(jni_object)],
        flags + [str(source / "tests/profile_buffer_test.c"), str(policy_object), "-o", str(buffer_test)],
        [str(buffer_test)],
        flags + jni_flags + [str(source / "tests/profile_jni_test.c"), str(policy_object), str(jni_object),
                             "-o", str(jni_test)],
        [str(jni_test)],
    ]
    registration_test = args.output / "profile-jni-registration-test"
    commands += [flags + jni_flags + [str(source / "profile_jni_registration.c"),
                                      str(source / "tests/profile_jni_registration_test.c"),
                                      "-o", str(registration_test)]]
    registration_modes = (
        "ok", "arguments", "detached", "nullenv", "version", "vm", "vmerror", "pending", "push", "push-pending",
        "owner", "owner-null", "class-global", "class-global-null", "register-error", "register-noerror",
        "register-pending", "retain-error", "pop-error", "double-error", "lost-primary", "reenter", "mutate",
        "push-null", "class-global-pending", "retain-pending", "lost-exception",
    )
    commands += [[str(registration_test), mode] for mode in registration_modes]
    commands += [[str(registration_test), "address", str(index)] for index in range(23)]
    commands += [[str(registration_test), mode, str(index)] for mode in ("fault", "null") for index in range(32)]
    results = []
    for index, command in enumerate(commands):
        with (args.output / f"{index}-stdout.log").open("xb") as stdout:
            with (args.output / f"{index}-stderr.log").open("xb") as stderr:
                try:
                    completed = subprocess.run(command, stdout=stdout, stderr=stderr, timeout=120, check=False)
                    outcome = {"command": command, "exitCode": completed.returncode, "timedOut": False}
                except subprocess.TimeoutExpired:
                    outcome = {"command": command, "exitCode": None, "timedOut": True}
        results.append(outcome)
        if outcome["exitCode"] != 0:
            break
    receipt = {"scope": "MAC_PORTABLE_C_AND_JNI_SYNTAX_NOT_WINDOWS_RUNTIME", "sourceHashes": before,
               "sourceUnchanged": before == hashes(), "results": results,
               "passed": len(results) == len(commands) and all(r["exitCode"] == 0 for r in results) and before == hashes()}
    with (args.output / "result.json").open("x") as target:
        json.dump(receipt, target, indent=2)
        target.write("\n")
    print(json.dumps({"passed": receipt["passed"], "evidence": str(args.output / "result.json")}))
    return 0 if receipt["passed"] and receipt["sourceUnchanged"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
