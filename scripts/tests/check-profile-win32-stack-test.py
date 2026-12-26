#!/usr/bin/env python3
"""Source-guard unit tests verifying profile_win32.c keeps large buffers off the C stack."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
WIN_PROFILE = ROOT / "samples/p2p-sample-rpc/native/windows-profile"
SPEC = importlib.util.spec_from_file_location("check_portable", WIN_PROFILE / "check-portable.py")
PORTABLE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PORTABLE)


class ProfileWin32StackGuardTests(unittest.TestCase):
    def setUp(self):
        self.win32_path = WIN_PROFILE / "profile_win32.c"
        self.source = self.win32_path.read_text(encoding="utf-8")

    def test_actual_profile_win32_has_zero_large_stack_locals(self):
        self.assertTrue(PORTABLE.check_win32_stack_bounds(self.win32_path))

    def test_detects_stack_local_path_directory_token_and_stream_buffers(self):
        regressions = (
            "static void bad(void) { WCHAR path[PWP_PATH_LIMIT]; (void)path; }\n",
            "static void bad(void) { unsigned char buf[PWP_DIRECTORY_BUFFER_LIMIT]; (void)buf; }\n",
            "static void bad(void) { unsigned char tok[PWP_TOKEN_BUFFER_LIMIT]; (void)tok; }\n",
            "static void bad(void) { unsigned char streams[4096]; (void)streams; }\n",
            "typedef struct { WCHAR target_path[PWP_PATH_LIMIT]; } pwp_bad_op;\n",
        )
        for snippet in regressions:
            with self.subTest(snippet=snippet.strip()), tempfile.TemporaryDirectory() as tmp:
                mutated = Path(tmp) / "profile_win32.c"
                mutated.write_text(self.source + "\n" + snippet, encoding="utf-8")
                with self.assertRaises(ValueError):
                    PORTABLE.check_win32_stack_bounds(mutated)

    def test_comments_do_not_trigger_false_positives_or_mask_missing_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            commented = Path(tmp) / "profile_win32.c"
            commented.write_text(
                self.source + "\n/* WCHAR ignored[PWP_PATH_LIMIT]; */\n",
                encoding="utf-8",
            )
            self.assertTrue(PORTABLE.check_win32_stack_bounds(commented))
        with tempfile.TemporaryDirectory() as tmp:
            missing_helper = Path(tmp) / "profile_win32.c"
            missing_helper.write_text(
                self.source.replace("same_joined_path(", "other_helper("),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                PORTABLE.check_win32_stack_bounds(missing_helper)


if __name__ == "__main__":
    unittest.main()
