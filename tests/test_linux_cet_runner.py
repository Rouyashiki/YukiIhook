# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

"""Check CTest result handling without requiring SDE or CET hardware."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location(
    "linux_cet_runner", Path(__file__).resolve().parents[1] / "tools/run_linux_cet_tests.py"
)
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


@unittest.skipUnless(sys.platform == "linux", "the CET runner requires Linux")
class CetRunnerTests(unittest.TestCase):
    def run_case(self, *, properties=None, code=0, output="", command=True, name="fixture",
                 emulated=False):
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary)
            evidence = build / "evidence"
            test = {"name": name, "properties": [
                {"name": key, "value": value} for key, value in (properties or {}).items()
            ]}
            if command:
                test["command"] = [sys.executable] if emulated else [sys.executable, "-fsyntax-only"]
            process = mock.Mock(pid=123)
            if code == "TIMEOUT":
                process.wait.side_effect = [subprocess.TimeoutExpired("fixture", 1), 0]
            else:
                process.wait.return_value = code

            def launch(*args, **kwargs):
                if isinstance(code, OSError):
                    raise code
                kwargs["stdout"].write(output)
                return process

            argv = ["runner", "--sde", sys.executable, "--build", str(build),
                    "--output", str(evidence), "--jobs", "1"]
            with mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(RUNNER.subprocess, "check_output",
                                      return_value=json.dumps({"tests": [test]})), \
                    mock.patch.object(RUNNER, "collect_endbr_libraries", return_value=[]), \
                    mock.patch.object(RUNNER.subprocess, "Popen", side_effect=launch) as popen, \
                    mock.patch.object(RUNNER.os, "killpg") as killpg, \
                    contextlib.redirect_stdout(io.StringIO()):
                status = RUNNER.main()
            report = json.loads((evidence / "results.json").read_text())
            result = report["results"][0]
            self.assertEqual(result["test"], name)
            record, = evidence.glob("*/result.json")
            self.assertEqual(result, json.loads(record.read_text()))
            return status, result, popen.call_count, killpg.call_count

    def test_parameterized_name_keeps_its_report(self):
        status, result, launched, _ = self.run_case(name="cases/one")
        self.assertEqual((status, result["status"], launched), (0, "PASS", 1))

    def test_evidence_directories_are_distinct(self):
        names = ["fixture", "fixture", "cases/one", "@2", "results.json", ".", "..", "x" * 256,
                 "Fixture", "RESULTS.JSON"]
        folders = list(RUNNER.evidence_names([{"name": name} for name in names]))
        self.assertEqual(folders[0], "fixture")
        self.assertEqual(len({folder.casefold() for folder in folders}), len(names))
        for folder in folders:
            self.assertNotIn(folder.casefold(), ("results.json", ".", ".."))
            self.assertEqual(Path(folder).name, folder)
            self.assertLessEqual(len(folder.encode()), 255)

    def test_disabled_command_is_not_launched(self):
        status, result, launched, _ = self.run_case(properties={"DISABLED": True}, code=1)
        self.assertEqual((status, result["status"], launched), (0, "SKIP", 0))

    def test_disabled_unbuilt_target_is_skipped(self):
        status, result, launched, _ = self.run_case(properties={"DISABLED": True}, command=False)
        self.assertEqual((status, result["status"], launched), (0, "SKIP", 0))

    def test_enabled_unbuilt_target_fails(self):
        status, result, launched, _ = self.run_case(command=False)
        self.assertEqual((status, result["status"], launched), (1, "FAIL", 0))

    def test_enabled_command_is_launched(self):
        status, result, launched, _ = self.run_case(properties={"DISABLED": False})
        self.assertEqual((status, result["status"], launched), (0, "PASS", 1))

    def test_launch_failure_is_reported_even_if_diagnostic_matches(self):
        status, result, launched, killed = self.run_case(
            properties={"PASS_REGULAR_EXPRESSION": ["expected"]},
            code=FileNotFoundError("expected")
        )
        self.assertEqual((status, result["status"], result["exit"]), (1, "FAIL", "LAUNCH_ERROR"))
        self.assertEqual((launched, killed), (1, 0))

    def test_expected_diagnostic_allows_normal_nonzero_exit(self):
        status, result, _, _ = self.run_case(
            properties={"PASS_REGULAR_EXPRESSION": ["expected"]}, code=1, output="expected"
        )
        self.assertEqual((status, result["status"]), (0, "PASS"))

    def test_expected_diagnostic_does_not_mask_signal(self):
        status, result, _, _ = self.run_case(
            properties={"PASS_REGULAR_EXPRESSION": ["expected"]},
            code=-signal.SIGABRT, output="expected"
        )
        self.assertEqual((status, result["status"]), (1, "FAIL"))

    def test_expected_diagnostic_does_not_mask_timeout(self):
        status, result, _, killed = self.run_case(
            properties={"PASS_REGULAR_EXPRESSION": ["expected"]},
            code="TIMEOUT", output="expected"
        )
        self.assertEqual((status, result["status"], killed), (1, "FAIL", 1))

    def test_missing_diagnostic_fails_despite_zero_exit(self):
        status, result, _, _ = self.run_case(properties={"PASS_REGULAR_EXPRESSION": ["expected"]})
        self.assertEqual((status, result["status"]), (1, "FAIL"))

    def test_skip_text_cannot_replace_a_required_diagnostic(self):
        status, result, _, _ = self.run_case(
            properties={"PASS_REGULAR_EXPRESSION": ["expected"]}, output="SKIP unrelated case\n"
        )
        self.assertEqual((status, result["status"]), (1, "FAIL"))

    def test_host_tools_do_not_contribute_runtime_libraries(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            build = root / "build"
            build.mkdir()
            for name in ("cmake", "cc", "host.so"):
                (root / name).write_bytes(b"\x7fELF")
            fixture = build / "fixture.so"
            fixture.write_bytes(b"\x7fELF")
            check = Path(__file__).resolve().parents[1] / "cmake/CheckCetProperty.cmake"
            tests = [
                {"command": [str(root / "cmake"), "-P", str(check)]},
                {"command": [str(root / "cc"), "-fsyntax-only", "visitor.cpp"]},
            ]
            self.assertEqual(RUNNER.collect_endbr_libraries(build, tests), [fixture])

    def test_skip_return_code_remains_skipped(self):
        status, result, _, _ = self.run_case(properties={"SKIP_RETURN_CODE": 77}, code=77)
        self.assertEqual((status, result["status"]), (0, "SKIP"))

    def test_ctest_result_precedence(self):
        passed = {"PASS_REGULAR_EXPRESSION": ["absent", "example"]}
        failed = {"FAIL_REGULAR_EXPRESSION": ["output"]}
        skipped = {"SKIP_REGULAR_EXPRESSION": ["skip", "example"]}
        inverted = {"WILL_FAIL": True}
        for properties, code, expected in (
            (failed, 0, "FAIL"),
            ({**passed, **failed}, 1, "FAIL"),
            ({**passed, **failed, **skipped}, 1, "SKIP"),
            (inverted, 0, "FAIL"),
            (inverted, 1, "PASS"),
            ({**passed, **inverted}, 1, "FAIL"),
            ({**failed, **inverted}, 0, "PASS"),
            ({**skipped, **inverted}, 0, "SKIP"),
            ({**skipped, **inverted}, -signal.SIGABRT, "FAIL"),
            ({**skipped, **inverted}, "TIMEOUT", "FAIL"),
        ):
            with self.subTest(properties=properties, code=code):
                status, result, _, _ = self.run_case(
                    properties=properties, code=code, output="example output"
                )
                self.assertEqual((status, result["status"]), (int(expected == "FAIL"), expected))

    def test_sde_failure_cannot_be_an_expected_diagnostic(self):
        for code, output, properties in (
            (127, "expected", {"PASS_REGULAR_EXPRESSION": ["expected"]}),
            (1, "before\nSDE ERROR: emulator failure", {"WILL_FAIL": True}),
            (132, "SDE ERROR: Illegal instruction", {"SKIP_RETURN_CODE": 132}),
        ):
            with self.subTest(code=code):
                status, result, _, _ = self.run_case(
                    properties=properties, code=code, output=output, emulated=True
                )
                self.assertEqual((status, result["status"]), (1, "FAIL"))
                self.assertIn("SDE", result["reason"])

    def test_invalid_inputs_leave_the_evidence_path_available_for_retry(self):
        with tempfile.TemporaryDirectory() as temporary:
            evidence = Path(temporary) / "report"
            listing = json.dumps({"tests": [{"name": "fixture", "command": [sys.executable]}]})
            for option, value in (("--timeout", "nan"), ("--timeout", "inf"),
                                  ("--test-regex", "["), ("--test-regex", "absent"),
                                  ("--runtime", temporary)):
                argv = ["runner", "--sde", sys.executable, "--build", temporary,
                        "--output", str(evidence), option, value]
                with self.subTest(option=option, value=value), mock.patch.object(sys, "argv", argv), \
                        mock.patch.object(RUNNER.subprocess, "check_output", return_value=listing), \
                        contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as error:
                        RUNNER.main()
                    self.assertEqual(error.exception.code, 2)
                    self.assertFalse(evidence.exists())


if __name__ == "__main__":
    unittest.main()
