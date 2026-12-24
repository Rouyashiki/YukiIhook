# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

"""Exercise overlay reuse without downloading LLVM or invoking an NDK build."""

import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import sys
import subprocess
import tempfile
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location(
    "cet_runtime", Path(__file__).resolve().parents[1] / "tools/build_android_cet_runtime.py"
)
RUNTIME = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNTIME)


class OverlayTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.out = self.root / "overlay"
        self.build = self.out / "build-unwind"
        RUNTIME.write_build_marker(self.build, self.build.name)
        self.manifest = self.out / "yukiihook-cet-runtime.json"
        self.manifest.write_text(json.dumps({
            "abi": "x86", "api": "23", "ndk_revision": RUNTIME.NDK_REVISION,
            "llvm_revision": RUNTIME.LLVM_REVISION,
        }))
        self.marker = self.out / RUNTIME.OUTPUT_MARKER_NAME

    def assert_rejected(self):
        args = ["tool", "--ndk", str(self.root / "ndk"), "--llvm-source", str(self.root / "llvm"),
                "--output", str(self.out), "--abi", "x86_64", "--fetch"]
        with mock.patch.object(sys, "argv", args), contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as error:
            RUNTIME.main()
        self.assertEqual(error.exception.code, 2)
        self.assertTrue(self.manifest.is_file())
        self.assertTrue(self.build.is_dir())

    def test_legacy_manifest_only_accepted_without_a_marker(self):
        RUNTIME.validate_output_dir(self.out)
        self.marker.write_text("{}")
        self.assert_rejected()
        self.assertEqual(self.marker.read_text(), "{}")

    def test_linked_marker_does_not_authorize_reuse(self):
        other = self.root / "other"
        other.write_text("keep")
        self.marker.symlink_to(other)
        self.assert_rejected()
        self.assertEqual(other.read_text(), "keep")

    def test_reject_linked_artifact_before_cleanup(self):
        RUNTIME.write_output_marker(self.out)
        RUNTIME.validate_output_dir(self.out)
        (self.out / "crtend_so.o").symlink_to(self.root / "absent")
        self.assert_rejected()

    def test_linked_source_marker_does_not_authorize_fetch(self):
        source = self.root / "llvm"
        marker = source / RUNTIME.SOURCE_MARKER_REL
        marker.parent.mkdir(parents=True)
        other = self.root / "other"
        other.write_text(json.dumps({"managed_by": RUNTIME.MANAGED_BY}))
        marker.symlink_to(other)
        self.assertFalse(RUNTIME.is_managed_llvm_source(source))

    def test_cmake_rejects_incomplete_overlay_before_packaging(self):
        repo = Path(__file__).resolve().parents[1]
        cmake = repo / "cmake"
        ndk = self.root / "ndk"
        ndk.mkdir()
        (ndk / "source.properties").write_text(f"Pkg.Revision = {RUNTIME.NDK_REVISION}\n")
        manifest = {
            "abi": "x86_64", "api": "23", "ndk_revision": RUNTIME.NDK_REVISION,
            "llvm_revision": RUNTIME.LLVM_REVISION,
        }
        for name, extension in (("crtbegin", "cpp"), ("crtend", "S")):
            manifest[f"{name}_sha256"] = hashlib.sha256(
                (cmake / "runtime" / f"android_{name}.{extension}").read_bytes()
            ).hexdigest()
        self.manifest.write_text(json.dumps(manifest))
        artifacts = ("crtbegin_so.o", "crtend_so.o", "libunwind.a", "LICENSE-libunwind.txt")
        for name in artifacts:
            (self.out / name).write_bytes(b"fixture")
        source = self.root / "project"
        source.mkdir()
        (source / "dummy.c").write_text("int fixture(void) { return 0; }\n")
        (source / "CMakeLists.txt").write_text(
            "cmake_minimum_required(VERSION 3.22)\n"
            "project(overlay_fixture C)\n"
            "include(GNUInstallDirs)\n"
            "set(ANDROID TRUE)\nset(YUKIIHOOK_TARGET_IS_INTEL TRUE)\n"
            "set(YUKIIHOOK_LIBRARY_TYPE SHARED)\nset(ANDROID_ABI x86_64)\n"
            "set(ANDROID_PLATFORM_LEVEL 23)\n"
            f'set(ANDROID_NDK "{ndk.as_posix()}")\n'
            f'set(YUKIIHOOK_CET_RUNTIME_DIR "{self.out.as_posix()}")\n'
            "add_library(yukiihook SHARED dummy.c)\n"
            f'include("{(cmake / "YukiIhookCetRuntime.cmake").as_posix()}")\n'
        )

        generator = ["-G", "Ninja"] if shutil.which("ninja") else []

        def configure():
            return subprocess.run(
                ["cmake", *generator, "-S", str(source), "-B", str(self.root / "build")],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False
            )

        result = configure()
        self.assertEqual(result.returncode, 0, result.stdout)
        for name in artifacts:
            with self.subTest(name=name):
                path = self.out / name
                path.write_bytes(b"")
                result = configure()
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(f"Empty CET runtime file: {name}", result.stdout)
                path.write_bytes(b"fixture")
        result = configure()
        self.assertEqual(result.returncode, 0, result.stdout)


if __name__ == "__main__":
    unittest.main()
