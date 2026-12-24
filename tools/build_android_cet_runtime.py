#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>
"""Prepare an isolated NDK r30 Intel CET runtime; never modify the NDK itself."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

LLVM_REVISION = "2d287f51eff2a5fbf84458a33f7fb2493cf67965"
NDK_REVISION = "30.0.16248370"
SOURCE_MARKER_REL = Path(".git/yukiihook-cet-llvm-source.json")
OUTPUT_MARKER_NAME = ".yukiihook-cet-output-dir.json"
BUILD_MARKER_NAME = ".yukiihook-cet-build-dir.json"
MANAGED_BY = "build_android_cet_runtime.py"
STALE_BUILD_DIRS = ("build-unwind", "build-builtins")
STALE_OUTPUT_FILES = (
    "yukiihook-cet-runtime.json",
    "libunwind.a",
    "libclang_rt.builtins-i686-android.a",
    "LICENSE-libunwind.txt",
    "LICENSE-compiler-rt.txt",
    "crtbegin_so.o",
    "crtend_so.o",
)


def paths_overlap(first: Path, second: Path) -> bool:
    return first == second or first in second.parents or second in first.parents


def is_link(path: Path) -> bool:
    # Path.is_symlink() alone misses Windows directory junctions.
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _read_managed_marker(marker_path: Path, expected_role: str) -> bool:
    if is_link(marker_path) or not marker_path.is_file():
        return False
    try:
        metadata = json.loads(marker_path.read_text())
    except (OSError, ValueError):
        return False
    return (
        isinstance(metadata, dict)
        and metadata.get("managed_by") == MANAGED_BY
        and metadata.get("role") == expected_role
    )


def is_managed_output_dir(destination: Path) -> bool:
    marker = destination / OUTPUT_MARKER_NAME
    if is_link(marker) or marker.exists():
        return _read_managed_marker(marker, "output")
    # Only directories created before ownership markers used the manifest alone.
    manifest = destination / "yukiihook-cet-runtime.json"
    if is_link(manifest) or not manifest.is_file():
        return False
    try:
        metadata = json.loads(manifest.read_text())
    except (OSError, ValueError):
        return False
    required = ("abi", "api", "ndk_revision", "llvm_revision")
    return isinstance(metadata, dict) and all(key in metadata for key in required)


def write_output_marker(destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    marker = destination / OUTPUT_MARKER_NAME
    if not _read_managed_marker(marker, "output"):
        with marker.open("x") as handle:
            handle.write(json.dumps({"managed_by": MANAGED_BY, "role": "output"}, indent=2) + "\n")


def is_managed_build_dir(build_dir: Path, role: str) -> bool:
    return (
        not is_link(build_dir)
        and build_dir.is_dir()
        and _read_managed_marker(build_dir / BUILD_MARKER_NAME, role)
    )


def write_build_marker(build_dir: Path, role: str) -> None:
    build_dir.mkdir(parents=True, exist_ok=True)
    (build_dir / BUILD_MARKER_NAME).write_text(
        json.dumps({"managed_by": MANAGED_BY, "role": role}, indent=2) + "\n"
    )


def validate_output_dir(destination: Path) -> None:
    if is_link(destination) or (destination.exists() and not destination.is_dir()):
        raise ValueError(f"output path must be a real directory: {destination}")
    if not destination.exists():
        return
    if any(destination.iterdir()) and not is_managed_output_dir(destination):
        raise ValueError(f"output directory already exists and is not managed by {MANAGED_BY}: "
                         f"{destination}")
    for name in STALE_BUILD_DIRS:
        candidate = destination / name
        if is_link(candidate) or (candidate.exists() and not is_managed_build_dir(candidate, name)):
            raise ValueError(f"refusing to delete unmanaged path inside output directory: {candidate}")
    # Reject the entire rebuild before removing the previous manifest or caches.
    for name in STALE_OUTPUT_FILES:
        candidate = destination / name
        if is_link(candidate) or (candidate.exists() and not candidate.is_file()):
            raise ValueError(f"output artifact must be a regular file: {candidate}")


def run(*args, cwd=None):
    subprocess.run([str(arg) for arg in args], cwd=cwd, check=True)


def output(*args, cwd=None):
    return subprocess.check_output([str(arg) for arg in args], cwd=cwd, text=True).strip()


def resolve_effective_api(ndk: Path, requested_api: int) -> int:
    platforms = json.loads((ndk / "meta/platforms.json").read_text())
    aliases = platforms.get("aliases", {})
    effective = aliases.get(str(requested_api), requested_api)
    if not isinstance(effective, int):
        raise ValueError(f"Invalid Android platform alias for {requested_api}")
    max_api = int(platforms["max"])
    if requested_api < 23 or effective < 23 or effective > max_api:
        raise ValueError(f"API must be between 23 and {max_api} for this NDK")
    return effective


def is_managed_llvm_source(source: Path) -> bool:
    marker = source / SOURCE_MARKER_REL
    if (is_link(source / ".git") or not (source / ".git").is_dir()
            or is_link(marker) or not marker.is_file()):
        return False
    try:
        metadata = json.loads(marker.read_text())
    except (OSError, ValueError):
        return False
    return isinstance(metadata, dict) and metadata.get("managed_by") == "build_android_cet_runtime.py"


def write_llvm_source_marker(source: Path) -> None:
    (source / SOURCE_MARKER_REL).write_text(
        json.dumps(
            {
                "managed_by": "build_android_cet_runtime.py",
                "llvm_revision": LLVM_REVISION,
            },
            indent=2,
        )
        + "\n"
    )


def ensure_llvm_source(source: Path, fetch: bool) -> None:
    required_dirs = ("libunwind", "compiler-rt", "cmake", "runtimes/cmake", "llvm/cmake")
    llvm_url = "https://github.com/llvm/llvm-project.git"
    if fetch:
        if source.exists():
            if not source.is_dir():
                raise ValueError("--llvm-source must be a directory")
            if (source / ".git").exists():
                if output("git", "status", "--porcelain", "--untracked-files=no", cwd=source):
                    raise ValueError("LLVM source has tracked modifications")
                try:
                    head = output("git", "rev-parse", "HEAD", cwd=source)
                except subprocess.CalledProcessError:
                    head = ""
                if head == LLVM_REVISION and all((source / d).is_dir() for d in required_dirs):
                    return
                if not is_managed_llvm_source(source):
                    raise ValueError(
                        "--llvm-source points to an existing git repository not managed by "
                        "build_android_cet_runtime.py; refusing to modify remote, "
                        "sparse-checkout, or HEAD. Use a new empty directory or check out the "
                        "pinned revision cleanly yourself"
                    )
            elif any(source.iterdir()):
                raise ValueError(
                    "--llvm-source directory already exists without .git; use an empty or resumed directory"
                )
        else:
            source.mkdir(parents=True)
        if not (source / ".git").exists():
            run("git", "init", source)
            write_llvm_source_marker(source)
        has_origin = subprocess.run(
            ["git", "remote", "get-url", "origin"],
            cwd=source,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode == 0
        run("git", "remote", "set-url" if has_origin else "add", "origin", llvm_url, cwd=source)
        run("git", "sparse-checkout", "init", "--cone", cwd=source)
        run("git", "sparse-checkout", "set", "libunwind", "compiler-rt", "cmake", "runtimes/cmake",
            "llvm/cmake", "llvm/utils/llvm-lit", "llvm/utils/lit", cwd=source)
        run("git", "fetch", "--depth=1", "--filter=blob:none", "origin", LLVM_REVISION, cwd=source)
        run("git", "checkout", "--detach", "FETCH_HEAD", cwd=source)
        write_llvm_source_marker(source)
    if not source.is_dir() or not (source / ".git").exists():
        raise ValueError("LLVM source must be a git checkout of the pinned revision; use --fetch")
    try:
        head = output("git", "rev-parse", "HEAD", cwd=source)
    except subprocess.CalledProcessError as exc:
        raise ValueError("LLVM source has no valid HEAD; rerun with --fetch") from exc
    if head != LLVM_REVISION:
        raise ValueError("LLVM source must be the pinned revision; use --fetch with a new directory")
    if output("git", "status", "--porcelain", "--untracked-files=no", cwd=source):
        raise ValueError("LLVM source has tracked modifications")
    if not all((source / d).is_dir() for d in required_dirs):
        raise ValueError("LLVM source sparse checkout is incomplete; rerun with --fetch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ndk", required=True, type=Path)
    parser.add_argument("--llvm-source", required=True, type=Path)
    parser.add_argument("--fetch", action="store_true", help="Create the pinned sparse LLVM checkout")
    parser.add_argument("--abi", choices=("x86_64", "x86"), required=True)
    parser.add_argument("--api", type=int, default=23)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--cmake", default="cmake")
    parser.add_argument("--ninja", default="ninja")
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    if args.api < 23 or args.jobs < 1:
        parser.error("API must be at least 23 and jobs must be positive")
    if is_link(args.output):
        parser.error(f"output must not be a symlink: {args.output}")
    raw_ndk = Path(os.path.abspath(args.ndk))
    raw_source = Path(os.path.abspath(args.llvm_source))
    raw_destination = Path(os.path.abspath(args.output))
    ndk, source, destination = (path.resolve() for path in (args.ndk, args.llvm_source, args.output))
    for cand_ndk in (ndk, raw_ndk):
        for cand_dest in (destination, raw_destination):
            if paths_overlap(cand_dest, cand_ndk):
                parser.error(f"output ({cand_dest}) must not overlap NDK ({cand_ndk})")
        for cand_src in (source, raw_source):
            if paths_overlap(cand_src, cand_ndk):
                parser.error(f"llvm-source ({cand_src}) must not overlap NDK ({cand_ndk})")
    for cand_src in (source, raw_source):
        for cand_dest in (destination, raw_destination):
            if paths_overlap(cand_src, cand_dest):
                parser.error(f"output ({cand_dest}) must not overlap llvm-source ({cand_src})")
        for stale_dir in STALE_BUILD_DIRS:
            raw_cleanup = raw_destination / stale_dir
            resolved_cleanup = (destination / stale_dir).resolve()
            if paths_overlap(cand_src, raw_cleanup) or paths_overlap(cand_src, resolved_cleanup):
                parser.error(
                    f"cleanup directory ({destination / stale_dir} -> {resolved_cleanup}) "
                    f"must not overlap llvm-source ({cand_src})"
                )
    try:
        validate_output_dir(destination)
    except ValueError as exc:
        parser.error(str(exc))
    revision = re.search(r"^Pkg.Revision\s*=\s*(\S+)",
                         (ndk / "source.properties").read_text(), re.MULTILINE)
    if not revision or revision[1] != NDK_REVISION:
        parser.error(f"this runtime is pinned to NDK {NDK_REVISION}")
    try:
        effective_api = resolve_effective_api(ndk, args.api)
        ensure_llvm_source(source, args.fetch)
    except ValueError as exc:
        parser.error(str(exc))
    host = {"win32": "windows-x86_64", "linux": "linux-x86_64", "darwin": "darwin-x86_64"}.get(sys.platform)
    if not host:
        parser.error("unsupported NDK host")
    suffix = ".exe" if os.name == "nt" else ""
    toolchain = ndk / "toolchains/llvm/prebuilt" / host
    compiler = toolchain / "bin" / f"clang++{suffix}"
    source_info = (toolchain / "clang_source_info.md").read_text()
    if LLVM_REVISION not in source_info:
        parser.error("NDK clang source identity does not match the pinned runtime")
    ninja = shutil.which(args.ninja)
    if not ninja:
        parser.error("Ninja not found")
    # A fetch can take a long time. Recheck all paths before changing anything.
    try:
        validate_output_dir(destination)
    except ValueError as exc:
        parser.error(str(exc))
    write_output_marker(destination)
    # A failed or reused rebuild must not leave stale caches, i686 archives, or
    # an apparently complete overlay manifest. Only tool-managed dirs are pruned.
    manifest = destination / "yukiihook-cet-runtime.json"
    for stale_file in STALE_OUTPUT_FILES:
        (destination / stale_file).unlink(missing_ok=True)
    for stale_dir in STALE_BUILD_DIRS:
        candidate = destination / stale_dir
        if is_link(candidate) or (candidate.exists() and not is_managed_build_dir(candidate, stale_dir)):
            parser.error(
                f"refusing to delete unmanaged path inside output directory: {candidate}"
            )
        if candidate.exists():
            shutil.rmtree(candidate)
    # CMake invokes Ninja from separate build and try_compile directories.
    common = ["-G", "Ninja", f"-DCMAKE_MAKE_PROGRAM={Path(ninja).absolute().as_posix()}",
              f"-DCMAKE_TOOLCHAIN_FILE={(ndk / 'build/cmake/android.toolchain.cmake').as_posix()}",
              f"-DANDROID_ABI={args.abi}", f"-DANDROID_PLATFORM=android-{effective_api}",
              "-DANDROID_STL=none", "-DCMAKE_BUILD_TYPE=Release"]
    unwind_build = destination / "build-unwind"
    write_build_marker(unwind_build, "build-unwind")
    run(args.cmake, "-S", source / "runtimes", "-B", unwind_build, *common,
        "-DLLVM_ENABLE_RUNTIMES=libunwind", "-DLIBUNWIND_ENABLE_CET=ON",
        "-DLIBUNWIND_ENABLE_SHARED=OFF", "-DLIBUNWIND_ENABLE_STATIC=ON",
        "-DLIBUNWIND_INCLUDE_TESTS=OFF", "-DLIBUNWIND_INCLUDE_DOCS=OFF",
        "-DLIBUNWIND_USE_COMPILER_RT=ON", "-DLIBUNWIND_HIDE_SYMBOLS=ON",
        "-DCMAKE_POSITION_INDEPENDENT_CODE=ON")
    run(args.cmake, "--build", unwind_build, "--target", "unwind_static", "--parallel", args.jobs)
    shutil.copy2(unwind_build / "lib/libunwind.a", destination / "libunwind.a")
    shutil.copy2(source / "libunwind/LICENSE.TXT", destination / "LICENSE-libunwind.txt")
    protection = "-fcf-protection=full" if args.abi == "x86_64" else "-fcf-protection=branch"
    if args.abi == "x86":
        builtins_build = destination / "build-builtins"
        write_build_marker(builtins_build, "build-builtins")
        run(args.cmake, "-S", source / "compiler-rt/lib/builtins", "-B", builtins_build, *common,
            "-DCOMPILER_RT_DEFAULT_TARGET_ONLY=ON", "-DCOMPILER_RT_INCLUDE_TESTS=OFF",
            "-DCOMPILER_RT_BUILTINS_HIDE_SYMBOLS=ON", "-DCOMPILER_RT_BUILTINS_ENABLE_PIC=ON",
            f"-DCMAKE_C_FLAGS={protection}", f"-DCMAKE_ASM_FLAGS={protection}")
        run(args.cmake, "--build", builtins_build, "--parallel", args.jobs)
        shutil.copy2(builtins_build / "lib/linux/libclang_rt.builtins-i686-android.a",
                     destination / "libclang_rt.builtins-i686-android.a")
        shutil.copy2(source / "compiler-rt/LICENSE.TXT", destination / "LICENSE-compiler-rt.txt")
    runtime = Path(__file__).resolve().parents[1] / "cmake/runtime"
    triple = "x86_64" if args.abi == "x86_64" else "i686"
    flags = [f"--target={triple}-linux-android{effective_api}", f"--sysroot={toolchain / 'sysroot'}",
             "-fPIC", protection]
    crtbegin_flags = [*flags, "-O2", "-ffunction-sections", "-fdata-sections",
                      "-fvisibility=hidden", "-fno-exceptions", "-fno-rtti", "-funwind-tables"]
    if args.abi == "x86" and effective_api < 24:
        crtbegin_flags.append("-mstackrealign")
    run(compiler, *crtbegin_flags, "-c", runtime / "android_crtbegin.cpp", "-o",
        destination / "crtbegin_so.o")
    run(toolchain / "bin" / f"clang{suffix}", *flags, "-c", runtime / "android_crtend.S",
        "-o", destination / "crtend_so.o")
    manifest.write_text(json.dumps({
        "abi": args.abi, "api": str(effective_api), "ndk_revision": NDK_REVISION,
        "llvm_revision": LLVM_REVISION,
        "crtbegin_sha256": hashlib.sha256((runtime / "android_crtbegin.cpp").read_bytes()).hexdigest(),
        "crtend_sha256": hashlib.sha256((runtime / "android_crtend.S").read_bytes()).hexdigest(),
    }, indent=2) + "\n")
    print(f"CET runtime ready: -DYUKIIHOOK_CET_RUNTIME_DIR={destination.as_posix()}")


if __name__ == "__main__":
    main()
