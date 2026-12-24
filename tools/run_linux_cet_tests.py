#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>
"""Run the Linux x64 CTest commands under SDE without masking failures.

An isolated glibc runtime may be supplied; no system installation or binary
patching is performed. See docs/building.md for the tested version and limits.
"""

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import threading
import time


def resolve_command_path(raw: str, cwd: str) -> Path:
    candidate = Path(raw)
    if candidate.is_absolute():
        return candidate.resolve()
    local = Path(cwd) / candidate
    if local.exists():
        return local.resolve()
    found = shutil.which(raw)
    return Path(found).resolve() if found else local.resolve()


def is_check_cet_property_command(command: list[str], cwd: str) -> bool:
    if len(command) < 3:
        return False
    cmd0 = resolve_command_path(command[0], cwd)
    if not cmd0.is_file():
        return False
    if not re.fullmatch(r"cmake(\d+(\.\d+)*)?(\.exe)?", cmd0.name):
        return False
    if command[-2] != "-P":
        return False
    if any(not arg.startswith("-D") for arg in command[1:-2]):
        return False
    script = resolve_command_path(command[-1], cwd)
    expected_script = (Path(__file__).resolve().parents[1] / "cmake/CheckCetProperty.cmake").resolve()
    return script == expected_script and script.is_file()


def is_host_command(command: list[str], cwd: str) -> bool:
    return "-fsyntax-only" in command[1:] or is_check_cet_property_command(command, cwd)


def is_elf_cache_wrapper_command(command: list[str], cwd: str) -> bool:
    if len(command) < 4:
        return False
    script = resolve_command_path(command[1], cwd)
    expected_script = (Path(__file__).resolve().parents[1] / "tests/elf_cache.py").resolve()
    if script != expected_script or not script.is_file():
        return False
    return is_elf_executable(resolve_command_path(command[2], cwd))


def build_sde_prefix(sde: Path, runtime_command: list[str], directory: Path,
                     target_exe: Path, libraries: list[Path]) -> list[str]:
    # Pin's internal switches require -xyzzy. Checking every translated
    # region catches MADV_DONTNEED restoring file-backed code without a
    # userspace store; disabling call cloning avoids stale copied code.
    pin = [part for flag in ("-xyzzy", "-smc_check_all", "1",
                             "-smc_strict", "1", "-clone_maxlen", "0")
           for part in ("-p", flag)]
    flags = ["-spr", "-cet", "-cet-abort", "-cet-stderr", "-cet-call-stack",
             "-cet-call-next", "0", "-cet-linux-mode", "old",
             "-cet-output-file", str(directory / "cet.txt"),
             "-logfile", str(directory / "pin.log"),
             "-err_filename", str(directory / "sde-error.txt"),
             "-cet-endbr-include-image", str(target_exe)]
    for library in libraries:
        flags += ["-cet-endbr-include-image", str(library)]
    return [str(sde), *pin, *flags, "--", *runtime_command]


def is_elf_executable(path: Path) -> bool:
    if not path.is_file():
        return False
    with path.open("rb") as handle:
        return handle.read(4) == b"\x7fELF"


def collect_endbr_libraries(build: Path, tests: list[dict]) -> list[Path]:
    seen = set()
    libraries = []
    search_roots = [build]
    explicit_libs = []
    for test in tests:
        properties = {item["name"]: item["value"] for item in test.get("properties", [])}
        if properties.get("DISABLED", False):
            continue
        cwd = properties.get("WORKING_DIRECTORY", str(build))
        raw_command = list(test.get("command") or [])
        if not raw_command or not raw_command[0] or is_host_command(raw_command, cwd):
            continue
        cwd_path = Path(cwd).resolve()
        if cwd_path not in search_roots and cwd_path.is_dir():
            search_roots.append(cwd_path)
        cmd0 = resolve_command_path(raw_command[0], cwd)
        if is_elf_cache_wrapper_command(raw_command, cwd):
            target_exe = resolve_command_path(raw_command[2], cwd)
            if target_exe.parent not in search_roots:
                search_roots.append(target_exe.parent)
        elif cmd0.parent not in search_roots and is_elf_executable(cmd0):
            search_roots.append(cmd0.parent)
        for arg in raw_command[1:]:
            if not arg or arg.startswith("-"):
                continue
            candidate = resolve_command_path(arg, cwd)
            if ".so" in candidate.name and is_elf_executable(candidate):
                if candidate not in seen:
                    seen.add(candidate)
                    explicit_libs.append(candidate)
                if candidate.parent not in search_roots:
                    search_roots.append(candidate.parent)
    for root in search_roots:
        if not root.is_dir():
            continue
        iterator = root.rglob("*.so") if root == build else root.glob("*.so")
        for lib in sorted(iterator):
            resolved = lib.resolve()
            if resolved not in seen and is_elf_executable(resolved):
                seen.add(resolved)
                libraries.append(resolved)
    libraries.extend(explicit_libs)
    libraries.sort()
    return libraries


def evidence_names(tests):
    """Keep simple CTest names readable and give every record its own directory."""
    used = {"results.json"}
    for index, test in enumerate(tests):
        name = test["name"]
        if name.casefold() in used or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}", name):
            # The reserved prefix cannot collide with a literal name.
            name = f"@{index}"
        used.add(name.casefold())
        yield name


def classify_result(code, text: str, properties: dict, emulated: bool):
    """Apply CTest result properties only to normal test exits."""
    if not isinstance(code, int) or code < 0:
        return "FAIL", None
    if emulated:
        # SDE 10.13.1 can turn SIGABRT into a plain exit 127 without a
        # diagnostic. Do not certify an ambiguous exit as an expected failure.
        if re.search(r"^SDE ERROR:", text, re.MULTILINE):
            return "FAIL", "SDE reported an emulator error"
        if code == 127:
            return "FAIL", "SDE exit 127 can indicate abnormal termination"

    def matches(name):
        patterns = properties.get(name) or []
        if isinstance(patterns, str):
            patterns = [patterns]
        return any(re.search(pattern, text) for pattern in patterns)

    if code == properties.get("SKIP_RETURN_CODE") or matches("SKIP_REGULAR_EXPRESSION"):
        return "SKIP", None
    passed = code == 0
    if properties.get("PASS_REGULAR_EXPRESSION"):
        passed = matches("PASS_REGULAR_EXPRESSION")
    if matches("FAIL_REGULAR_EXPRESSION"):
        passed = False
    if properties.get("WILL_FAIL"):
        passed = not passed
    return ("PASS" if passed else "FAIL"), None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sde", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--config")
    parser.add_argument("--runtime", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--test-regex", default=".")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=180.0)
    args = parser.parse_args()
    if (sys.platform != "linux" or args.jobs < 1
            or not math.isfinite(args.timeout) or args.timeout <= 0):
        parser.error("requires Linux, positive --jobs and finite positive --timeout")
    try:
        selected = re.compile(args.test_regex)
    except re.error as exc:
        parser.error(f"invalid --test-regex: {exc}")
    sde, build, output = (p.resolve() for p in (args.sde, args.build, args.output))
    if not sde.is_file() or not os.access(sde, os.X_OK):
        parser.error(f"--sde must be an existing executable file: {sde}")
    if not build.is_dir():
        parser.error(f"--build must be an existing directory: {build}")
    if args.output.is_symlink() or output.exists():
        parser.error("--output must be new so earlier evidence is preserved")
    ctest_cmd = ["ctest", "--test-dir", str(build)]
    if args.config:
        ctest_cmd += ["-C", args.config]
    ctest_cmd.append("--show-only=json-v1")
    tests = json.loads(subprocess.check_output(ctest_cmd, text=True))["tests"]
    tests = [test for test in tests if selected.search(test["name"])]
    if not tests:
        parser.error("no matching tests")
    libraries = collect_endbr_libraries(build, tests)
    runtime_command = []
    runtime_env = {}
    if args.runtime:
        runtime = args.runtime.resolve()
        loader = runtime / "lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
        if not loader.is_file():
            parser.error("runtime loader is missing")
        libpath = f"{runtime}/lib/x86_64-linux-gnu:{runtime}/usr/lib/x86_64-linux-gnu"
        runtime_command = [str(loader), "--library-path", libpath]
        runtime_env = {
            "YUKIIHOOK_TEST_RUNTIME_LOADER": str(loader),
            "YUKIIHOOK_TEST_RUNTIME_LIBPATH": libpath,
        }
    # Invalid inputs and empty selections must not consume the evidence path.
    output.mkdir(parents=True)
    env = dict(os.environ, LD_BIND_NOW="1",
               GLIBC_TUNABLES="glibc.cpu.x86_shstk=on:glibc.cpu.x86_ibt=on",
               **runtime_env)
    active_lock = threading.Lock()
    active_processes = set()
    stop_event = threading.Event()

    def kill_group(proc):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass

    def run(test, folder):
        if stop_event.is_set():
            return None
        name = test["name"]
        directory = output / folder
        directory.mkdir()
        properties = {item["name"]: item["value"] for item in test.get("properties", [])}
        cwd = properties.get("WORKING_DIRECTORY", str(build))
        raw_command = list(test.get("command") or [])
        if properties.get("DISABLED", False):
            (directory / "output.txt").write_text("SKIP: disabled by CTest configuration\n")
            result = {
                "test": name,
                "command": raw_command,
                "cwd": cwd,
                "exit": None,
                "status": "SKIP",
                "reason": "disabled by CTest configuration",
                "seconds": 0.0,
                "binary_sha256": None,
            }
            (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
            print(name, result["status"], "disabled", flush=True)
            return result
        if not raw_command or not raw_command[0]:
            message = (
                f"FAIL: test command unavailable for '{name}' (target may not be built): "
                f"{raw_command}\n"
            )
            (directory / "output.txt").write_text(message)
            result = {
                "test": name,
                "command": raw_command,
                "cwd": cwd,
                "exit": 1,
                "status": "FAIL",
                "seconds": 0.0,
                "binary_sha256": None,
            }
            (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
            print(name, result["status"], 1, flush=True)
            return result
        cmd0 = resolve_command_path(raw_command[0], cwd)
        hash_target = cmd0
        host_command = is_host_command(raw_command, cwd)
        if host_command:
            command = list(raw_command)
            test_env = dict(os.environ)
        elif is_elf_cache_wrapper_command(raw_command, cwd):
            target_exe = resolve_command_path(raw_command[2], cwd)
            hash_target = target_exe
            sde_prefix = build_sde_prefix(sde, runtime_command, directory, target_exe, libraries)
            command = [str(cmd0), *raw_command[1:]]
            test_env = dict(env, YUKIIHOOK_TEST_SELF_EXE=str(target_exe),
                            YUKIIHOOK_ELF_CACHE_EXEC_PREFIX=json.dumps(sde_prefix))
        elif is_elf_executable(cmd0):
            sde_prefix = build_sde_prefix(sde, runtime_command, directory, cmd0, libraries)
            command = [*sde_prefix, str(cmd0), *raw_command[1:]]
            test_env = dict(env, YUKIIHOOK_TEST_SELF_EXE=str(cmd0))
        else:
            message = f"FAIL: non-ELF test command is not exempt from SDE execution: {raw_command}\n"
            (directory / "output.txt").write_text(message)
            result = {
                "test": name,
                "command": raw_command,
                "cwd": cwd,
                "exit": 1,
                "status": "FAIL",
                "seconds": 0.0,
                "binary_sha256": (
                    hashlib.sha256(cmd0.read_bytes()).hexdigest() if cmd0.is_file() else None
                ),
            }
            (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
            print(name, result["status"], 1, flush=True)
            return result
        if stop_event.is_set():
            return None
        start = time.monotonic()
        with (directory / "output.txt").open("w") as log:
            try:
                process = subprocess.Popen(command, cwd=cwd, env=test_env, stdout=log,
                                           stderr=subprocess.STDOUT, start_new_session=True)
            except OSError as exc:
                print(f"Failed to launch {name}: {exc}", file=log)
                code = "LAUNCH_ERROR"
            else:
                with active_lock:
                    active_processes.add(process)
                    interrupted = stop_event.is_set()
                if interrupted:
                    kill_group(process)
                try:
                    code = process.wait(timeout=args.timeout)
                except subprocess.TimeoutExpired:
                    kill_group(process)
                    code = "TIMEOUT"
                finally:
                    with active_lock:
                        active_processes.discard(process)
        if stop_event.is_set():
            return None
        text = (directory / "output.txt").read_text(errors="replace")
        status, reason = classify_result(code, text, properties, emulated=not host_command)
        result = {"test": name, "command": command, "cwd": cwd, "exit": code,
                  "status": status,
                  "seconds": time.monotonic() - start,
                  "binary_sha256": (
                      hashlib.sha256(hash_target.read_bytes()).hexdigest()
                      if hash_target.is_file() else None
                  )}
        if reason:
            result["reason"] = reason
        (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        print(name, result["status"], code, flush=True)
        return result

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs)
    futures = [executor.submit(run, item, folder)
               for item, folder in zip(tests, evidence_names(tests))]
    results = []
    try:
        for future in futures:
            # A worker's own TimeoutError must propagate, not restart the wait.
            while not future.done():
                concurrent.futures.wait([future], timeout=0.1)
            res = future.result()
            if res is not None:
                results.append(res)
    except BaseException:
        stop_event.set()
        for future in futures:
            future.cancel()
        with active_lock:
            remaining = list(active_processes)
        for proc in remaining:
            kill_group(proc)
        executor.shutdown(wait=True, cancel_futures=True)
        raise
    else:
        executor.shutdown(wait=True)
    finally:
        with active_lock:
            remaining = list(active_processes)
        for proc in remaining:
            kill_group(proc)
    report = {"sde": str(sde), "runtime": str(args.runtime) if args.runtime else None,
              "environment": {key: env[key] for key in ("LD_BIND_NOW", "GLIBC_TUNABLES")},
              "results": results}
    (output / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    print({state: sum(r["status"] == state for r in results) for state in ("PASS", "SKIP", "FAIL")})
    return int(any(result["status"] == "FAIL" for result in results))


if __name__ == "__main__":
    raise SystemExit(main())
