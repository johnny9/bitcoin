#!/usr/bin/env python3
# Copyright (c) The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

import os
import shlex
import subprocess
import sys


def run(cmd, **kwargs):
    print("+ " + shlex.join(cmd), flush=True)
    kwargs.setdefault("check", True)
    try:
        return subprocess.run(cmd, **kwargs)
    except Exception as e:
        sys.exit(str(e))


def commit_is_in_shard():
    shard_count = int(os.getenv("TEST_ANCESTOR_SHARD_COUNT", "1"))
    shard_index = int(os.getenv("TEST_ANCESTOR_SHARD_INDEX", "0"))
    if shard_count < 1:
        sys.exit("TEST_ANCESTOR_SHARD_COUNT must be at least 1")
    if not 0 <= shard_index < shard_count:
        sys.exit("TEST_ANCESTOR_SHARD_INDEX must identify an existing shard")
    if shard_count == 1:
        return True

    test_base = os.getenv("TEST_BASE")
    if not test_base:
        sys.exit("TEST_BASE must be set when ancestor commit tests are sharded")
    ordinal = int(run(
        ["git", "rev-list", "--count", f"{test_base}..HEAD"],
        stdout=subprocess.PIPE,
        text=True,
    ).stdout)
    if ordinal < 1:
        sys.exit("ancestor commit ordinal must be at least 1")

    selected = (ordinal - 1) % shard_count == shard_index
    action = "Testing" if selected else "Skipping"
    print(
        f"{action} ancestor commit {ordinal} in shard "
        f"{shard_index + 1}/{shard_count}",
        flush=True,
    )
    return selected


def main():
    if not commit_is_in_shard():
        return

    print("Running tests on commit ...")
    run(["git", "log", "-1"])

    num_procs = int(run(["nproc"], stdout=subprocess.PIPE).stdout)
    build_dir = "ci_build"

    run([
        "cmake",
        "-B",
        build_dir,
        "-Werror=dev",
        # Use clang++, because it is a bit faster and uses less memory than g++
        "-DCMAKE_C_COMPILER=clang",
        "-DCMAKE_CXX_COMPILER=clang++",
        # Use mold, because it is faster than the default linker
        "-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=mold",
        # Use Debug build type for more debug checks, but enable optimizations
        "-DAPPEND_CXXFLAGS='-O3 -g2'",
        "-DAPPEND_CFLAGS='-O3 -g2'",
        "-DCMAKE_BUILD_TYPE=Debug",
        "-DCMAKE_COMPILE_WARNING_AS_ERROR=ON",
        "--preset=dev-mode",
        # Tolerate unused (member) functions in intermediate commits in a pull request
        "-DCMAKE_CXX_FLAGS=-Wno-error=unused-member-function -Wno-error=unused-function",
    ])

    if run(["cmake", "--build", build_dir, "-j", str(num_procs)], check=False).returncode != 0:
        print("Build failure. Verbose build follows.")
        run(["cmake", "--build", build_dir, "-j1", "--verbose"])

    run([
        "ctest",
        "--output-on-failure",
        "--stop-on-failure",
        "--test-dir",
        build_dir,
        "-j",
        str(num_procs),
    ])
    run([
        sys.executable,
        f"./{build_dir}/test/functional/test_runner.py",
        "-j",
        str(num_procs * 2),
        "--failfast",
        "--combinedlogslen=99999999",
    ])


if __name__ == "__main__":
    main()
