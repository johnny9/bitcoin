#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Cross-check Utreexo leaf and Stump behavior with Floresta's production code."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


FLORESTA_REPOSITORY = "https://github.com/getfloresta/Floresta.git"
FLORESTA_REVISION = "4056f7ec9d1f3788be26c46996155ec2101e7774"
BITCOIN_VERSION = "0.32.8"


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=True, text=True, **kwargs)


def clone_floresta(destination: Path) -> Path:
    run(
        [
            "git",
            "clone",
            "--quiet",
            "--filter=blob:none",
            "--no-checkout",
            FLORESTA_REPOSITORY,
            str(destination),
        ]
    )
    run(["git", "-C", str(destination), "checkout", "--quiet", FLORESTA_REVISION])
    return destination


def check_floresta_checkout(floresta_dir: Path, allow_unpinned: bool) -> str:
    crate = floresta_dir / "crates" / "floresta-chain" / "Cargo.toml"
    if not crate.is_file():
        raise SystemExit(f"Floresta crate not found at {crate}")

    revision = run(
        ["git", "-C", str(floresta_dir), "rev-parse", "HEAD"],
        capture_output=True,
    ).stdout.strip()
    dirty = run(
        ["git", "-C", str(floresta_dir), "status", "--porcelain", "--untracked-files=no"],
        capture_output=True,
    ).stdout.strip()
    if not allow_unpinned and (revision != FLORESTA_REVISION or dirty):
        raise SystemExit(
            "Floresta checkout must be clean and at "
            f"{FLORESTA_REVISION}; got {revision}"
        )
    return revision


def write_project(project_dir: Path, floresta_dir: Path, checker: Path) -> Path:
    source_dir = project_dir / "src"
    source_dir.mkdir(parents=True)
    shutil.copyfile(checker, source_dir / "main.rs")
    floresta_crate = floresta_dir / "crates" / "floresta-chain"
    manifest = f"""\
[package]
name = "bitcoin-core-floresta-compat"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
bitcoin = "={BITCOIN_VERSION}"
floresta-chain = {{ path = {json.dumps(str(floresta_crate))} }}
hex = "=0.4.3"
rustreexo = "=0.6.0"
serde = {{ version = "=1.0.228", features = ["derive"] }}
serde_json = "=1.0.150"
"""
    manifest_path = project_dir / "Cargo.toml"
    manifest_path.write_text(manifest, encoding="utf8")
    return manifest_path


def check_fixtures(leaf_fixture: Path, stump_fixture: Path, checkpoint_fixture: Path) -> None:
    data = json.loads(leaf_fixture.read_text(encoding="utf8"))
    if not data or data[0].get("floresta_commit") != FLORESTA_REVISION:
        raise SystemExit("leaf fixture and integration-test Floresta revisions differ")
    stump_data = json.loads(stump_fixture.read_text(encoding="utf8"))
    if not stump_data or stump_data[0].get("floresta_commit") != FLORESTA_REVISION:
        raise SystemExit("Stump fixture and integration-test Floresta revisions differ")
    checkpoint_data = json.loads(checkpoint_fixture.read_text(encoding="utf8"))
    if not checkpoint_data or checkpoint_data[0].get("floresta_commit") != FLORESTA_REVISION:
        raise SystemExit("checkpoint fixture and integration-test Floresta revisions differ")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--floresta-dir",
        type=Path,
        help="existing Floresta checkout; otherwise clone the pinned revision",
    )
    parser.add_argument(
        "--allow-unpinned",
        action="store_true",
        help="allow testing a modified or different Floresta revision",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="pass --offline to cargo",
    )
    parser.add_argument(
        "--core-test",
        type=Path,
        help="test_bitcoin binary; defaults to build-utreexo/bin/test_bitcoin",
    )
    parser.add_argument(
        "--functional-config",
        type=Path,
        help="run the bridge RPC functional test and consume its live proof with Floresta",
    )
    args = parser.parse_args()

    repository = Path(__file__).resolve().parents[2]
    leaf_fixture = repository / "src" / "test" / "data" / "utreexo_leaf.json"
    stump_fixture = repository / "src" / "test" / "data" / "utreexo_stump.json"
    checkpoint_fixture = repository / "src" / "test" / "data" / "utreexo_checkpoints.json"
    checker = Path(__file__).with_suffix(".rs")
    target_dir = repository / "build-utreexo" / "floresta-compat-target"
    default_core_test = repository / "build-utreexo" / "bin" / "test_bitcoin"
    core_test = (args.core_test or default_core_test).resolve()
    check_fixtures(leaf_fixture, stump_fixture, checkpoint_fixture)
    if not core_test.is_file():
        raise SystemExit(f"Core test binary not found at {core_test}; build test_bitcoin first")

    with tempfile.TemporaryDirectory(prefix="bitcoin-floresta-compat-") as temp:
        temp_dir = Path(temp)
        floresta_dir = (
            args.floresta_dir.resolve()
            if args.floresta_dir
            else clone_floresta(temp_dir / "floresta")
        )
        revision = check_floresta_checkout(floresta_dir, args.allow_unpinned)
        manifest = write_project(temp_dir / "checker", floresta_dir, checker)
        differential_fixture = temp_dir / "utreexo_differential.json"

        command = ["cargo", "run", "--quiet"]
        if args.offline:
            command.append("--offline")
        command.extend(
            [
                "--manifest-path",
                str(manifest),
                "--",
                str(leaf_fixture),
                str(stump_fixture),
                str(checkpoint_fixture),
                str(differential_fixture),
            ]
        )
        environment = os.environ.copy()
        environment["CARGO_TARGET_DIR"] = str(target_dir)
        run(command, env=environment)

        environment["UTREEXO_DIFFERENTIAL_VECTORS"] = str(differential_fixture)
        run(
            [
                str(core_test),
                "--run_test=utreexo_checkpoint_tests,utreexo_stump_tests,utreexo_forest_tests,utreexo_forest_store_tests",
                "--log_level=message",
            ],
            env=environment,
        )

        if args.functional_config:
            checker_binary = target_dir / "debug" / "bitcoin-core-floresta-compat"
            if not checker_binary.is_file():
                raise SystemExit(f"Floresta checker binary not found at {checker_binary}")
            environment["UTREEXO_FLORESTA_CHECKER"] = str(checker_binary)
            run(
                [
                    sys.executable,
                    str(repository / "test" / "functional" / "feature_utreexo_rpc.py"),
                    f"--configfile={args.functional_config.resolve()}",
                    f"--tmpdir={temp_dir / 'functional'}",
                    f"--cachedir={temp_dir / 'cache'}",
                ],
                env=environment,
            )

    print(f"Validated against Floresta {revision}")


if __name__ == "__main__":
    main()
