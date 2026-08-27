#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit-license.php.
"""Periodically record Bitcoin Core Utreexo and host metrics as JSON Lines."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


SCHEMA_VERSION = 1
RPC_METHODS = (
    "getutreexoinfo",
    "getindexinfo",
    "getblockchaininfo",
    "getnetworkinfo",
)
BYTE_FIELDS = {
    "VmPeak": "vm_peak_bytes",
    "VmSize": "vm_size_bytes",
    "VmHWM": "vm_hwm_bytes",
    "VmRSS": "vm_rss_bytes",
    "VmSwap": "vm_swap_bytes",
}
MEMINFO_FIELDS = {
    "MemTotal": "memory_total_bytes",
    "MemAvailable": "memory_available_bytes",
    "SwapTotal": "swap_total_bytes",
    "SwapFree": "swap_free_bytes",
    "Dirty": "dirty_bytes",
    "Writeback": "writeback_bytes",
}


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_kib_file(path, wanted):
    values = {}
    try:
        with path.open(encoding="utf8") as source:
            for line in source:
                key, separator, value = line.partition(":")
                output_key = wanted.get(key)
                if not separator or output_key is None:
                    continue
                fields = value.split()
                if fields:
                    values[output_key] = int(fields[0]) * 1024
    except (OSError, ValueError) as error:
        return {}, str(error)
    return values, None


def read_pid(pid_file, cgroup):
    try:
        return int(pid_file.read_text(encoding="ascii").strip()), None
    except (OSError, ValueError) as pid_error:
        try:
            processes = (cgroup / "cgroup.procs").read_text(encoding="ascii").splitlines()
            if processes:
                return int(processes[0]), None
            return None, f"{pid_error}; cgroup contains no processes"
        except (OSError, ValueError) as cgroup_error:
            return None, f"{pid_error}; cgroup lookup failed: {cgroup_error}"


def process_metrics(pid_file, cgroup):
    pid, error = read_pid(pid_file, cgroup)
    if pid is None:
        return {}, f"cannot read pid file {pid_file}: {error}"

    metrics = {"pid": pid}
    status, status_error = parse_kib_file(Path(f"/proc/{pid}/status"), BYTE_FIELDS)
    metrics.update(status)
    try:
        with Path(f"/proc/{pid}/status").open(encoding="utf8") as source:
            for line in source:
                if line.startswith("Threads:"):
                    metrics["threads"] = int(line.split()[1])
                    break
    except (OSError, ValueError):
        pass

    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        fields = stat[stat.rfind(")") + 2:].split()
        clock_ticks = os.sysconf("SC_CLK_TCK")
        metrics["cpu_user_seconds"] = int(fields[11]) / clock_ticks
        metrics["cpu_system_seconds"] = int(fields[12]) / clock_ticks
        metrics["start_clock_ticks"] = int(fields[19])
    except (OSError, ValueError, IndexError) as stat_error:
        if status_error is None:
            status_error = str(stat_error)

    try:
        with Path(f"/proc/{pid}/io").open(encoding="ascii") as source:
            io_values = {}
            for line in source:
                key, separator, value = line.partition(":")
                if separator:
                    io_values[key] = int(value.strip())
        for source_key, output_key in (
            ("read_bytes", "storage_read_bytes"),
            ("write_bytes", "storage_write_bytes"),
            ("syscr", "read_syscalls"),
            ("syscw", "write_syscalls"),
        ):
            if source_key in io_values:
                metrics[output_key] = io_values[source_key]
    except (OSError, ValueError):
        pass

    if status_error:
        return metrics, f"cannot read process {pid}: {status_error}"
    return metrics, None


def cgroup_metrics(path):
    metrics = {}
    errors = []
    for filename, output_key in (
        ("memory.current", "memory_current_bytes"),
        ("memory.peak", "memory_peak_bytes"),
        ("memory.swap.current", "swap_current_bytes"),
        ("memory.swap.peak", "swap_peak_bytes"),
    ):
        try:
            metrics[output_key] = int((path / filename).read_text(encoding="ascii").strip())
        except (OSError, ValueError) as error:
            errors.append(f"cannot read {path / filename}: {error}")

    for filename, output_key in (("cpu.stat", "cpu"), ("memory.events", "memory_events")):
        try:
            values = {}
            with (path / filename).open(encoding="ascii") as source:
                for line in source:
                    key, value = line.split()
                    values[key] = int(value)
            metrics[output_key] = values
        except (OSError, ValueError) as error:
            errors.append(f"cannot read {path / filename}: {error}")

    try:
        totals = {}
        with (path / "io.stat").open(encoding="ascii") as source:
            for line in source:
                for field in line.split()[1:]:
                    key, value = field.split("=", maxsplit=1)
                    totals[key] = totals.get(key, 0) + int(value)
        metrics["io"] = totals
    except (OSError, ValueError) as error:
        errors.append(f"cannot read {path / 'io.stat'}: {error}")
    return metrics, errors


def system_metrics(datadir):
    metrics, error = parse_kib_file(Path("/proc/meminfo"), MEMINFO_FIELDS)
    errors = [] if error is None else [f"cannot read /proc/meminfo: {error}"]
    try:
        load_1m, load_5m, load_15m = os.getloadavg()
        metrics.update({"load_1m": load_1m, "load_5m": load_5m, "load_15m": load_15m})
    except OSError as load_error:
        errors.append(f"cannot read load average: {load_error}")
    try:
        filesystem = os.statvfs(datadir)
        metrics["datadir_filesystem"] = {
            "block_size": filesystem.f_frsize,
            "total_bytes": filesystem.f_blocks * filesystem.f_frsize,
            "free_bytes": filesystem.f_bfree * filesystem.f_frsize,
            "available_bytes": filesystem.f_bavail * filesystem.f_frsize,
        }
    except OSError as filesystem_error:
        errors.append(f"cannot stat datadir filesystem: {filesystem_error}")
    return metrics, errors


def file_identity(path):
    identity = {"path": str(path)}
    try:
        stat = path.stat()
        identity.update({"size_bytes": stat.st_size, "mtime_ns": stat.st_mtime_ns})
        digest = hashlib.sha256()
        with path.open("rb") as binary:
            while chunk := binary.read(4 * 1024 * 1024):
                digest.update(chunk)
        identity["sha256"] = digest.hexdigest()
        completed = subprocess.run(
            [str(path), "-nosettings", "--version"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if completed.stdout:
            identity["version"] = completed.stdout.splitlines()[0]
        if completed.returncode != 0:
            identity["version_error"] = completed.stderr.strip()
    except (OSError, subprocess.SubprocessError) as error:
        identity["error"] = str(error)
    return identity


def rpc_call(bitcoin_cli, datadir, timeout, method):
    started = time.monotonic()
    completed = subprocess.run(
        [
            str(bitcoin_cli),
            f"-datadir={datadir}",
            f"-rpcclienttimeout={timeout}",
            method,
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout + 5,
    )
    elapsed_ms = (time.monotonic() - started) * 1000
    if completed.returncode != 0:
        message = completed.stderr.strip() or completed.stdout.strip() or \
            f"bitcoin-cli exited with status {completed.returncode}"
        return None, elapsed_ms, message
    try:
        return json.loads(completed.stdout), elapsed_ms, None
    except json.JSONDecodeError as error:
        return None, elapsed_ms, f"invalid JSON response: {error}"


def derived_metrics(rpc):
    utreexo = rpc.get("getutreexoinfo")
    blockchain = rpc.get("getblockchaininfo")
    if not isinstance(utreexo, dict) or not isinstance(blockchain, dict):
        return {}

    result = {
        "chain_height": blockchain.get("blocks"),
        "forest_best_height": utreexo.get("best_block_height"),
        "utreexo_synced": utreexo.get("synced"),
        "proof_serving": utreexo.get("serving"),
        "checkpoint_verified": utreexo.get("checkpoint_verified"),
    }
    forest = utreexo.get("forest", {})
    overlay = forest.get("overlay", {})
    logical_height = overlay.get("logical_height", utreexo.get("best_block_height"))
    durable_height = overlay.get("durable_height", utreexo.get("best_block_height"))
    result.update({
        "forest_logical_height": logical_height,
        "forest_durable_height": durable_height,
    })
    chain_height = blockchain.get("blocks")
    if isinstance(chain_height, int) and isinstance(logical_height, int):
        result["blocks_to_tip"] = max(0, chain_height - logical_height)
    checkpoint = utreexo.get("checkpoint")
    if isinstance(checkpoint, dict) and isinstance(checkpoint.get("height"), int) \
            and isinstance(logical_height, int):
        result["blocks_to_checkpoint"] = max(0, checkpoint["height"] - logical_height)
    return result


def collect_sample(args, binary_identity):
    sample = {
        "schema": SCHEMA_VERSION,
        "collected_at": utc_now(),
        "collector_monotonic_seconds": time.monotonic(),
        "binary": binary_identity,
        "rpc": {},
        "rpc_latency_ms": {},
        "errors": [],
    }
    for method in RPC_METHODS:
        result, elapsed_ms, error = rpc_call(
            args.bitcoin_cli, args.datadir, args.rpc_timeout, method)
        sample["rpc_latency_ms"][method] = elapsed_ms
        if error:
            sample["errors"].append({"source": method, "message": error})
        else:
            sample["rpc"][method] = result

    process, process_error = process_metrics(args.pid_file, args.cgroup)
    sample["process"] = process
    if process_error:
        sample["errors"].append({"source": "process", "message": process_error})
    system, system_errors = system_metrics(args.datadir)
    sample["system"] = system
    sample["errors"].extend(
        {"source": "system", "message": error} for error in system_errors)
    cgroup, cgroup_errors = cgroup_metrics(args.cgroup)
    sample["cgroup"] = cgroup
    sample["errors"].extend(
        {"source": "cgroup", "message": error} for error in cgroup_errors)
    sample["derived"] = derived_metrics(sample["rpc"])
    return sample


def append_sample(output, sample, fsync):
    encoded = (json.dumps(sample, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if str(output) == "-":
        sys.stdout.buffer.write(encoded)
        sys.stdout.buffer.flush()
        return
    output.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    descriptor = os.open(output, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o640)
    try:
        written = os.write(descriptor, encoded)
        if written != len(encoded):
            raise OSError(f"short metrics write: {written}/{len(encoded)} bytes")
        if fsync:
            os.fsync(descriptor)
    finally:
        os.close(descriptor)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bitcoin-cli", type=Path, default=Path("bitcoin-cli"))
    parser.add_argument("--bitcoind", type=Path, default=Path("bitcoind"))
    parser.add_argument("--datadir", type=Path, default=Path.home() / ".bitcoin")
    parser.add_argument("--pid-file", type=Path, default=Path("/run/bitcoind/bitcoind.pid"))
    parser.add_argument("--cgroup", type=Path,
                        default=Path("/sys/fs/cgroup/system.slice/bitcoind.service"))
    parser.add_argument("--output", type=Path, default=Path("utreexo-metrics.jsonl"))
    parser.add_argument("--interval", type=float, default=300,
                        help="seconds between samples (default: 300)")
    parser.add_argument("--rpc-timeout", type=int, default=90,
                        help="timeout for each RPC in seconds (default: 90)")
    parser.add_argument("--once", action="store_true", help="write one sample and exit")
    parser.add_argument("--no-fsync", action="store_true",
                        help="do not make each appended sample durable immediately")
    args = parser.parse_args()
    if args.interval <= 0 or args.rpc_timeout <= 0:
        parser.error("--interval and --rpc-timeout must be positive")
    return args


def main():
    args = parse_args()
    binary_identity = file_identity(args.bitcoind)
    stopping = False

    def stop(_signum, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    deadline = time.monotonic()
    while not stopping:
        try:
            sample = collect_sample(args, binary_identity)
            append_sample(args.output, sample, not args.no_fsync)
        except (OSError, subprocess.SubprocessError) as error:
            print(f"utreexo metrics collection failed: {error}", file=sys.stderr, flush=True)
        if args.once:
            break
        deadline += args.interval
        if deadline <= time.monotonic():
            deadline = time.monotonic() + args.interval
        while not stopping:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(remaining, 1))


if __name__ == "__main__":
    main()
