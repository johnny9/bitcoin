#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit-license.php.
"""Unit tests for the Utreexo JSONL metrics recorder."""

import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest


MODULE_PATH = Path(__file__).parents[2] / "contrib" / "utreexo" / "utreexo_metrics.py"
SPEC = importlib.util.spec_from_file_location("utreexo_metrics", MODULE_PATH)
METRICS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(METRICS)


class UtreexoMetricsTest(unittest.TestCase):
    def test_derived_metrics(self):
        derived = METRICS.derived_metrics({
            "getblockchaininfo": {"blocks": 1_000},
            "getutreexoinfo": {
                "best_block_height": 895,
                "synced": False,
                "serving": False,
                "checkpoint_verified": False,
                "checkpoint": {"height": 940},
                "forest": {"overlay": {"logical_height": 900, "durable_height": 898}},
            },
        })
        self.assertEqual(derived["blocks_to_tip"], 100)
        self.assertEqual(derived["blocks_to_checkpoint"], 40)
        self.assertEqual(derived["forest_logical_height"], 900)
        self.assertEqual(derived["forest_durable_height"], 898)

    def test_parse_kib_and_append(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            source = directory / "status"
            source.write_text("VmRSS:\t123 kB\nThreads:\t8\n", encoding="ascii")
            parsed, error = METRICS.parse_kib_file(source, {"VmRSS": "rss"})
            self.assertIsNone(error)
            self.assertEqual(parsed, {"rss": 123 * 1024})

            output = directory / "nested" / "metrics.jsonl"
            sample = {"schema": 1, "value": "complete"}
            METRICS.append_sample(output, sample, fsync=True)
            METRICS.append_sample(output, sample, fsync=True)
            records = [json.loads(line) for line in output.read_text(encoding="utf8").splitlines()]
            self.assertEqual(records, [sample, sample])
            self.assertEqual(output.stat().st_mode & 0o777, 0o640)

    def test_current_process_metrics(self):
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / "pid"
            pid_file.write_text(str(os.getpid()), encoding="ascii")
            metrics, error = METRICS.process_metrics(pid_file, Path("/unused"))
            self.assertIsNone(error)
            self.assertEqual(metrics["pid"], os.getpid())
            self.assertGreater(metrics["vm_rss_bytes"], 0)
            self.assertGreaterEqual(metrics["cpu_user_seconds"], 0)


if __name__ == "__main__":
    unittest.main()
