#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit-license.php.
"""Exercise root-only Utreexo index sync, restart, and reorg handling."""

from pathlib import Path
import shutil

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


class UtreexoIndexTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-utreexo=roots"]]

    def wait_for_index(self):
        self.wait_until(lambda: self.nodes[0].getindexinfo()["utreexo"]["synced"])
        info = self.nodes[0].getindexinfo()["utreexo"]
        assert_equal(info["best_block_height"], self.nodes[0].getblockcount())

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        assert node.getnetworkinfo()["subversion"].endswith("(testnode0; utreexo)/")

        self.log.info("Build the root index and process a block with a deletion")
        self.generate(wallet, COINBASE_MATURITY + 1)
        wallet.send_self_transfer(from_node=node)
        self.generate(wallet, 1)
        self.wait_for_index()

        self.log.info("Reload the committed per-node Forest store")
        self.restart_node(0, ["-utreexo=roots"])
        self.wait_for_index()

        self.log.info("Rewind the Forest and follow a replacement branch")
        stale_tip = node.getbestblockhash()
        stale_time = node.getblockheader(stale_tip)["time"]
        node.invalidateblock(stale_tip)
        node.setmocktime(stale_time + 600)
        self.generate(wallet, 2)
        self.wait_for_index()

        self.log.info("Verify the reorg state survives another restart")
        self.restart_node(0, ["-utreexo=roots"])
        self.wait_for_index()

        self.log.info("Recover when the Forest is behind the durable BaseIndex marker")
        index_path = node.chain_path / "indexes" / "utreexo"
        snapshot_path = Path(self.options.tmpdir) / "utreexo-recovery-snapshots"
        self.stop_node(0)
        shutil.copytree(index_path / "db", snapshot_path / "base-db")
        shutil.copytree(index_path / "forest", snapshot_path / "base-forest")
        self.start_node(0, ["-utreexo=roots"])
        self.generate(wallet, 2)
        self.wait_for_index()
        expected_state = node.getutreexoinfo()["state"]
        self.stop_node(0)
        shutil.copytree(index_path / "db", snapshot_path / "advanced-db")
        shutil.copytree(index_path / "forest", snapshot_path / "advanced-forest")

        shutil.rmtree(index_path / "db")
        shutil.copytree(snapshot_path / "advanced-db", index_path / "db")
        shutil.rmtree(index_path / "forest")
        shutil.copytree(snapshot_path / "base-forest", index_path / "forest")
        with node.assert_debug_log([
            "utreexo Forest startup reconciliation: rewound=0 replayed=2",
        ]):
            self.start_node(0, ["-utreexo=roots"])
            self.wait_for_index()
        assert_equal(node.getutreexoinfo()["state"], expected_state)

        self.log.info("Recover when the Forest is ahead of the durable BaseIndex marker")
        self.stop_node(0)
        shutil.rmtree(index_path / "db")
        shutil.copytree(snapshot_path / "base-db", index_path / "db")
        shutil.rmtree(index_path / "forest")
        shutil.copytree(snapshot_path / "advanced-forest", index_path / "forest")
        with node.assert_debug_log([
            "utreexo Forest startup reconciliation: rewound=2 replayed=0",
        ]):
            self.start_node(0, ["-utreexo=roots"])
            self.wait_for_index()
        assert_equal(node.getutreexoinfo()["state"], expected_state)

        self.log.info("Reject an unknown Utreexo mode")
        self.stop_node(0)
        node.assert_start_raises_init_error(
            extra_args=["-utreexo=invalid"],
            expected_msg="Error: Unknown -utreexo mode 'invalid'. Supported modes are 0, roots, bridge, and archive.",
        )
        node.assert_start_raises_init_error(
            extra_args=["-utreexo=roots", "-utreexocache=3"],
            expected_msg="Error: -utreexocache must be between 4 and 16384 MiB",
        )

        self.log.info("Rebuild only the Utreexo index from retained block and undo data")
        self.start_node(0, ["-utreexo=roots", "-utreexocache=4", "-reindex-utreexo"])
        self.wait_for_index()


if __name__ == "__main__":
    UtreexoIndexTest(__file__).main()
