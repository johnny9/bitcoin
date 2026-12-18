#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test pruned-node compact-filter wallet history recovery end-to-end.

Verifies:
- Ephemeral in-memory historical block delivery (blocks stay pruned on disk).
- Historical receive, no-change spend, and mid-recovery keypool expansion.
- Per-descriptor v2 checkpoint resume offline and delta-only scan on keypool growth.
- Slow/silent peer timeout rotation without peer disconnection and unimpeded tip sync.
"""

from decimal import Decimal
import threading
import time

from test_framework.authproxy import AuthServiceProxy
from test_framework.messages import (
    NODE_NETWORK,
    NODE_WITNESS,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_greater_than_or_equal,
    assert_raises_rpc_error,
)


class SilentArchivalPeer(P2PInterface):
    """Archival peer that advertises NODE_NETWORK|NODE_WITNESS and silently drops getdata."""

    def __init__(self):
        super().__init__()
        self.getdata_event = threading.Event()
        self.getdata_count = 0

    def on_getdata(self, message):
        self.getdata_count += 1
        self.getdata_event.set()


class WalletPrunedFilterRecoveryTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            [],
            ["-prune=1", "-fastprune", "-blockfilterindex=1", "-keypool=2"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(1, 0)

    def _assert_pruned(self, node, block_hash):
        assert_raises_rpc_error(-1, "Block not available (pruned data)", node.getblock, block_hash)

    def _mine_past_prune_threshold(self, archival, pruned, miner_wallet):
        """Mine enough block data under -fastprune so early block files can be pruned."""
        pad_addr = miner_wallet.getnewaddress()
        # With -fastprune, block files roll over at a small size; mine coinbases plus
        # small OP_RETURN-padded txs until pruneblockchain actually prunes past our history.
        miner_wallet.generatetoaddress(105, pad_addr)
        padding_hex = "aa" * 60000
        for _ in range(12):
            tx = archival.createrawtransaction([], [{"data": padding_hex}])
            funded = miner_wallet.fundrawtransaction(tx)
            signed = miner_wallet.signrawtransactionwithwallet(funded["hex"])
            archival.sendrawtransaction(signed["hex"])
            self.generatetoaddress(archival, 1, pad_addr, sync_fun=self.no_op)
        # Advance time to present (> 2 hours after pruned history) before mining
        # the trailing unpruned keep window so "timestamp": "now" succeeds and
        # subsequent node restarts have no future-dated blocks.
        now = int(time.time())
        archival.setmocktime(now)
        pruned.setmocktime(now)
        # Ensure we are well beyond the 288-block minimum prune keep window.
        self.generatetoaddress(archival, 295, pad_addr, sync_fun=self.no_op)
        self.sync_blocks()
        self.wait_until(
            lambda: pruned.getindexinfo()["basic block filter index"]["synced"]
            and pruned.getindexinfo()["basic block filter index"]["best_block_height"] == pruned.getblockcount()
        )
        prune_target = pruned.getblockcount() - 290
        pruned_height = pruned.pruneblockchain(prune_target)
        assert_greater_than(pruned_height, 0)
        return pruned_height

    def run_test(self):
        archival = self.nodes[0]
        pruned = self.nodes[1]

        # Start historical chain 5 hours in the past so advancing to current time
        # puts pruned blocks > TIMESTAMP_WINDOW (2 hours) behind "now" without
        # creating future-dated blocks that would fail restart validation.
        now = int(time.time())
        early_time = now - 18000
        archival.setmocktime(early_time)
        pruned.setmocktime(early_time)

        archival.createwallet(wallet_name="miner")
        miner = archival.get_wallet_rpc("miner")
        archival.createwallet(wallet_name="source", descriptors=True)
        source = archival.get_wallet_rpc("source")

        # Export the external ranged wpkh descriptor from source so we can recover it on pruned.
        ext_descs = [
            d for d in source.listdescriptors()["descriptors"]
            if d.get("active") and not d.get("internal") and d["desc"].startswith("wpkh(")
        ]
        assert_equal(len(ext_descs), 1)
        watch_desc = ext_descs[0]["desc"]

        # Derive index 0 and index 2 (index 2 is outside pruned node's initial -keypool=2
        # range [0, 1], so receiving on index 0 tops up to [0, 2] and Pass 2 discovers index 2!).
        addr_idx0 = archival.deriveaddresses(watch_desc, [0, 0])[0]
        addr_idx2 = archival.deriveaddresses(watch_desc, [2, 2])[0]
        ext_sink = miner.getnewaddress()

        self.log.info("Creating historical receive (idx 0), deep receive (idx 2), and no-change spend")
        miner_addr = miner.getnewaddress()
        self.generatetoaddress(archival, 105, miner_addr, sync_fun=self.no_op)

        # Block H1: receive 1.0 BTC to index 0
        recv0_txid = miner.sendtoaddress(addr_idx0, Decimal("1.0"))
        h1_hash = self.generatetoaddress(archival, 1, miner_addr, sync_fun=self.no_op)[0]

        # Block H2: receive 2.5 BTC to index 2 (outside initial keypool=2)
        recv2_txid = miner.sendtoaddress(addr_idx2, Decimal("2.5"))
        h2_hash = self.generatetoaddress(archival, 1, miner_addr, sync_fun=self.no_op)[0]

        # Block H3: no-change spend of index 0's UTXO to external sink
        # Ensure source wallet knows about addr_idx0's UTXO (it is in source's keypool).
        utxos = [u for u in source.listunspent() if u["txid"] == recv0_txid]
        assert_equal(len(utxos), 1)
        raw_spend = archival.createrawtransaction(
            [{"txid": recv0_txid, "vout": utxos[0]["vout"]}],
            {ext_sink: Decimal("0.9999")},
        )
        signed_spend = source.signrawtransactionwithwallet(raw_spend)
        assert signed_spend["complete"]
        spend0_txid = archival.sendrawtransaction(signed_spend["hex"])
        h3_hash = self.generatetoaddress(archival, 1, miner_addr, sync_fun=self.no_op)[0]

        self.log.info("Mining and pruning historical blocks on pruned node")
        self._mine_past_prune_threshold(archival, pruned, miner)
        self._assert_pruned(pruned, h1_hash)
        self._assert_pruned(pruned, h2_hash)
        self._assert_pruned(pruned, h3_hash)

        self.log.info("Verify offline failure when no archival peers are connected")
        self.disconnect_nodes(1, 0)
        self.wait_until(lambda: len(pruned.getpeerinfo()) == 0)

        pruned.createwallet(wallet_name="recovered", disable_private_keys=True, blank=True, descriptors=True)
        recovered = pruned.get_wallet_rpc("recovered")
        imp = recovered.importdescriptors([{"desc": watch_desc, "active": True, "internal": False, "timestamp": "now", "range": [0, 1]}])
        assert imp[0]["success"], imp

        offline_res = recovered.recoverprunedhistory()
        assert_equal(offline_res["outcome"], "failed")
        assert "No connected peer" in offline_res["error"]

        self.log.info("Reconnect archival peer and run full ephemeral recovery")
        self.connect_nodes(1, 0)
        rec_res = recovered.recoverprunedhistory()
        assert_equal(rec_res["outcome"], "complete")
        assert_greater_than_or_equal(rec_res["downloaded_blocks"], 3)
        assert_greater_than_or_equal(rec_res["rescanned_blocks"], 3)

        txids = {tx["txid"] for tx in recovered.listtransactions("*", 100)}
        assert recv0_txid in txids
        assert recv2_txid in txids
        assert spend0_txid in txids
        assert_equal(recovered.getbalance(), Decimal("2.5"))
        assert_equal(len(recovered.listunspent()), 1)

        self.log.info("Verify fetched historical blocks were NOT written back to blk*.dat")
        self._assert_pruned(pruned, h1_hash)
        self._assert_pruned(pruned, h2_hash)
        self._assert_pruned(pruned, h3_hash)

        self.log.info("Verify offline restart resumes from persisted v2 checkpoint with 0 scans/fetches")
        self.restart_node(1, extra_args=["-prune=1", "-fastprune", "-blockfilterindex=1", "-keypool=2", "-connect=0"])
        pruned.loadwallet("recovered")
        recovered = pruned.get_wallet_rpc("recovered")
        resume_res = recovered.recoverprunedhistory()
        assert_equal(resume_res["outcome"], "complete")
        assert_equal(resume_res["scanned_blocks"], 0)
        assert_equal(resume_res["downloaded_blocks"], 0)

        self.log.info("Verify keypool growth scans ONLY delta scripts offline without refetching old history")
        recovered.keypoolrefill(12)
        delta_res = recovered.recoverprunedhistory()
        assert_equal(delta_res["outcome"], "complete")
        assert_greater_than(delta_res["scanned_blocks"], 0)
        assert_equal(delta_res["matched_blocks"], 0)
        assert_equal(delta_res["downloaded_blocks"], 0)

        self.log.info("Verify slow/silent peer rotates on timeout without disconnecting and tip sync stays unimpeded")
        self.restart_node(1, extra_args=["-prune=1", "-fastprune", "-blockfilterindex=1", "-keypool=2"])
        self.connect_nodes(1, 0)
        tip_time = pruned.getblockheader(pruned.getbestblockhash())["time"]
        base_time = max(int(time.time()), tip_time + 10)
        pruned.setmocktime(base_time)

        silent_peer = pruned.add_p2p_connection(
            SilentArchivalPeer(),
            services=NODE_NETWORK | NODE_WITNESS,
        )

        pruned.createwallet(wallet_name="rotation_test", disable_private_keys=True, blank=True, descriptors=True)
        rot_wallet = pruned.get_wallet_rpc("rotation_test")
        imp2 = rot_wallet.importdescriptors([{"desc": watch_desc, "active": True, "internal": False, "timestamp": "now", "range": [0, 1]}])
        assert imp2[0]["success"], imp2

        rot_result = {}
        rot_error = []

        def run_recovery():
            try:
                worker_rpc = AuthServiceProxy(f"{pruned.url}/wallet/rotation_test", timeout=pruned.rpc_timeout)
                rot_result["res"] = worker_rpc.recoverprunedhistory()
            except Exception as exc:
                rot_error.append(exc)

        worker = threading.Thread(target=run_recovery)
        worker.start()

        # Advance mocktime whenever the silent archival peer receives a historical getdata
        # so PeerManager times it out cleanly without disconnecting and rotates to archival node 0.
        step = 1
        deadline = time.monotonic() + 30
        while worker.is_alive() and time.monotonic() < deadline:
            if silent_peer.getdata_event.wait(timeout=0.1):
                silent_peer.getdata_event.clear()
                pruned.setmocktime(base_time + step * 20)
                step += 1
        worker.join(timeout=10)
        assert not worker.is_alive(), "recoverprunedhistory did not finish after peer rotation"
        assert not rot_error, f"recoverprunedhistory raised: {rot_error}"
        assert_equal(rot_result["res"]["outcome"], "complete")
        assert_greater_than(silent_peer.getdata_count, 0)
        # Slow/silent peer MUST NOT have been disconnected for historical timeout!
        assert silent_peer.is_connected

        rot_txids = {tx["txid"] for tx in rot_wallet.listtransactions("*", 100)}
        assert recv0_txid in rot_txids
        assert recv2_txid in rot_txids
        assert spend0_txid in rot_txids
        assert_equal(rot_wallet.getbalance(), Decimal("2.5"))

        # Historical blocks must STILL remain pruned on disk!
        self._assert_pruned(pruned, h1_hash)
        self._assert_pruned(pruned, h2_hash)
        self._assert_pruned(pruned, h3_hash)

        # Verify tip sync remains unimpeded after recovery.
        pruned.setmocktime(0)
        new_tip = self.generatetoaddress(archival, 1, miner_addr)[0]
        assert_equal(pruned.getbestblockhash(), new_tip)


if __name__ == "__main__":
    WalletPrunedFilterRecoveryTest(__file__).main()
