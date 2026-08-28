#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit-license.php.
"""Exercise Utreexo bridge block/current proofs, verification, restart, and reorg behavior."""

import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

UTREEXO_BRIDGE_ARGS = [
    "-utreexo=bridge",
    "-utreexocache=8",
    "-utreexowriteback=1",
    "-utreexoleafcache=1",
]


class UtreexoRPCTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [UTREEXO_BRIDGE_ARGS]

    def wait_for_index(self):
        self.wait_until(lambda: self.nodes[0].getindexinfo()["utreexo"]["synced"])

    @staticmethod
    def verify_response(node, state, proof, leaf_hashes):
        return node.verifyutreexoproof(
            state["num_leaves"],
            state["roots"],
            leaf_hashes,
            proof["targets"],
            proof["hashes"],
        )

    @staticmethod
    def assume_state_id(manifest):
        network_id = {"main": 0, "test": 1, "signet": 2, "regtest": 3, "testnet4": 4}
        profile = manifest["compatibility_profile"].encode("ascii")
        state = manifest["state"]
        preimage = b"".join([
            struct.pack("<IBB", manifest["version"], network_id[manifest["network"]], len(profile)),
            profile,
            bytes.fromhex(manifest["genesis_blockhash"])[::-1],
            struct.pack("<I", manifest["height"]),
            bytes.fromhex(manifest["blockhash"])[::-1],
            int(manifest["chainwork"], 16).to_bytes(32, "little"),
            struct.pack("<QQ", state["num_leaves"], len(state["roots"])),
            b"".join(bytes.fromhex(root) for root in state["roots"]),
        ])
        tag_hash = hashlib.sha512(b"UtreexoAssumeStateV1").digest()
        return hashlib.new("sha512_256", tag_hash + tag_hash + preimage).hexdigest()

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)

        self.log.info("Build the bridge and inspect current roots")
        with node.assert_debug_log(expected_msgs=["Utreexo performance:"]):
            self.generate(wallet, COINBASE_MATURITY + 1)
            self.wait_for_index()
        info = node.getutreexoinfo()
        assert_equal(info["mode"], "bridge")
        assert node.getnetworkinfo()["subversion"].endswith("(testnode0; utreexo)/")
        assert_equal(info["serving"], True)
        assert_equal(info["checkpoint_required"], False)
        assert_equal(info["checkpoint_verified"], True)
        assert_equal(info["best_block_height"], node.getblockcount())
        assert_equal(info["best_block_hash"], node.getbestblockhash())
        assert info["forest"]["nodes"] >= info["forest"]["live_leaves"]
        assert info["forest"]["cached_nodes"] <= info["forest"]["cache_capacity"]
        assert info["forest"]["cached_leaves"] <= info["forest"]["leaf_cache_capacity"]
        assert info["forest"]["leaf_cache_capacity"] > 0
        assert info["forest"]["retained_undo"] <= node.getblockcount() + 1
        cache = info["forest"]["cache"]
        assert cache["hits"] + cache["overlay_node_hits"] > 0
        assert 0 <= cache["hit_rate"] <= 1
        io = info["forest"]["io"]
        assert io["node_reads"] + cache["overlay_node_hits"] > 0
        assert io["leaf_reads"] + cache["overlay_leaf_hits"] > 0
        assert io["node_writes"] > 0
        assert io["leaf_writes"] > 0
        assert io["write_batches"] > 0
        assert io["sync_batches"] > 0
        latency = info["forest"]["latency_ms"]
        assert latency["apply_calls"] > 0
        assert latency["proof_calls"] >= latency["apply_calls"]
        assert_equal(latency["proof_failures"], 0)
        assert latency["proof_p95"] >= latency["proof_p50"]
        assert latency["db_write_p95"] >= latency["db_write_p50"]

        self.log.info("Export a checksummed AssumeUtreexo state inside the proof window")
        assume_state = node.getutreexoassumestate()
        assume_height = node.getblockcount() - 6
        assume_hash = node.getblockhash(assume_height)
        assert_equal(assume_state["format"], "utreexo-assume-state")
        assert_equal(assume_state["version"], 1)
        assert_equal(assume_state["network"], "regtest")
        assert_equal(assume_state["genesis_blockhash"], node.getblockhash(0))
        assert_equal(assume_state["compatibility_profile"], "floresta-4056f7ec")
        assert_equal(assume_state["height"], assume_height)
        assert_equal(assume_state["blockhash"], assume_hash)
        assert_equal(assume_state["chainwork"], node.getblockheader(assume_hash)["chainwork"])
        assert_equal(assume_state["state"], node.getutreexoroots(assume_height)["state"])
        assert_equal(len(assume_state["state_id"]), 64)
        assert_equal(assume_state["state_id"], self.assume_state_id(assume_state))
        assert_equal(assume_state["proofs"]["mode"], "bridge")
        assert_equal(assume_state["proofs"]["last_height"], node.getblockcount())
        assert_equal(assume_state["assumed"], True)

        export = node.dumputreexoassumestate("assume-utreexo.json")
        export_path = Path(export["path"])
        assert_equal(export_path, node.chain_path / "assume-utreexo.json")
        assert_equal(json.loads(export_path.read_text(encoding="utf8")), assume_state)
        assert_equal(export["state_id"], assume_state["state_id"])
        assert_raises_rpc_error(
            -8,
            "already exists",
            node.dumputreexoassumestate,
            "assume-utreexo.json",
        )
        overlay = info["forest"]["overlay"]
        assert_equal(overlay["budget_bytes"], 1024 * 1024)
        assert_equal(overlay["logical_height"], node.getblockcount())
        assert_equal(overlay["durable_height"], node.getblockcount())
        assert overlay["durability_barriers"] > 0
        assert info["forest"]["database"]["disk_bytes"] > 0
        performance = info["performance"]
        assert_equal(performance["target_height"], node.getblockcount())
        assert performance["blocks_processed"] > 0
        assert performance["additions_processed"] > 0
        assert performance["blocks_per_second"] > 0
        assert_equal(performance["eta_seconds"], 0)
        assert performance["block_average_ms"] >= performance["delta_average_ms"]
        assert performance["block_average_ms"] >= performance["index_write_average_ms"]
        roots = node.getutreexoroots(node.getblockcount())
        assert_equal(roots["blockhash"], node.getbestblockhash())
        assert_equal(roots["state"], info["state"])

        self.log.info("Generate and independently verify a current transaction proof")
        transaction = wallet.create_self_transfer(confirmed_only=True)
        tx_proof = node.getutreexotxproof(transaction["hex"])
        assert_equal(tx_proof["blockhash"], node.getbestblockhash())
        assert_equal(len(tx_proof["inputs"]), 1)
        assert_equal(tx_proof["inputs"][0]["confirmed"], True)
        leaf_hash = tx_proof["inputs"][0]["leaf"]["leaf_hash"]
        verified = self.verify_response(node, tx_proof["state"], tx_proof["proof"], [leaf_hash])
        assert_equal(verified["valid"], True)
        assert_raises_rpc_error(
            -8,
            "Too many values in root",
            node.verifyutreexoproof,
            0,
            ["00" * 32] * 65,
            [],
            [],
            [],
        )
        assert_raises_rpc_error(
            -8,
            "must be exactly 32 bytes",
            node.verifyutreexoproof,
            0,
            ["00"],
            [],
            [],
            [],
        )

        self.log.info("Mark unconfirmed inputs explicitly and omit them from the proof")
        wallet.sendrawtransaction(from_node=node, tx_hex=transaction["hex"])
        child = wallet.create_self_transfer(utxo_to_spend=transaction["new_utxo"])
        child_proof = node.getutreexotxproof(child["hex"])
        assert_equal(child_proof["inputs"][0]["confirmed"], False)
        assert_equal(child_proof["proof"]["targets"], [])
        assert_equal(child_proof["proof"]["hashes"], [])

        mixed = wallet.create_self_transfer_multi(
            utxos_to_spend=[
                transaction["new_utxo"],
                wallet.get_utxo(confirmed_only=True),
            ],
        )
        mixed_proof = node.getutreexotxproof(mixed["hex"])
        assert_equal(
            [input_data["confirmed"] for input_data in mixed_proof["inputs"]],
            [False, True],
        )
        mixed_verified = self.verify_response(
            node,
            mixed_proof["state"],
            mixed_proof["proof"],
            [mixed_proof["inputs"][1]["leaf"]["leaf_hash"]],
        )
        assert_equal(mixed_verified["valid"], True)

        self.log.info("Retain a complete block proof with full committed leaf data")
        self.generate(wallet, 1)
        self.wait_for_index()
        proof_block_hash = node.getbestblockhash()
        block_proof = node.getutreexoproof(proof_block_hash)
        assert_equal(block_proof["blockhash"], proof_block_hash)
        assert_equal(len(block_proof["leaf_data"]), 1)
        block_verified = self.verify_response(
            node,
            block_proof["parent_state"],
            block_proof["proof"],
            [leaf["leaf_hash"] for leaf in block_proof["leaf_data"]],
        )
        assert_equal(block_verified["valid"], True)

        if checker := os.environ.get("UTREEXO_FLORESTA_CHECKER"):
            self.log.info("Validate the Core block and proof with Floresta")
            fixture = Path(self.options.tmpdir) / "core-utreexo-bridge-proof.json"
            fixture.write_text(
                json.dumps({
                    "block": node.getblock(proof_block_hash, 0),
                    "response": block_proof,
                }),
                encoding="utf8",
            )
            subprocess.run([checker, "--bridge-proof", fixture], check=True)

        invalid_hashes = block_proof["proof"]["hashes"].copy()
        if invalid_hashes:
            invalid_hashes[0] = ("00" if invalid_hashes[0][:2] != "00" else "01") + invalid_hashes[0][2:]
            invalid = node.verifyutreexoproof(
                block_proof["parent_state"]["num_leaves"],
                block_proof["parent_state"]["roots"],
                [leaf["leaf_hash"] for leaf in block_proof["leaf_data"]],
                block_proof["proof"]["targets"],
                invalid_hashes,
            )
            assert_equal(invalid["valid"], False)

        self.log.info("Reload the retained proof from disk")
        self.restart_node(0, UTREEXO_BRIDGE_ARGS)
        self.wait_for_index()
        assert_equal(node.getutreexoproof(proof_block_hash), block_proof)

        self.log.info("Refuse to serve a proof for a disconnected block")
        stale_time = node.getblockheader(proof_block_hash)["time"]
        node.invalidateblock(proof_block_hash)
        node.setmocktime(stale_time + 600)
        self.generate(wallet, 2)
        self.wait_for_index()
        assert_raises_rpc_error(
            -8,
            "Block is not in the active chain",
            node.getutreexoproof,
            proof_block_hash,
        )

        self.log.info("Keep the advertised proof window available across a 100-block reorg")
        retention = node.getutreexoinfo()["proof_retention"]
        self.generate(wallet, retention * 2)
        self.wait_for_index()
        self.restart_node(0, UTREEXO_BRIDGE_ARGS)
        self.wait_for_index()
        assert_equal(node.getutreexoinfo()["forest"]["retained_undo"], retention * 2)
        old_tip = node.getblockcount()
        assert_raises_rpc_error(
            -1,
            "Utreexo proof is unavailable or outside retention",
            node.getutreexoproof,
            old_tip - retention * 2,
        )
        for height in range(old_tip - retention + 1, old_tip + 1):
            assert_equal(node.getutreexoproof(height)["height"], height)
        assert_raises_rpc_error(
            -8,
            "older than the guaranteed proof-retention window",
            node.getutreexoassumestate,
            old_tip - retention - 1,
        )

        invalidate_height = old_tip - 99
        invalidated = node.getblockhash(invalidate_height)
        replacement_time = node.getblockheader(invalidated)["time"] + 600
        node.invalidateblock(invalidated)
        node.setmocktime(replacement_time)
        self.generate(wallet, 100)
        self.wait_for_index()
        assert_equal(node.getblockcount(), old_tip)
        for height in range(old_tip - retention + 1, old_tip + 1):
            assert_equal(node.getutreexoproof(height)["height"], height)

        self.log.info("Keep root inspection available without bridge proof serving")
        self.restart_node(0, ["-utreexo=roots"])
        self.wait_for_index()
        assert_equal(node.getutreexoinfo()["mode"], "roots")
        node.getutreexoroots()
        assert_raises_rpc_error(
            -1,
            "requires -utreexo=bridge",
            node.getutreexoproof,
            node.getbestblockhash(),
        )
        assert_raises_rpc_error(
            -1,
            "requires -utreexo=bridge",
            node.getutreexoassumestate,
        )


if __name__ == "__main__":
    UtreexoRPCTest(__file__).main()
