#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit-license.php.
"""Exercise Floresta-compatible archived getuproof/uproof serving."""

import json
import os
from pathlib import Path
import subprocess
import urllib.request

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import (
    NODE_UTREEXO,
    NODE_UTREEXO_ARCHIVE,
    msg_getuproof,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port, rpc_port
from test_framework.wallet import MiniWallet


class UtreexoP2PTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-utreexo=archive"]]

    def wait_for_index(self):
        self.wait_until(lambda: self.nodes[0].getindexinfo()["utreexo"]["synced"])

    @staticmethod
    def request(peer, block_hash, *, mask=7, proof_bitmap=b"", leaf_bitmap=b""):
        peer.last_message.pop("uproof", None)
        peer.send_without_ping(msg_getuproof(
            block_hash=int(block_hash, 16),
            request_mask=mask,
            proof_hash_bitmap=proof_bitmap,
            leaf_bitmap=leaf_bitmap,
        ))
        peer.wait_until(lambda: "uproof" in peer.last_message)
        return peer.last_message["uproof"]

    @staticmethod
    def floresta_rpc(port, method):
        body = json.dumps({
            "jsonrpc": "2.0",
            "id": "core-compat",
            "method": method,
            "params": [],
        }).encode()
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}",
            data=body,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=2) as response:
            decoded = json.load(response)
        if decoded.get("error"):
            raise RuntimeError(decoded["error"])
        return decoded["result"]

    def run_floresta_daemon(self, daemon, wallet):
        node = self.nodes[0]
        rpc_bind = rpc_port(10)
        data_dir = Path(self.options.tmpdir) / "floresta-node"
        data_dir.mkdir()
        command = [
            daemon,
            "--network", "regtest",
            "--connect", f"127.0.0.1:{p2p_port(0)}",
            "--rpc-address", f"127.0.0.1:{rpc_bind}",
            "--data-dir", str(data_dir.resolve()),
            "--no-cfilters",
            "--no-backfill",
            "--allow-v1-fallback",
            "--debug",
            "--log-to-file",
        ]
        process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        try:
            def synced():
                if process.poll() is not None:
                    raise AssertionError(f"florestad exited with status {process.returncode}")
                try:
                    info = self.floresta_rpc(rpc_bind, "getblockchaininfo")
                except Exception:
                    return False
                return (
                    info["blocks"] == node.getblockcount()
                    and info["bestblockhash"] == node.getbestblockhash()
                )

            self.wait_until(synced, timeout=180)
            # Floresta publishes the validated tip just before its IBD state
            # machine switches to running mode. An inv received in that short
            # transition is intentionally ignored by its sync context.
            floresta_log = data_dir / "regtest" / "debug.log"
            self.wait_until(
                lambda: floresta_log.exists()
                and "IBD is finished" in floresta_log.read_text(encoding="utf8"),
                timeout=30,
            )
            wallet.send_self_transfer(from_node=node)
            self.generate(wallet, 1)
            self.wait_for_index()
            self.wait_until(synced, timeout=60)
            assert_equal(self.floresta_rpc(rpc_bind, "getblockcount"), node.getblockcount())
            self.floresta_rpc(rpc_bind, "stop")
            process.wait(timeout=30)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)

        self.log.info("Build an archive containing a real deletion proof")
        self.generate(wallet, COINBASE_MATURITY + 1)
        wallet.send_self_transfer(from_node=node)
        self.generate(wallet, 1)
        self.wait_for_index()
        block_hash = node.getbestblockhash()
        rpc_proof = node.getutreexoproof(block_hash)

        info = node.getutreexoinfo()
        assert_equal(info["mode"], "archive")
        assert_equal(info["archive"], True)
        assert_equal(info["proof_retention"], 0)
        assert_equal(info["forest"]["archived_proofs"], node.getblockcount() + 1)
        assert info["forest"]["archive_bytes"] > 0
        assert_equal(info["serving"], True)

        self.log.info("Advertise the service bits and serve the exact full proof over P2P")
        peer = node.add_p2p_connection(P2PInterface())
        assert peer.nServices & NODE_UTREEXO
        assert peer.nServices & NODE_UTREEXO_ARCHIVE
        response = self.request(peer, block_hash)
        assert_equal(response.block_hash, int(block_hash, 16))
        assert_equal([value.hex() for value in response.proof_hashes], rpc_proof["proof"]["hashes"])
        assert_equal(response.targets, rpc_proof["proof"]["targets"])
        assert_equal(len(response.leaf_data), len(rpc_proof["leaf_data"]))
        for wire_leaf, rpc_leaf in zip(response.leaf_data, rpc_proof["leaf_data"]):
            assert_equal(wire_leaf.header_code, rpc_leaf["header_code"])
            assert_equal(wire_leaf.amount, rpc_leaf["amount"])
            assert_equal(wire_leaf.script_kind, 0)
            assert_equal(wire_leaf.script_pub_key.hex(), rpc_leaf["script_pub_key"])

        self.log.info("Honor field-selection masks without changing the target encoding")
        targets_only = self.request(peer, block_hash, mask=1)
        assert_equal(targets_only.targets, rpc_proof["proof"]["targets"])
        assert_equal(targets_only.proof_hashes, [])
        assert_equal(targets_only.leaf_data, [])
        service = node.getutreexoinfo()["proof_service"]
        assert_equal(service["requests"], 2)
        assert_equal(service["served"], 2)
        assert_equal(service["unavailable"], 0)
        assert_equal(service["rate_limited"], 0)
        assert service["bytes_served"] >= len(response.serialize())
        assert service["average_ms"] >= 0
        assert service["max_ms"] >= service["average_ms"]

        self.log.info("Do not serve unknown blocks")
        peer.last_message.pop("uproof", None)
        peer.send_and_ping(msg_getuproof(block_hash=int("ff" * 32, 16)))
        assert "uproof" not in peer.last_message
        service = node.getutreexoinfo()["proof_service"]
        assert_equal(service["requests"], 3)
        assert_equal(service["served"], 2)
        assert_equal(service["unavailable"], 1)

        if checker := os.environ.get("UTREEXO_FLORESTA_CHECKER"):
            self.log.info("Decode the live P2P payload with pinned, unmodified Floresta code")
            fixture = Path(self.options.tmpdir) / "core-utreexo-wire-proof.json"
            fixture.write_text(json.dumps({
                "response_hex": response.serialize().hex(),
                "block_hash": block_hash,
                "targets": rpc_proof["proof"]["targets"],
                "proof_hashes": rpc_proof["proof"]["hashes"],
                "leaf_count": len(rpc_proof["leaf_data"]),
            }), encoding="utf8")
            subprocess.run([checker, "--wire-proof", fixture], check=True)

        if daemon := os.environ.get("FLORESTA_DAEMON"):
            self.log.info("Sync an unmodified Floresta daemon exclusively from this Core node")
            self.run_floresta_daemon(daemon, wallet)

        self.log.info("Follow a two-block reorg without serving orphaned archive entries")
        orphan_tip = node.getbestblockhash()
        fork_height = node.getblockcount() - 2
        node.invalidateblock(node.getblockhash(fork_height + 1))
        self.wait_for_index()
        self.generate(wallet, 2)
        self.wait_for_index()
        replacement_tip = node.getbestblockhash()
        assert replacement_tip != orphan_tip
        replacement = self.request(peer, replacement_tip)
        assert_equal(replacement.block_hash, int(replacement_tip, 16))
        peer.last_message.pop("uproof", None)
        peer.send_and_ping(msg_getuproof(block_hash=int(orphan_tip, 16)))
        assert "uproof" not in peer.last_message

        self.log.info("Reload the append-only archive after reorg and serve oldest and newest proofs")
        self.restart_node(0, ["-utreexo=archive"])
        self.wait_for_index()
        peer = node.add_p2p_connection(P2PInterface())
        genesis_hash = node.getblockhash(0)
        genesis = self.request(peer, genesis_hash)
        assert_equal(genesis.targets, [])
        assert_equal(genesis.proof_hashes, [])
        assert_equal(genesis.leaf_data, [])
        restarted_tip = self.request(peer, replacement_tip)
        assert_equal(restarted_tip.block_hash, int(replacement_tip, 16))
        peer.last_message.pop("uproof", None)
        peer.send_and_ping(msg_getuproof(block_hash=int(orphan_tip, 16)))
        assert "uproof" not in peer.last_message


if __name__ == "__main__":
    UtreexoP2PTest(__file__).main()
