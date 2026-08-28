#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit-license.php.
"""Exercise Floresta-compatible block and transaction proof serving."""

import json
import os
from pathlib import Path
import subprocess
import urllib.request

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import (
    CInv,
    MSG_TX,
    MSG_UTREEXO_PROOF_HASH,
    MSG_WITNESS_UTREEXO_TX,
    NODE_UTREEXO,
    NODE_UTREEXO_ARCHIVE,
    msg_getdata,
    msg_getuproof,
)
from test_framework.p2p import P2PInterface, P2P_SERVICES
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port, rpc_port
from test_framework.wallet import MiniWallet

UTREEXO_CACHE_ARGS = [
    "-utreexocache=8",
    "-utreexowriteback=1",
    "-utreexoleafcache=1",
]
UTREEXO_ARCHIVE_ARGS = ["-utreexo=archive", *UTREEXO_CACHE_ARGS]
UTREEXO_BRIDGE_ARGS = ["-utreexo=bridge", *UTREEXO_CACHE_ARGS]


class UtreexoP2PTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [UTREEXO_ARCHIVE_ARGS]

    def wait_for_index(self):
        self.wait_until(lambda: self.nodes[0].getindexinfo()["utreexo"]["synced"])

    @staticmethod
    def pack_positions(positions):
        packed = []
        for offset in range(0, len(positions), 4):
            values = positions[offset:offset + 4] + [0xffffffffffffffff] * 4
            payload = b"".join(value.to_bytes(8, "little") for value in values[:4])
            packed.append(CInv(MSG_UTREEXO_PROOF_HASH, int.from_bytes(payload, "little")))
        return packed

    @staticmethod
    def unpack_positions(inventory):
        positions = []
        padded = False
        for item in inventory:
            assert_equal(item.type, MSG_UTREEXO_PROOF_HASH)
            payload = item.hash.to_bytes(32, "little")
            for offset in range(0, 32, 8):
                value = int.from_bytes(payload[offset:offset + 8], "little")
                if value == 0xffffffffffffffff:
                    padded = True
                else:
                    assert not padded
                    positions.append(value)
        return positions

    @staticmethod
    def request_transaction(peer, txid, positions):
        peer.last_message.pop("utreexotx", None)
        request = [CInv(MSG_WITNESS_UTREEXO_TX, int(txid, 16))]
        request.extend(UtreexoP2PTest.pack_positions(positions))
        peer.send_without_ping(msg_getdata(inv=request))
        peer.wait_until(lambda: "utreexotx" in peer.last_message)
        return peer.last_message["utreexotx"]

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

    def run_floresta_daemon(self, daemon, wallet, data_dir=None, extend_before_sync=False):
        node = self.nodes[0]
        rpc_bind = rpc_port(10)
        data_dir = data_dir or Path(self.options.tmpdir) / "floresta-node"
        data_dir.mkdir(exist_ok=True)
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

            if extend_before_sync:
                wallet.send_self_transfer(from_node=node)
                self.generate(wallet, 1)
                self.wait_for_index()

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
            if not extend_before_sync:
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
        return data_dir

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
        assert_equal(info["forest"]["overlay"]["budget_bytes"], 1024 * 1024)
        assert_equal(info["forest"]["overlay"]["durable_height"], node.getblockcount())
        assert info["forest"]["leaf_cache_capacity"] > 0
        assert_equal(info["serving"], True)

        self.log.info("Export an archive AssumeUtreexo state from genesis")
        assume_state = node.getutreexoassumestate(0)
        assert_equal(assume_state["height"], 0)
        assert_equal(assume_state["blockhash"], node.getblockhash(0))
        assert_equal(assume_state["proofs"]["mode"], "archive")
        assert_equal(assume_state["proofs"]["retention"], 0)
        assert_equal(assume_state["proofs"]["first_height"], 0)
        assert_equal(assume_state["proofs"]["last_height"], node.getblockcount())

        self.log.info("Advertise the service bits and serve the exact full proof over P2P")
        peer = node.add_p2p_connection(
            P2PInterface(), services=P2P_SERVICES | NODE_UTREEXO)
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

        self.log.info("Advertise leaf targets and serve a complete proof-carrying mempool transaction")
        transaction = wallet.send_self_transfer(from_node=node)
        peer.wait_until(
            lambda: "tx" in peer.last_message
            and peer.last_message["tx"].tx.txid_hex == transaction["txid"],
            # Transaction inventory is deliberately trickled; leave enough
            # margin for the maximum relay delay before requesting the tx.
            timeout=30,
        )
        rpc_tx_proof = node.getutreexotxproof(transaction["hex"])
        announcement = peer.last_message["inv"].inv
        tx_index = next(
            index for index, item in enumerate(announcement)
            if item.type == MSG_TX and item.hash == int(transaction["txid"], 16)
        )
        advertised_targets = self.unpack_positions(announcement[tx_index + 1:])
        assert_equal(advertised_targets, rpc_tx_proof["proof"]["targets"])

        wire_tx_proof = self.request_transaction(
            peer, transaction["txid"], rpc_tx_proof["proof_positions"])
        assert_equal(wire_tx_proof.tx.txid_hex, transaction["txid"])
        assert_equal(wire_tx_proof.targets, rpc_tx_proof["proof"]["targets"])
        assert_equal(
            [value.hex() for value in wire_tx_proof.proof_hashes],
            rpc_tx_proof["proof"]["hashes"],
        )
        assert_equal(len(wire_tx_proof.leaf_data), len(rpc_tx_proof["inputs"]))
        for wire_leaf, rpc_input in zip(wire_tx_proof.leaf_data, rpc_tx_proof["inputs"]):
            assert_equal(wire_leaf is not None, rpc_input["confirmed"])
            if wire_leaf is None:
                continue
            assert_equal(wire_leaf.header_code, rpc_input["leaf"]["header_code"])
            assert_equal(wire_leaf.amount, rpc_input["leaf"]["amount"])
            assert_equal(wire_leaf.script_pub_key.hex(), rpc_input["leaf"]["script_pub_key"])

        self.log.info("Return proof hashes in requested-position order and omit cached hashes")
        requested_indexes = [len(rpc_tx_proof["proof_positions"]) - 1, 0]
        requested_positions = [rpc_tx_proof["proof_positions"][index] for index in requested_indexes]
        partial_tx_proof = self.request_transaction(
            peer, transaction["txid"], requested_positions)
        assert_equal(
            [value.hex() for value in partial_tx_proof.proof_hashes],
            [rpc_tx_proof["proof"]["hashes"][index] for index in requested_indexes],
        )
        cached_tx_proof = self.request_transaction(peer, transaction["txid"], [])
        assert_equal(cached_tx_proof.proof_hashes, [])

        self.log.info("Reject a requested position outside the transaction proof")
        peer.last_message.pop("utreexotx", None)
        invalid_request = [CInv(MSG_WITNESS_UTREEXO_TX, int(transaction["txid"], 16))]
        invalid_request.extend(self.pack_positions([0xfffffffffffffffe]))
        peer.send_and_ping(msg_getdata(inv=invalid_request))
        assert "utreexotx" not in peer.last_message

        if checker := os.environ.get("UTREEXOD_WIRE_CHECKER"):
            self.log.info("Decode the live transaction proof with pinned utreexod production code")
            fixture = Path(self.options.tmpdir) / "core-utreexod-wire-tx.json"
            fixture.write_text(json.dumps({
                "response_hex": wire_tx_proof.serialize().hex(),
                "txid": transaction["txid"],
                "targets": rpc_tx_proof["proof"]["targets"],
                "num_leaves": rpc_tx_proof["state"]["num_leaves"],
                "proof_positions": rpc_tx_proof["proof_positions"],
                "proof_hashes": rpc_tx_proof["proof"]["hashes"],
                "inputs": [({
                    "confirmed": False,
                    "header_code": 0,
                    "amount": 0,
                    "script_pub_key": "",
                } if not rpc_input["confirmed"] else {
                    "confirmed": True,
                    "header_code": rpc_input["leaf"]["header_code"],
                    "amount": rpc_input["leaf"]["amount"],
                    "script_pub_key": rpc_input["leaf"]["script_pub_key"],
                }) for rpc_input in rpc_tx_proof["inputs"]],
            }), encoding="utf8")
            subprocess.run([checker, fixture], check=True)

        self.log.info("Do not serve unknown blocks")
        peer.last_message.pop("uproof", None)
        peer.send_and_ping(msg_getuproof(block_hash=int("ff" * 32, 16)))
        assert "uproof" not in peer.last_message
        service = node.getutreexoinfo()["proof_service"]
        assert_equal(service["requests"], 7)
        assert_equal(service["served"], 5)
        assert_equal(service["unavailable"], 2)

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

        daemon = os.environ.get("FLORESTA_DAEMON")
        floresta_data_dir = None
        if daemon:
            self.log.info("Sync an unmodified Floresta daemon exclusively from this Core node")
            floresta_data_dir = self.run_floresta_daemon(daemon, wallet)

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
        self.restart_node(0, UTREEXO_ARCHIVE_ARGS)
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

        self.log.info("Advertise current-proof service and serve retained proofs in bridge mode")
        proof_path = node.chain_path / "indexes" / "utreexo" / "proofs"
        assert list(proof_path.glob("upr*.dat"))
        self.restart_node(0, [*UTREEXO_BRIDGE_ARGS, "-reindex-utreexo"])
        assert not list(proof_path.glob("upr*.dat"))
        self.wait_for_index()
        bridge_info = node.getutreexoinfo()
        assert_equal(bridge_info["mode"], "bridge")
        assert_equal(bridge_info["archive"], False)
        assert_equal(bridge_info["serving"], True)
        assert_equal(bridge_info["proof_retention"], 288)
        bridge_peer = node.add_p2p_connection(
            P2PInterface(), services=P2P_SERVICES | NODE_UTREEXO)
        assert bridge_peer.nServices & NODE_UTREEXO
        assert not bridge_peer.nServices & NODE_UTREEXO_ARCHIVE
        bridge_rpc = node.getutreexoproof(replacement_tip)
        bridge_response = self.request(bridge_peer, replacement_tip)
        assert_equal(bridge_response.block_hash, int(replacement_tip, 16))
        assert_equal(
            [value.hex() for value in bridge_response.proof_hashes],
            bridge_rpc["proof"]["hashes"],
        )
        assert_equal(bridge_response.targets, bridge_rpc["proof"]["targets"])
        assert_equal(len(bridge_response.leaf_data), len(bridge_rpc["leaf_data"]))

        if daemon:
            self.log.info("Resume unmodified Floresta and follow a spending block from the bridge")
            self.run_floresta_daemon(
                daemon, wallet, floresta_data_dir, extend_before_sync=True)


if __name__ == "__main__":
    UtreexoP2PTest(__file__).main()
