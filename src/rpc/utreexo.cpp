// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <rpc/register.h>

#include <chain.h>
#include <core_io.h>
#include <index/utreexoindex.h>
#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/leaf.h>
#include <kernel/utreexo/proof.h>
#include <kernel/utreexo/stump.h>
#include <node/context.h>
#include <primitives/transaction.h>
#include <rpc/protocol.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <sync.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <validation.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

UtreexoIndex& EnsureUtreexoIndex(bool bridge = false)
{
    if (!g_utreexo_index) {
        throw JSONRPCError(RPC_MISC_ERROR, "Utreexo index is not enabled");
    }
    if (bridge && !g_utreexo_index->IsBridge()) {
        throw JSONRPCError(RPC_MISC_ERROR, "Utreexo proof RPC requires -utreexo=bridge");
    }
    return *g_utreexo_index;
}

UtreexoIndex& EnsureSyncedBridge()
{
    UtreexoIndex& index{EnsureUtreexoIndex(/*bridge=*/true)};
    if (!index.BlockUntilSyncedToCurrentChain()) {
        throw JSONRPCError(RPC_MISC_ERROR, "Utreexo index is not synced to the active chain");
    }
    if (!index.IsCheckpointVerified()) {
        throw JSONRPCError(RPC_MISC_ERROR,
                           "Utreexo compatibility checkpoint has not been verified");
    }
    return index;
}

const CBlockIndex& ParseActiveBlock(const UniValue& value, const node::NodeContext& node)
{
    ChainstateManager& chainman{EnsureChainman(node)};
    LOCK(cs_main);
    const CChain& chain{chainman.ActiveChain()};
    const CBlockIndex* block{nullptr};
    if (value.isNull()) {
        block = chain.Tip();
    } else if (value.isNum()) {
        const int height{value.getInt<int>()};
        if (height < 0 || height > chain.Height()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Block height is outside the active chain");
        }
        block = chain[height];
    } else {
        block = chainman.m_blockman.LookupBlockIndex(ParseHashV(value, "blockhash_or_height"));
        if (!block) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        if (!chain.Contains(*block)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Block is not in the active chain");
        }
    }
    if (!block) throw JSONRPCError(RPC_MISC_ERROR, "Active chain has no tip");
    return *block;
}

UniValue HashesToJSON(std::span<const kernel::utreexo::Hash> hashes)
{
    UniValue result(UniValue::VARR);
    for (const auto& hash : hashes) result.push_back(HexStr(hash));
    return result;
}

UniValue TargetsToJSON(std::span<const uint64_t> targets)
{
    UniValue result(UniValue::VARR);
    for (const uint64_t target : targets) result.push_back(target);
    return result;
}

UniValue StateToJSON(const UtreexoState& state)
{
    UniValue result(UniValue::VOBJ);
    result.pushKV("num_leaves", state.num_leaves);
    result.pushKV("roots", HashesToJSON(state.roots));
    return result;
}

UniValue ProofToJSON(const kernel::utreexo::Proof& proof)
{
    UniValue result(UniValue::VOBJ);
    result.pushKV("targets", TargetsToJSON(proof.targets));
    result.pushKV("hashes", HashesToJSON(proof.hashes));
    return result;
}

UniValue LeafToJSON(const kernel::utreexo::LeafData& leaf)
{
    UniValue result(UniValue::VOBJ);
    result.pushKV("blockhash", leaf.block_hash.GetHex());
    result.pushKV("txid", leaf.outpoint.hash.GetHex());
    result.pushKV("vout", leaf.outpoint.n);
    result.pushKV("height", leaf.height);
    result.pushKV("coinbase", leaf.is_coinbase);
    result.pushKV("header_code", leaf.GetHeaderCode());
    result.pushKV("amount", leaf.amount);
    result.pushKV("script_pub_key", HexStr(leaf.script_pub_key));
    result.pushKV("leaf_hash", HexStr(kernel::utreexo::HashLeaf(leaf)));
    return result;
}

kernel::utreexo::Hash ParseAccumulatorHash(const UniValue& value, std::string_view name)
{
    const std::vector<unsigned char> bytes{ParseHexV(value, name)};
    if (bytes.size() != kernel::utreexo::Hash{}.size()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, std::string{name} + " must be exactly 32 bytes");
    }
    kernel::utreexo::Hash hash;
    std::copy(bytes.begin(), bytes.end(), hash.begin());
    return hash;
}

std::vector<kernel::utreexo::Hash> ParseHashArray(
    const UniValue& values, std::string_view name, size_t maximum)
{
    if (values.size() > maximum) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           strprintf("Too many values in %s (maximum %u)", name, maximum));
    }
    std::vector<kernel::utreexo::Hash> hashes;
    hashes.reserve(values.size());
    for (const UniValue& value : values.getValues()) {
        hashes.push_back(ParseAccumulatorHash(value, name));
    }
    return hashes;
}

std::vector<uint64_t> ParseTargetArray(const UniValue& values)
{
    if (values.size() > kernel::utreexo::MAX_PROOF_TARGETS) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           strprintf("Too many targets (maximum %u)",
                                     kernel::utreexo::MAX_PROOF_TARGETS));
    }
    std::vector<uint64_t> targets;
    targets.reserve(values.size());
    for (const UniValue& value : values.getValues()) targets.push_back(value.getInt<uint64_t>());
    return targets;
}

RPCResult StateResult(std::string key, std::string description, bool optional = false)
{
    return RPCResult{RPCResult::Type::OBJ, std::move(key), optional, std::move(description), {
        {RPCResult::Type::NUM, "num_leaves", "Number of leaves ever appended"},
        {RPCResult::Type::ARR, "roots", "Roots from highest populated row to lowest", {
            {RPCResult::Type::STR_HEX, "", "Accumulator hash in serialization order"},
        }},
    }};
}

RPCResult ProofResult()
{
    return RPCResult{RPCResult::Type::OBJ, "proof", "Canonical batched proof", {
        {RPCResult::Type::ARR, "targets", "Fixed 63-row target positions", {
            {RPCResult::Type::NUM, "", "Target position"},
        }},
        {RPCResult::Type::ARR, "hashes", "Sibling hashes in proof order", {
            {RPCResult::Type::STR_HEX, "", "Accumulator hash in serialization order"},
        }},
    }};
}

RPCResult LeafResult(std::string key, std::string description, bool optional = false)
{
    return RPCResult{RPCResult::Type::OBJ, std::move(key), optional, std::move(description), {
        {RPCResult::Type::STR_HEX, "blockhash", "Creating block hash in display order"},
        {RPCResult::Type::STR_HEX, "txid", "Creating transaction id"},
        {RPCResult::Type::NUM, "vout", "Creating output index"},
        {RPCResult::Type::NUM, "height", "Creating block height"},
        {RPCResult::Type::BOOL, "coinbase", "Whether the creating transaction is coinbase"},
        {RPCResult::Type::NUM, "header_code", "Committed height/coinbase code"},
        {RPCResult::Type::NUM, "amount", "Amount in satoshis"},
        {RPCResult::Type::STR_HEX, "script_pub_key", "Full committed script pubkey"},
        {RPCResult::Type::STR_HEX, "leaf_hash", "Tagged leaf hash in serialization order"},
    }};
}

RPCMethod getutreexoinfo()
{
    return RPCMethod{
        "getutreexoinfo",
        "Return experimental Utreexo index and proof-serving status.\n",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "Utreexo index status", {
            {RPCResult::Type::STR, "mode", "Configured Utreexo mode"},
            {RPCResult::Type::BOOL, "synced", "Whether the index is caught up"},
            {RPCResult::Type::NUM, "best_block_height", "Highest indexed height"},
            {RPCResult::Type::STR_HEX, "best_block_hash", /*optional=*/true, "Highest indexed block"},
            StateResult("state", "Current Stump", /*optional=*/true),
            {RPCResult::Type::NUM, "proof_retention", "Minimum retained block proof count"},
            {RPCResult::Type::OBJ, "forest", "Disk-backed Forest storage status", {
                {RPCResult::Type::NUM, "nodes", "Persisted Forest node records"},
                {RPCResult::Type::NUM, "live_leaves", "Current live leaf lookup records"},
                {RPCResult::Type::NUM, "cached_nodes", "Forest nodes currently held in memory"},
                {RPCResult::Type::NUM, "cache_capacity", "Maximum in-memory Forest node count"},
                {RPCResult::Type::NUM, "retained_undo", "Retained per-block Forest undo records"},
            }},
            {RPCResult::Type::BOOL, "checkpoint_required", "Whether this network has a pinned compatibility checkpoint"},
            {RPCResult::Type::BOOL, "checkpoint_verified", "Whether the indexed state passed the compatibility checkpoint"},
            {RPCResult::Type::OBJ, "checkpoint", /*optional=*/true, "Pinned compatibility checkpoint", {
                {RPCResult::Type::NUM, "height", "Checkpoint height"},
                {RPCResult::Type::STR_HEX, "blockhash", "Checkpoint block hash"},
                StateResult("state", "Expected checkpoint Stump"),
            }},
            {RPCResult::Type::BOOL, "serving", "Whether proof RPCs are ready"},
        }},
        RPCExamples{HelpExampleCli("getutreexoinfo", "")},
        [](const RPCMethod&, const JSONRPCRequest&) -> UniValue {
            UtreexoIndex& index{EnsureUtreexoIndex()};
            const bool synced{index.BlockUntilSyncedToCurrentChain()};
            const IndexSummary summary{index.GetSummary()};
            const std::optional<UtreexoState> state{index.GetCurrentState()};
            const std::optional<uint256> block_hash{index.GetCurrentBlockHash()};
            const auto& checkpoint{index.GetCheckpoint()};
            const bool checkpoint_verified{index.IsCheckpointVerified()};
            const UtreexoStorageInfo storage{index.GetStorageInfo()};

            UniValue result(UniValue::VOBJ);
            result.pushKV("mode", index.IsBridge() ? "bridge" : "roots");
            result.pushKV("synced", synced);
            result.pushKV("best_block_height", summary.best_block_height);
            if (block_hash) result.pushKV("best_block_hash", block_hash->GetHex());
            if (state) result.pushKV("state", StateToJSON(*state));
            result.pushKV("proof_retention", UTREEXO_PROOF_RETENTION);
            UniValue forest(UniValue::VOBJ);
            forest.pushKV("nodes", storage.nodes);
            forest.pushKV("live_leaves", storage.live_leaves);
            forest.pushKV("cached_nodes", storage.cached_nodes);
            forest.pushKV("cache_capacity", storage.cache_capacity);
            forest.pushKV("retained_undo", storage.retained_undo);
            result.pushKV("forest", std::move(forest));
            result.pushKV("checkpoint_required", checkpoint.has_value());
            result.pushKV("checkpoint_verified", checkpoint_verified);
            if (checkpoint) {
                UniValue checkpoint_json(UniValue::VOBJ);
                checkpoint_json.pushKV("height", checkpoint->height);
                checkpoint_json.pushKV("blockhash", checkpoint->block_hash.GetHex());
                checkpoint_json.pushKV("state", StateToJSON(UtreexoState{
                    .num_leaves = checkpoint->stump.num_leaves,
                    .roots = checkpoint->stump.roots,
                }));
                result.pushKV("checkpoint", std::move(checkpoint_json));
            }
            result.pushKV("serving", index.CanServeProofs() && synced);
            return result;
        },
    };
}

RPCMethod getutreexoroots()
{
    return RPCMethod{
        "getutreexoroots",
        "Return the Utreexo Stump committed after an active-chain block.\n",
        {
            {"blockhash_or_height", RPCArg::Type::STR, RPCArg::Optional::OMITTED,
             "Block hash or height; defaults to the active tip.",
             RPCArgOptions{.skip_type_check = true}},
        },
        RPCResult{RPCResult::Type::OBJ, "", "Block and Utreexo state", {
            {RPCResult::Type::STR_HEX, "blockhash", "Indexed block hash"},
            {RPCResult::Type::NUM, "height", "Indexed block height"},
            StateResult("state", "Stump after the block"),
        }},
        RPCExamples{HelpExampleCli("getutreexoroots", "")},
        [](const RPCMethod&, const JSONRPCRequest& request) -> UniValue {
            UtreexoIndex& index{EnsureUtreexoIndex()};
            const node::NodeContext& node{EnsureAnyNodeContext(request.context)};
            const CBlockIndex& block{ParseActiveBlock(request.params[0], node)};
            const std::optional<UtreexoState> state{index.LookUpState(block)};
            if (!state) throw JSONRPCError(RPC_MISC_ERROR, "Utreexo state is not indexed yet");

            UniValue result(UniValue::VOBJ);
            result.pushKV("blockhash", block.GetBlockHash().GetHex());
            result.pushKV("height", block.nHeight);
            result.pushKV("state", StateToJSON(*state));
            return result;
        },
    };
}

RPCMethod getutreexoproof()
{
    return RPCMethod{
        "getutreexoproof",
        "Return the retained complete Utreexo deletion proof for an active-chain block.\n",
        {
            {"blockhash_or_height", RPCArg::Type::STR, RPCArg::Optional::NO,
             "Block hash or height.", RPCArgOptions{.skip_type_check = true}},
        },
        RPCResult{RPCResult::Type::OBJ, "", "Block proof and full committed leaf data", {
            {RPCResult::Type::STR_HEX, "blockhash", "Proven block hash"},
            {RPCResult::Type::NUM, "height", "Proven block height"},
            StateResult("parent_state", "Stump before the block"),
            StateResult("state", "Stump after the block"),
            ProofResult(),
            {RPCResult::Type::ARR, "leaf_data", "Full committed deletion leaves", {
                LeafResult("", "Deletion leaf"),
            }},
        }},
        RPCExamples{HelpExampleCli("getutreexoproof", "100")},
        [](const RPCMethod&, const JSONRPCRequest& request) -> UniValue {
            UtreexoIndex& index{EnsureSyncedBridge()};
            const node::NodeContext& node{EnsureAnyNodeContext(request.context)};
            const CBlockIndex& block{ParseActiveBlock(request.params[0], node)};
            const std::optional<UtreexoBlockProof> block_proof{index.LookUpProof(block)};
            if (!block_proof) {
                throw JSONRPCError(RPC_MISC_ERROR, "Utreexo proof is unavailable or outside retention");
            }

            UniValue leaves(UniValue::VARR);
            for (const auto& leaf : block_proof->leaf_data) leaves.push_back(LeafToJSON(leaf));
            UniValue result(UniValue::VOBJ);
            result.pushKV("blockhash", block_proof->block_hash.GetHex());
            result.pushKV("height", block_proof->height);
            result.pushKV("parent_state", StateToJSON(block_proof->parent_state));
            result.pushKV("state", StateToJSON(block_proof->state));
            result.pushKV("proof", ProofToJSON(block_proof->proof));
            result.pushKV("leaf_data", std::move(leaves));
            return result;
        },
    };
}

RPCMethod getutreexotxproof()
{
    return RPCMethod{
        "getutreexotxproof",
        "Generate a Utreexo proof for the confirmed inputs of a raw transaction.\n"
        "Unconfirmed inputs are marked explicitly and omitted from the accumulator proof.\n",
        {
            {"rawtransaction", RPCArg::Type::STR_HEX, RPCArg::Optional::NO,
             "Serialized transaction."},
        },
        RPCResult{RPCResult::Type::OBJ, "", "Current proof and per-input leaf data", {
            {RPCResult::Type::STR_HEX, "blockhash", "Stump block hash"},
            StateResult("state", "Current Stump"),
            ProofResult(),
            {RPCResult::Type::ARR, "inputs", "Input classification and authenticated leaves", {
                {RPCResult::Type::OBJ, "", "Transaction input", {
                    {RPCResult::Type::NUM, "input_index", "Input index"},
                    {RPCResult::Type::BOOL, "confirmed", "Whether this input is proven in the Stump"},
                    LeafResult("leaf", "Full committed leaf", /*optional=*/true),
                }},
            }},
        }},
        RPCExamples{HelpExampleCli("getutreexotxproof", "\"rawtx\"")},
        [](const RPCMethod&, const JSONRPCRequest& request) -> UniValue {
            UtreexoIndex& index{EnsureSyncedBridge()};
            CMutableTransaction mutable_tx;
            if (!DecodeHexTx(mutable_tx, request.params[0].get_str())) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
            }
            const auto tx_proof{index.ProveTransaction(CTransaction{mutable_tx})};
            if (!tx_proof) throw JSONRPCError(RPC_MISC_ERROR, tx_proof.error());

            UniValue inputs(UniValue::VARR);
            for (size_t i{0}; i < tx_proof->inputs.size(); ++i) {
                UniValue input(UniValue::VOBJ);
                input.pushKV("input_index", i);
                input.pushKV("confirmed", tx_proof->inputs[i].has_value());
                if (tx_proof->inputs[i]) input.pushKV("leaf", LeafToJSON(*tx_proof->inputs[i]));
                inputs.push_back(std::move(input));
            }
            UniValue result(UniValue::VOBJ);
            result.pushKV("blockhash", tx_proof->block_hash.GetHex());
            result.pushKV("state", StateToJSON(tx_proof->state));
            result.pushKV("proof", ProofToJSON(tx_proof->proof));
            result.pushKV("inputs", std::move(inputs));
            return result;
        },
    };
}

RPCMethod verifyutreexoproof()
{
    return RPCMethod{
        "verifyutreexoproof",
        "Verify and optionally update a Utreexo Stump using raw accumulator hashes.\n"
        "Hash strings use accumulator serialization order, not reversed block-hash display order.\n",
        {
            {"num_leaves", RPCArg::Type::NUM, RPCArg::Optional::NO, "Parent leaf count."},
            {"roots", RPCArg::Type::ARR, RPCArg::Optional::NO, "Parent roots.",
             {{"root", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Root hash."}}},
            {"leaf_hashes", RPCArg::Type::ARR, RPCArg::Optional::NO, "Deletion leaf hashes.",
             {{"leaf_hash", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Leaf hash."}}},
            {"targets", RPCArg::Type::ARR, RPCArg::Optional::NO, "Proof targets.",
             {{"target", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Target position."}}},
            {"proof_hashes", RPCArg::Type::ARR, RPCArg::Optional::NO, "Proof sibling hashes.",
             {{"proof_hash", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Proof hash."}}},
            {"additions", RPCArg::Type::ARR, RPCArg::Default{UniValue::VARR}, "Addition leaf hashes.",
             {{"addition", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Addition hash."}}},
        },
        RPCResult{RPCResult::Type::OBJ, "", "Verification result and updated state", {
            {RPCResult::Type::BOOL, "valid", "Whether verification and update succeeded"},
            StateResult("state", "Updated Stump", /*optional=*/true),
            {RPCResult::Type::STR, "error", /*optional=*/true, "Verification error"},
        }},
        RPCExamples{HelpExampleCli("verifyutreexoproof", "0 '[]' '[]' '[]' '[]'")},
        [](const RPCMethod&, const JSONRPCRequest& request) -> UniValue {
            const kernel::utreexo::Stump stump{
                .num_leaves = request.params[0].getInt<uint64_t>(),
                .roots = ParseHashArray(request.params[1], "root",
                                       kernel::utreexo::MAX_STUMP_ROOTS),
            };
            const std::vector<kernel::utreexo::Hash> deletions{
                ParseHashArray(request.params[2], "leaf_hash",
                               kernel::utreexo::MAX_PROOF_TARGETS)};
            const kernel::utreexo::Proof proof{
                .targets = ParseTargetArray(request.params[3]),
                .hashes = ParseHashArray(request.params[4], "proof_hash",
                                         kernel::utreexo::MAX_PROOF_HASHES),
            };
            const std::vector<kernel::utreexo::Hash> additions{
                request.params[5].isNull() ? std::vector<kernel::utreexo::Hash>{} :
                                             ParseHashArray(request.params[5], "addition",
                                                            kernel::utreexo::MAX_PROOF_HASHES)};
            const auto updated{stump.Update(deletions, additions, proof)};

            UniValue result(UniValue::VOBJ);
            result.pushKV("valid", updated.has_value());
            if (updated) {
                result.pushKV("state", StateToJSON(UtreexoState{
                    .num_leaves = updated->num_leaves,
                    .roots = updated->roots,
                }));
            } else {
                result.pushKV("error", std::string{kernel::utreexo::ErrorString(updated.error())});
            }
            return result;
        },
    };
}

} // namespace

void RegisterUtreexoRPCCommands(CRPCTable& table)
{
    static const CRPCCommand commands[]{
        {"utreexo", &getutreexoinfo},
        {"utreexo", &getutreexoroots},
        {"utreexo", &getutreexoproof},
        {"utreexo", &getutreexotxproof},
        {"utreexo", &verifyutreexoproof},
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}
