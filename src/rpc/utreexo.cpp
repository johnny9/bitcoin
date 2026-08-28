// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <rpc/register.h>

#include <arith_uint256.h>
#include <chain.h>
#include <clientversion.h>
#include <common/args.h>
#include <core_io.h>
#include <index/utreexoindex.h>
#include <kernel/utreexo/assume.h>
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
#include <util/chaintype.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/strencodings.h>
#include <validation.h>

#include <algorithm>
#include <cstdio>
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
        throw JSONRPCError(RPC_MISC_ERROR, "Utreexo proof RPC requires -utreexo=bridge or archive");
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

struct AssumeStateSnapshot {
    ChainType network;
    uint256 genesis_hash;
    uint256 tip_hash;
    int tip_height;
    uint256 block_hash;
    int block_height;
    uint256 chainwork;
};

AssumeStateSnapshot ParseAssumeStateSnapshot(
    const UniValue& value, const node::NodeContext& node, const UtreexoIndex& index)
{
    ChainstateManager& chainman{EnsureChainman(node)};
    LOCK(cs_main);
    const CChain& chain{chainman.ActiveChain()};
    const CBlockIndex* tip{chain.Tip()};
    if (!tip) throw JSONRPCError(RPC_MISC_ERROR, "Active chain has no tip");

    const CBlockIndex* block{nullptr};
    if (value.isNull()) {
        int height{std::max(0, tip->nHeight - 6)};
        if (const auto& checkpoint{index.GetCheckpoint()}) {
            height = std::max(height, checkpoint->height);
        }
        if (height > tip->nHeight) {
            throw JSONRPCError(RPC_MISC_ERROR,
                               "Utreexo compatibility checkpoint has not been reached");
        }
        block = chain[height];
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
    assert(block);
    assert(chain.Genesis());
    return AssumeStateSnapshot{
        .network = chainman.GetParams().GetChainType(),
        .genesis_hash = chain.Genesis()->GetBlockHash(),
        .tip_hash = tip->GetBlockHash(),
        .tip_height = tip->nHeight,
        .block_hash = block->GetBlockHash(),
        .block_height = block->nHeight,
        .chainwork = ArithToUint256(block->nChainWork),
    };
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

double AverageMillis(uint64_t total_us, uint64_t calls)
{
    return calls == 0 ? 0 : static_cast<double>(total_us) / calls / 1'000;
}

UniValue StateToJSON(const UtreexoState& state)
{
    UniValue result(UniValue::VOBJ);
    result.pushKV("num_leaves", state.num_leaves);
    result.pushKV("roots", HashesToJSON(state.roots));
    const auto digest{kernel::utreexo::Stump{
        .num_leaves = state.num_leaves,
        .roots = state.roots,
    }.StateDigest()};
    if (digest) result.pushKV("digest", HexStr(*digest));
    return result;
}

UniValue CreateAssumeStateManifest(const JSONRPCRequest& request, const UniValue& block_value)
{
    UtreexoIndex& index{EnsureSyncedBridge()};
    const node::NodeContext& node{EnsureAnyNodeContext(request.context)};
    const AssumeStateSnapshot snapshot{ParseAssumeStateSnapshot(block_value, node, index)};

    const std::optional<uint256> indexed_tip{index.GetCurrentBlockHash()};
    const std::optional<UtreexoProofRange> proof_range{index.GetProofRange()};
    if (!indexed_tip || *indexed_tip != snapshot.tip_hash ||
        (proof_range && proof_range->last_height != snapshot.tip_height)) {
        throw JSONRPCError(RPC_MISC_ERROR,
                           "Utreexo index changed or is not synchronized; retry the export");
    }
    if ((!proof_range && snapshot.block_height != snapshot.tip_height) ||
        (proof_range && snapshot.block_height + 1 < proof_range->first_height)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           "Selected state is older than the guaranteed proof-retention window");
    }

    const CBlockIndex* block_index{nullptr};
    {
        ChainstateManager& chainman{EnsureChainman(node)};
        LOCK(cs_main);
        const CChain& chain{chainman.ActiveChain()};
        if (!chain.Tip() || chain.Tip()->GetBlockHash() != snapshot.tip_hash ||
            snapshot.block_height > chain.Height() ||
            chain[snapshot.block_height]->GetBlockHash() != snapshot.block_hash) {
            throw JSONRPCError(RPC_MISC_ERROR, "Active chain changed; retry the export");
        }
        block_index = chain[snapshot.block_height];
    }
    assert(block_index);
    const std::optional<UtreexoState> state{index.LookUpState(*block_index)};
    if (!state) throw JSONRPCError(RPC_MISC_ERROR, "Selected Utreexo state is unavailable");

    // The index lookup is intentionally performed without cs_main. Recheck the
    // chain afterwards so the manifest has a clear active-chain linearization
    // point and can never identify an already-orphaned state as active.
    {
        ChainstateManager& chainman{EnsureChainman(node)};
        LOCK(cs_main);
        const CChain& chain{chainman.ActiveChain()};
        if (!chain.Tip() || chain.Tip()->GetBlockHash() != snapshot.tip_hash ||
            snapshot.block_height > chain.Height() ||
            chain[snapshot.block_height]->GetBlockHash() != snapshot.block_hash) {
            throw JSONRPCError(RPC_MISC_ERROR, "Active chain changed; retry the export");
        }
    }

    const kernel::utreexo::AssumeState assume_state{
        .network = snapshot.network,
        .genesis_block_hash = snapshot.genesis_hash,
        .profile = std::string{kernel::utreexo::COMPATIBILITY_PROFILE},
        .height = snapshot.block_height,
        .block_hash = snapshot.block_hash,
        .chainwork = snapshot.chainwork,
        .stump = kernel::utreexo::Stump{
            .num_leaves = state->num_leaves,
            .roots = state->roots,
        },
    };
    const auto state_id{assume_state.StateId()};
    if (!state_id) {
        throw JSONRPCError(RPC_MISC_ERROR,
                           std::string{kernel::utreexo::AssumeStateErrorString(state_id.error())});
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("format", kernel::utreexo::ASSUME_STATE_FORMAT);
    result.pushKV("version", kernel::utreexo::ASSUME_STATE_VERSION);
    result.pushKV("network", ChainTypeToString(snapshot.network));
    result.pushKV("genesis_blockhash", snapshot.genesis_hash.GetHex());
    result.pushKV("compatibility_profile", kernel::utreexo::COMPATIBILITY_PROFILE);
    result.pushKV("height", snapshot.block_height);
    result.pushKV("blockhash", snapshot.block_hash.GetHex());
    result.pushKV("chainwork", snapshot.chainwork.GetHex());
    result.pushKV("state", StateToJSON(*state));
    result.pushKV("state_id", HexStr(*state_id));

    UniValue proofs(UniValue::VOBJ);
    proofs.pushKV("mode", index.IsArchive() ? "archive" : "bridge");
    proofs.pushKV("retention", index.IsArchive() ? 0 : UTREEXO_PROOF_RETENTION);
    if (proof_range) {
        proofs.pushKV("first_height", proof_range->first_height);
        proofs.pushKV("last_height", proof_range->last_height);
    }
    result.pushKV("proofs", std::move(proofs));

    UniValue producer(UniValue::VOBJ);
    producer.pushKV("name", CLIENT_NAME);
    producer.pushKV("version", FormatFullVersion());
    result.pushKV("producer", std::move(producer));
    result.pushKV("assumed", true);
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
        {RPCResult::Type::STR_HEX, "digest", "Tagged digest of the canonical serialized state"},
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

RPCResult AssumeStateResult()
{
    return RPCResult{RPCResult::Type::OBJ, "", "Canonical AssumeUtreexo manifest", {
        {RPCResult::Type::STR, "format", "Manifest format name"},
        {RPCResult::Type::NUM, "version", "Manifest format version"},
        {RPCResult::Type::STR, "network", "Bitcoin network name"},
        {RPCResult::Type::STR_HEX, "genesis_blockhash", "Selected network genesis block"},
        {RPCResult::Type::STR, "compatibility_profile", "Leaf and proof compatibility profile"},
        {RPCResult::Type::NUM, "height", "Assumed active-chain block height"},
        {RPCResult::Type::STR_HEX, "blockhash", "Assumed active-chain block hash"},
        {RPCResult::Type::STR_HEX, "chainwork", "Cumulative proof of work through the assumed block"},
        StateResult("state", "Utreexo Stump after the assumed block"),
        {RPCResult::Type::STR_HEX, "state_id", "Tagged digest of all trust-critical manifest fields"},
        {RPCResult::Type::OBJ, "proofs", "Proof history available from this producer", {
            {RPCResult::Type::STR, "mode", "Bridge or archive"},
            {RPCResult::Type::NUM, "retention", "Guaranteed bridge proof retention, or zero for archive"},
            {RPCResult::Type::NUM, "first_height", /*optional=*/true, "First currently available proof"},
            {RPCResult::Type::NUM, "last_height", /*optional=*/true, "Last currently available proof"},
        }},
        {RPCResult::Type::OBJ, "producer", "Informational producer build metadata", {
            {RPCResult::Type::STR, "name", "Producer implementation"},
            {RPCResult::Type::STR, "version", "Producer build version"},
        }},
        {RPCResult::Type::BOOL, "assumed", "Always true; the consumer must explicitly trust state_id"},
    }};
}

RPCMethod getutreexoassumestate()
{
    return RPCMethod{
        "getutreexoassumestate",
        "Return a canonical AssumeUtreexo Stump manifest for a compact proof-consuming node.\n"
        "The default snapshot is the active tip minus six blocks. The state_id must be obtained\n"
        "from a trusted source; it is a corruption and identity check, not a trust mechanism.\n",
        {
            {"blockhash_or_height", RPCArg::Type::STR, RPCArg::Optional::OMITTED,
             "Active-chain block hash or height; defaults to tip minus six.",
             RPCArgOptions{.skip_type_check = true}},
        },
        AssumeStateResult(),
        RPCExamples{HelpExampleCli("getutreexoassumestate", "")},
        [](const RPCMethod&, const JSONRPCRequest& request) -> UniValue {
            return CreateAssumeStateManifest(request, request.params[0]);
        },
    };
}

RPCMethod dumputreexoassumestate()
{
    return RPCMethod{
        "dumputreexoassumestate",
        "Atomically write a canonical AssumeUtreexo manifest as JSON.\n"
        "Relative paths are resolved inside the network data directory and existing files are\n"
        "never overwritten.\n",
        {
            {"path", RPCArg::Type::STR, RPCArg::Optional::NO, "Output file path."},
            {"blockhash_or_height", RPCArg::Type::STR, RPCArg::Optional::OMITTED,
             "Active-chain block hash or height; defaults to tip minus six.",
             RPCArgOptions{.skip_type_check = true}},
        },
        RPCResult{RPCResult::Type::OBJ, "", "Export result", {
            {RPCResult::Type::STR, "path", "Written manifest path"},
            {RPCResult::Type::STR_HEX, "state_id", "Exported trusted-state identifier"},
        }},
        RPCExamples{HelpExampleCli("dumputreexoassumestate", "utreexo-state.json")},
        [](const RPCMethod&, const JSONRPCRequest& request) -> UniValue {
            UniValue manifest{CreateAssumeStateManifest(request, request.params[1])};
            const ArgsManager& args{EnsureAnyArgsman(request.context)};
            const fs::path path{fsbridge::AbsPathJoin(
                args.GetDataDirNet(), fs::u8path(request.params[0].get_str()))};
            const fs::path temporary{path + ".incomplete"};
            if (fs::exists(path) || fs::exists(temporary)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "Output or incomplete file already exists: " + path.utf8string());
            }

            const std::string contents{manifest.write(2) + "\n"};
            FILE* file{fsbridge::fopen(temporary, "wb")};
            if (!file) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "Could not open output file: " + temporary.utf8string());
            }
            const bool written{std::fwrite(contents.data(), 1, contents.size(), file) == contents.size()};
            const bool committed{written && FileCommit(file)};
            const bool closed{std::fclose(file) == 0};
            if (!committed || !closed) {
                std::error_code error;
                fs::remove(temporary, error);
                throw JSONRPCError(RPC_MISC_ERROR, "Could not write AssumeUtreexo manifest");
            }
            if (!RenameOver(temporary, path)) {
                throw JSONRPCError(RPC_MISC_ERROR,
                                   "Could not publish AssumeUtreexo manifest: " + path.utf8string());
            }

            UniValue result(UniValue::VOBJ);
            result.pushKV("path", path.utf8string());
            result.pushKV("state_id", manifest["state_id"].get_str());
            return result;
        },
    };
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
            {RPCResult::Type::NUM, "proof_retention", "Minimum retained block proof count (0 means the complete archive)"},
            {RPCResult::Type::BOOL, "archive", "Whether every indexed block proof is retained"},
            {RPCResult::Type::OBJ, "proof_service", "Cumulative P2P proof service metrics", {
                {RPCResult::Type::NUM, "requests", "Valid proof requests received"},
                {RPCResult::Type::NUM, "served", "Proof responses sent"},
                {RPCResult::Type::NUM, "unavailable", "Requests unavailable or too large"},
                {RPCResult::Type::NUM, "rate_limited", "Requests rejected by the per-peer limiter"},
                {RPCResult::Type::NUM, "bytes_served", "Serialized proof payload bytes sent"},
                {RPCResult::Type::NUM, "average_ms", "Average successful proof lookup and response construction latency"},
                {RPCResult::Type::NUM, "max_ms", "Maximum successful proof lookup and response construction latency"},
            }},
            {RPCResult::Type::OBJ, "forest", "Disk-backed Forest storage status", {
                {RPCResult::Type::BOOL, "recording",
                    "Whether topology is being recorded with interior hashing deferred until the checkpoint"},
                {RPCResult::Type::NUM, "nodes", "Persisted Forest node records"},
                {RPCResult::Type::NUM, "live_leaves", "Current live leaf lookup records"},
                {RPCResult::Type::NUM, "cached_nodes", "Forest nodes currently held in memory"},
                {RPCResult::Type::NUM, "cache_capacity", "Maximum in-memory Forest node count"},
                {RPCResult::Type::NUM, "cached_leaves", "Leaf-position lookups currently held in memory"},
                {RPCResult::Type::NUM, "leaf_cache_capacity", "Maximum in-memory leaf-position lookup count"},
                {RPCResult::Type::NUM, "retained_undo", "Retained per-block Forest undo records"},
                {RPCResult::Type::NUM, "archive_bytes", "Allocated proof archive bytes"},
                {RPCResult::Type::NUM, "archived_proofs", "Sequential active-chain proofs archived"},
                {RPCResult::Type::OBJ, "cache", "Cumulative node-cache counters", {
                    {RPCResult::Type::NUM, "hits", "Node lookups served from the LRU cache"},
                    {RPCResult::Type::NUM, "misses", "Node lookups requiring a database lookup"},
                    {RPCResult::Type::NUM, "evictions", "Nodes evicted from the bounded LRU cache"},
                    {RPCResult::Type::NUM, "hit_rate", "Fraction of cache lookups served from memory"},
                    {RPCResult::Type::NUM, "leaf_hits", "Leaf-position lookups served from the leaf cache"},
                    {RPCResult::Type::NUM, "leaf_misses", "Leaf-position lookups missing the leaf cache"},
                    {RPCResult::Type::NUM, "leaf_evictions", "Leaf-position entries evicted from the bounded cache"},
                    {RPCResult::Type::NUM, "leaf_hit_rate", "Fraction of leaf-cache lookups served from memory"},
                    {RPCResult::Type::NUM, "overlay_node_hits", "Node lookups served from dirty write-back state"},
                    {RPCResult::Type::NUM, "overlay_leaf_hits", "Leaf lookups served from dirty write-back state"},
                }},
                {RPCResult::Type::OBJ, "io", "Cumulative logical Forest database I/O", {
                    {RPCResult::Type::NUM, "node_reads", "Node records read from the database"},
                    {RPCResult::Type::NUM, "leaf_reads", "Leaf-position database lookups"},
                    {RPCResult::Type::NUM, "node_writes", "Node records written or erased"},
                    {RPCResult::Type::NUM, "leaf_writes", "Leaf-position records written or erased"},
                    {RPCResult::Type::NUM, "node_write_requests", "Logical per-block node updates before coalescing"},
                    {RPCResult::Type::NUM, "leaf_write_requests", "Logical per-block leaf updates before coalescing"},
                    {RPCResult::Type::NUM, "node_writes_coalesced", "Node writes eliminated across blocks"},
                    {RPCResult::Type::NUM, "leaf_writes_coalesced", "Leaf writes eliminated across blocks"},
                    {RPCResult::Type::NUM, "leaf_create_spend_elisions", "Leaf mappings created and spent without reaching disk"},
                    {RPCResult::Type::NUM, "write_batches", "Atomic Forest database batches"},
                    {RPCResult::Type::NUM, "sync_batches", "Forest durability-barrier batches"},
                    {RPCResult::Type::NUM, "write_stalls", "Forest batches taking at least 100 milliseconds"},
                }},
                {RPCResult::Type::OBJ, "overlay", "Bounded write-back state and durability progress", {
                    {RPCResult::Type::NUM, "bytes", "Conservatively estimated current overlay bytes"},
                    {RPCResult::Type::NUM, "peak_bytes", "Maximum estimated overlay bytes"},
                    {RPCResult::Type::NUM, "budget_bytes", "Configured overlay allocation including flush serialization headroom"},
                    {RPCResult::Type::NUM, "nodes", "Coalesced pending node records"},
                    {RPCResult::Type::NUM, "leaves", "Coalesced pending leaf mappings"},
                    {RPCResult::Type::NUM, "undos", "Pending per-block undo records"},
                    {RPCResult::Type::NUM, "erased_undos", "Pending durable undo removals"},
                    {RPCResult::Type::NUM, "flushes", "Flushes containing overlay state"},
                    {RPCResult::Type::NUM, "budget_flushes", "Flushes triggered by the write-back budget"},
                    {RPCResult::Type::NUM, "durability_flushes", "Overlay flushes triggered by a durability barrier"},
                    {RPCResult::Type::NUM, "record_flushes", "Overlay flushes triggered by record-mode transitions"},
                    {RPCResult::Type::NUM, "durability_barriers", "Synchronous durability barriers, including empty barriers"},
                    {RPCResult::Type::NUM, "blocks_flushed", "Per-block undo records included in overlay flushes"},
                    {RPCResult::Type::NUM, "logical_height", "Current in-memory Forest height"},
                    {RPCResult::Type::NUM, "flushed_height", "Latest height submitted to LevelDB"},
                    {RPCResult::Type::NUM, "durable_height", "Latest height covered by a synchronous Forest barrier"},
                    {RPCResult::Type::NUM, "max_durable_gap", "Maximum observed logical-minus-durable height gap"},
                }},
                {RPCResult::Type::OBJ, "latency_ms", "Cumulative Forest operation latency", {
                    {RPCResult::Type::NUM, "apply_calls", "Successful complete block Forest updates"},
                    {RPCResult::Type::NUM, "apply_average", "Average complete block Forest update"},
                    {RPCResult::Type::NUM, "apply_max", "Maximum complete block Forest update"},
                    {RPCResult::Type::NUM, "modify_average", "Average in-memory Forest mutation"},
                    {RPCResult::Type::NUM, "modify_max", "Maximum in-memory Forest mutation"},
                    {RPCResult::Type::NUM, "proof_calls", "Proof construction attempts"},
                    {RPCResult::Type::NUM, "proof_failures", "Failed proof construction attempts"},
                    {RPCResult::Type::NUM, "proof_average", "Average proof construction"},
                    {RPCResult::Type::NUM, "proof_p50", "Approximate median proof construction"},
                    {RPCResult::Type::NUM, "proof_p95", "Approximate 95th percentile proof construction"},
                    {RPCResult::Type::NUM, "proof_max", "Maximum proof construction"},
                    {RPCResult::Type::NUM, "record_calls", "Successful deferred-hashing block updates"},
                    {RPCResult::Type::NUM, "record_average", "Average deferred-hashing block update"},
                    {RPCResult::Type::NUM, "record_max", "Maximum deferred-hashing block update"},
                    {RPCResult::Type::NUM, "hash_all_calls", "Completed full interior-hash passes"},
                    {RPCResult::Type::NUM, "hash_all_nodes", "Nodes scanned by completed full interior-hash passes"},
                    {RPCResult::Type::NUM, "hash_all_average", "Average completed full interior-hash pass"},
                    {RPCResult::Type::NUM, "hash_all_max", "Maximum completed full interior-hash pass"},
                    {RPCResult::Type::NUM, "db_write_average", "Average atomic Forest database batch"},
                    {RPCResult::Type::NUM, "db_write_p50", "Approximate median atomic Forest database batch"},
                    {RPCResult::Type::NUM, "db_write_p95", "Approximate 95th percentile atomic Forest database batch"},
                    {RPCResult::Type::NUM, "db_write_max", "Maximum atomic Forest database batch"},
                }},
                {RPCResult::Type::OBJ, "database", "Forest LevelDB resource and compaction status", {
                    {RPCResult::Type::NUM, "disk_bytes", "Current Forest database files on disk"},
                    {RPCResult::Type::NUM, "memory_bytes", "Estimated LevelDB dynamic memory usage"},
                    {RPCResult::Type::NUM, "table_files", "Current LevelDB table-file count"},
                    {RPCResult::Type::NUM, "table_bytes", "Approximate bytes in LevelDB tables"},
                    {RPCResult::Type::NUM, "compaction_seconds", "Cumulative LevelDB compaction time"},
                    {RPCResult::Type::NUM, "compaction_read_bytes", "Approximate cumulative compaction bytes read"},
                    {RPCResult::Type::NUM, "compaction_write_bytes", "Approximate cumulative compaction bytes written"},
                }},
            }},
            {RPCResult::Type::OBJ, "performance", "Index work measured since this process initialized it", {
                {RPCResult::Type::NUM, "uptime_seconds", "Measurement interval"},
                {RPCResult::Type::NUM, "target_height", "Current validated-chain target height"},
                {RPCResult::Type::NUM, "blocks_processed", "Blocks appended during this process"},
                {RPCResult::Type::NUM, "additions_processed", "Accumulator additions processed"},
                {RPCResult::Type::NUM, "deletions_processed", "Accumulator deletions processed"},
                {RPCResult::Type::NUM, "blocks_per_second", "Recent or lifetime block rate"},
                {RPCResult::Type::NUM, "additions_per_second", "Recent or lifetime addition rate"},
                {RPCResult::Type::NUM, "deletions_per_second", "Recent or lifetime deletion rate"},
                {RPCResult::Type::NUM, "eta_seconds", "Estimated time to the current target"},
                {RPCResult::Type::NUM, "db_growth_bytes_per_second", "Most recently measured Forest database growth"},
                {RPCResult::Type::NUM, "block_average_ms", "Average complete index block processing time"},
                {RPCResult::Type::NUM, "block_max_ms", "Maximum complete index block processing time"},
                {RPCResult::Type::NUM, "delta_average_ms", "Average block-delta derivation time"},
                {RPCResult::Type::NUM, "delta_max_ms", "Maximum block-delta derivation time"},
                {RPCResult::Type::NUM, "index_write_average_ms", "Average per-block index database write time"},
                {RPCResult::Type::NUM, "index_write_max_ms", "Maximum per-block index database write time"},
                {RPCResult::Type::NUM, "startup_rewound_blocks", "Forest blocks rewound during startup reconciliation"},
                {RPCResult::Type::NUM, "startup_replayed_blocks", "Forest blocks replayed during startup reconciliation"},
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
            const UtreexoPerformanceInfo performance{index.GetPerformanceInfo()};
            const UtreexoProofServiceInfo proof_service{index.GetProofServiceInfo()};
            const node::utreexo::ForestStoreStats& stats{storage.stats};

            UniValue result(UniValue::VOBJ);
            result.pushKV("mode", index.IsArchive() ? "archive" : (index.IsBridge() ? "bridge" : "roots"));
            result.pushKV("synced", synced);
            result.pushKV("best_block_height", summary.best_block_height);
            if (block_hash) result.pushKV("best_block_hash", block_hash->GetHex());
            if (state) result.pushKV("state", StateToJSON(*state));
            result.pushKV("proof_retention", index.IsArchive() ? 0 : UTREEXO_PROOF_RETENTION);
            result.pushKV("archive", index.IsArchive());
            UniValue proof_service_json(UniValue::VOBJ);
            proof_service_json.pushKV("requests", proof_service.requests);
            proof_service_json.pushKV("served", proof_service.served);
            proof_service_json.pushKV("unavailable", proof_service.unavailable);
            proof_service_json.pushKV("rate_limited", proof_service.rate_limited);
            proof_service_json.pushKV("bytes_served", proof_service.bytes_served);
            proof_service_json.pushKV("average_ms", proof_service.served == 0 ? 0 :
                static_cast<double>(proof_service.total_us) / proof_service.served / 1'000);
            proof_service_json.pushKV("max_ms", static_cast<double>(proof_service.max_us) / 1'000);
            result.pushKV("proof_service", std::move(proof_service_json));
            UniValue forest(UniValue::VOBJ);
            forest.pushKV("recording", storage.recording);
            forest.pushKV("nodes", storage.nodes);
            forest.pushKV("live_leaves", storage.live_leaves);
            forest.pushKV("cached_nodes", storage.cached_nodes);
            forest.pushKV("cache_capacity", storage.cache_capacity);
            forest.pushKV("cached_leaves", storage.cached_leaves);
            forest.pushKV("leaf_cache_capacity", storage.leaf_cache_capacity);
            forest.pushKV("retained_undo", storage.retained_undo);
            forest.pushKV("archive_bytes", storage.archive_bytes);
            forest.pushKV("archived_proofs", storage.archived_proofs);

            UniValue cache(UniValue::VOBJ);
            cache.pushKV("hits", stats.cache_hits);
            cache.pushKV("misses", stats.cache_misses);
            cache.pushKV("evictions", stats.cache_evictions);
            const uint64_t cache_lookups{stats.cache_hits + stats.cache_misses};
            cache.pushKV("hit_rate", cache_lookups == 0 ? 0 :
                static_cast<double>(stats.cache_hits) / cache_lookups);
            cache.pushKV("leaf_hits", stats.leaf_cache_hits);
            cache.pushKV("leaf_misses", stats.leaf_cache_misses);
            cache.pushKV("leaf_evictions", stats.leaf_cache_evictions);
            const uint64_t leaf_cache_lookups{stats.leaf_cache_hits + stats.leaf_cache_misses};
            cache.pushKV("leaf_hit_rate", leaf_cache_lookups == 0 ? 0 :
                static_cast<double>(stats.leaf_cache_hits) / leaf_cache_lookups);
            cache.pushKV("overlay_node_hits", stats.overlay_node_hits);
            cache.pushKV("overlay_leaf_hits", stats.overlay_leaf_hits);
            forest.pushKV("cache", std::move(cache));

            UniValue io(UniValue::VOBJ);
            io.pushKV("node_reads", stats.node_db_reads);
            io.pushKV("leaf_reads", stats.leaf_db_reads);
            io.pushKV("node_writes", stats.node_writes);
            io.pushKV("leaf_writes", stats.leaf_writes);
            io.pushKV("node_write_requests", stats.node_write_requests);
            io.pushKV("leaf_write_requests", stats.leaf_write_requests);
            io.pushKV("node_writes_coalesced", stats.node_writes_coalesced);
            io.pushKV("leaf_writes_coalesced", stats.leaf_writes_coalesced);
            io.pushKV("leaf_create_spend_elisions", stats.leaf_create_spend_elisions);
            io.pushKV("write_batches", stats.write_batches);
            io.pushKV("sync_batches", stats.sync_batches);
            io.pushKV("write_stalls", stats.write_stalls);
            forest.pushKV("io", std::move(io));

            UniValue overlay(UniValue::VOBJ);
            overlay.pushKV("bytes", stats.overlay_bytes);
            overlay.pushKV("peak_bytes", stats.overlay_peak_bytes);
            overlay.pushKV("budget_bytes", stats.overlay_budget_bytes);
            overlay.pushKV("nodes", stats.overlay_nodes);
            overlay.pushKV("leaves", stats.overlay_leaves);
            overlay.pushKV("undos", stats.overlay_undos);
            overlay.pushKV("erased_undos", stats.overlay_erased_undos);
            overlay.pushKV("flushes", stats.overlay_flushes);
            overlay.pushKV("budget_flushes", stats.overlay_budget_flushes);
            overlay.pushKV("durability_flushes", stats.overlay_durability_flushes);
            overlay.pushKV("record_flushes", stats.overlay_record_flushes);
            overlay.pushKV("durability_barriers", stats.durability_barriers);
            overlay.pushKV("blocks_flushed", stats.overlay_blocks_flushed);
            overlay.pushKV("logical_height", stats.logical_height);
            overlay.pushKV("flushed_height", stats.flushed_height);
            overlay.pushKV("durable_height", stats.durable_height);
            overlay.pushKV("max_durable_gap", stats.max_durable_gap);
            forest.pushKV("overlay", std::move(overlay));

            UniValue latency(UniValue::VOBJ);
            latency.pushKV("apply_calls", stats.apply_calls);
            latency.pushKV("apply_average", AverageMillis(stats.apply_total_us, stats.apply_calls));
            latency.pushKV("apply_max", static_cast<double>(stats.apply_max_us) / 1'000);
            latency.pushKV("modify_average", AverageMillis(stats.modify_total_us, stats.modify_calls));
            latency.pushKV("modify_max", static_cast<double>(stats.modify_max_us) / 1'000);
            latency.pushKV("proof_calls", stats.proof_calls);
            latency.pushKV("proof_failures", stats.proof_failures);
            latency.pushKV("proof_average", AverageMillis(stats.proof_total_us, stats.proof_calls));
            latency.pushKV("proof_p50", static_cast<double>(stats.proof_p50_us) / 1'000);
            latency.pushKV("proof_p95", static_cast<double>(stats.proof_p95_us) / 1'000);
            latency.pushKV("proof_max", static_cast<double>(stats.proof_max_us) / 1'000);
            latency.pushKV("record_calls", stats.record_calls);
            latency.pushKV("record_average", AverageMillis(stats.record_total_us, stats.record_calls));
            latency.pushKV("record_max", static_cast<double>(stats.record_max_us) / 1'000);
            latency.pushKV("hash_all_calls", stats.hash_all_calls);
            latency.pushKV("hash_all_nodes", stats.hash_all_nodes);
            latency.pushKV("hash_all_average", AverageMillis(
                stats.hash_all_total_us, stats.hash_all_calls));
            latency.pushKV("hash_all_max", static_cast<double>(stats.hash_all_max_us) / 1'000);
            latency.pushKV("db_write_average", AverageMillis(
                stats.db_write_total_us, stats.write_batches));
            latency.pushKV("db_write_p50", static_cast<double>(stats.db_write_p50_us) / 1'000);
            latency.pushKV("db_write_p95", static_cast<double>(stats.db_write_p95_us) / 1'000);
            latency.pushKV("db_write_max", static_cast<double>(stats.db_write_max_us) / 1'000);
            forest.pushKV("latency_ms", std::move(latency));

            UniValue database(UniValue::VOBJ);
            database.pushKV("disk_bytes", stats.disk_bytes);
            database.pushKV("memory_bytes", stats.db_memory_bytes);
            database.pushKV("table_files", stats.leveldb_files);
            database.pushKV("table_bytes", stats.leveldb_table_bytes);
            database.pushKV("compaction_seconds", static_cast<double>(stats.compaction_total_us) / 1'000'000);
            database.pushKV("compaction_read_bytes", stats.compaction_read_bytes);
            database.pushKV("compaction_write_bytes", stats.compaction_write_bytes);
            forest.pushKV("database", std::move(database));
            result.pushKV("forest", std::move(forest));

            UniValue performance_json(UniValue::VOBJ);
            performance_json.pushKV("uptime_seconds", performance.uptime_seconds);
            performance_json.pushKV("target_height", performance.target_height);
            performance_json.pushKV("blocks_processed", performance.blocks_processed);
            performance_json.pushKV("additions_processed", performance.additions_processed);
            performance_json.pushKV("deletions_processed", performance.deletions_processed);
            performance_json.pushKV("blocks_per_second", performance.blocks_per_second);
            performance_json.pushKV("additions_per_second", performance.additions_per_second);
            performance_json.pushKV("deletions_per_second", performance.deletions_per_second);
            performance_json.pushKV("eta_seconds", performance.eta_seconds);
            performance_json.pushKV("db_growth_bytes_per_second", performance.db_growth_bytes_per_second);
            performance_json.pushKV("block_average_ms", performance.average_block_ms);
            performance_json.pushKV("block_max_ms", static_cast<double>(performance.max_block_us) / 1'000);
            performance_json.pushKV("delta_average_ms", performance.average_delta_ms);
            performance_json.pushKV("delta_max_ms", static_cast<double>(performance.max_delta_us) / 1'000);
            performance_json.pushKV("index_write_average_ms", performance.average_index_write_ms);
            performance_json.pushKV("index_write_max_ms", static_cast<double>(performance.max_index_write_us) / 1'000);
            performance_json.pushKV("startup_rewound_blocks", performance.startup_rewound_blocks);
            performance_json.pushKV("startup_replayed_blocks", performance.startup_replayed_blocks);
            result.pushKV("performance", std::move(performance_json));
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
            {RPCResult::Type::ARR, "proof_positions", "Fixed 63-row positions corresponding to proof hashes", {
                {RPCResult::Type::NUM, "", "Proof hash position"},
            }},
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
            const auto positions{kernel::utreexo::GetProofPositions(
                tx_proof->proof.targets, tx_proof->state.num_leaves)};
            if (!positions || positions->size() != tx_proof->proof.hashes.size()) {
                throw JSONRPCError(RPC_INTERNAL_ERROR,
                                   "Cannot derive Utreexo proof hash positions");
            }
            result.pushKV("proof_positions", TargetsToJSON(*positions));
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
        {"utreexo", &getutreexoassumestate},
        {"utreexo", &dumputreexoassumestate},
        {"utreexo", &getutreexoroots},
        {"utreexo", &getutreexoproof},
        {"utreexo", &getutreexotxproof},
        {"utreexo", &verifyutreexoproof},
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}
