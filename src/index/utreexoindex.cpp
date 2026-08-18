// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <index/utreexoindex.h>

#include <chain.h>
#include <common/args.h>
#include <dbwrapper.h>
#include <index/db_key.h>
#include <interfaces/chain.h>
#include <interfaces/types.h>
#include <kernel/utreexo/leaf.h>
#include <kernel/utreexo/stump.h>
#include <node/utreexo/block_delta.h>
#include <node/utreexo/forest.h>
#include <primitives/block.h>
#include <serialize.h>
#include <uint256.h>
#include <util/fs.h>
#include <util/log.h>

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr uint8_t DB_FORMAT{'V'};
constexpr uint8_t DB_CURRENT{'U'};
constexpr uint32_t INDEX_FORMAT{1};

struct StumpRecord {
    uint64_t num_leaves{0};
    std::vector<kernel::utreexo::Hash> roots;

    SERIALIZE_METHODS(StumpRecord, obj) { READWRITE(obj.num_leaves, obj.roots); }
};

struct BlockRecord {
    StumpRecord state;
    std::vector<kernel::utreexo::Hash> deletions;
    std::vector<kernel::utreexo::Hash> additions;

    SERIALIZE_METHODS(BlockRecord, obj) { READWRITE(obj.state, obj.deletions, obj.additions); }
};

struct CurrentRecord {
    uint256 block_hash;
    StumpRecord state;

    SERIALIZE_METHODS(CurrentRecord, obj) { READWRITE(obj.block_hash, obj.state); }
};

StumpRecord ToRecord(const kernel::utreexo::Stump& stump)
{
    return StumpRecord{.num_leaves = stump.num_leaves, .roots = stump.roots};
}

UtreexoState ToState(const StumpRecord& record)
{
    return UtreexoState{.num_leaves = record.num_leaves, .roots = record.roots};
}

bool Matches(const kernel::utreexo::Stump& stump, const StumpRecord& record)
{
    return stump.num_leaves == record.num_leaves && stump.roots == record.roots;
}

std::vector<kernel::utreexo::Hash> HashLeaves(const std::vector<kernel::utreexo::LeafData>& leaves)
{
    std::vector<kernel::utreexo::Hash> hashes;
    hashes.reserve(leaves.size());
    for (const auto& leaf : leaves) hashes.push_back(kernel::utreexo::HashLeaf(leaf));
    return hashes;
}

} // namespace

std::unique_ptr<UtreexoIndex> g_utreexo_index;

UtreexoIndex::UtreexoIndex(std::unique_ptr<interfaces::Chain> chain, size_t n_cache_size,
                           bool f_memory, bool f_wipe)
    : BaseIndex(std::move(chain), "utreexo", "utreexoidx")
{
    const fs::path path{gArgs.GetDataDirNet() / "indexes" / "utreexo"};
    fs::create_directories(path);
    m_db = std::make_unique<BaseIndex::DB>(path / "db", n_cache_size, f_memory, f_wipe,
                                           /*f_obfuscate=*/false, /*f_bloom=*/false);
}

bool UtreexoIndex::RebuildForest(const std::optional<interfaces::BlockRef>& block)
{
    node::utreexo::Forest rebuilt;
    if (!block) {
        m_forest = std::move(rebuilt);
        m_current_block_hash.SetNull();
        return true;
    }

    for (int height{0}; height <= block->height; ++height) {
        uint256 hash;
        if (height == block->height) {
            hash = block->hash;
        } else if (!m_chain->findAncestorByHeight(block->hash, height, interfaces::FoundBlock().hash(hash))) {
            LogError("Cannot find ancestor at height %d while rebuilding %s", height, GetName());
            return false;
        }

        BlockRecord entry;
        if (!index_util::LookUpOne(*m_db, interfaces::BlockRef{hash, height}, entry)) {
            LogError("Cannot read %s block delta at height %d (%s)", GetName(), height, hash.ToString());
            return false;
        }
        const auto modified{rebuilt.Modify(entry.deletions, entry.additions)};
        if (!modified) {
            LogError("Cannot replay %s block delta at height %d: %s", GetName(), height,
                     node::utreexo::ForestErrorString(modified.error()));
            return false;
        }
        if (!Matches(rebuilt.GetStump(), entry.state)) {
            LogError("Root mismatch while replaying %s at height %d", GetName(), height);
            return false;
        }
    }

    m_forest = std::move(rebuilt);
    m_current_block_hash = block->hash;
    return true;
}

bool UtreexoIndex::CustomInit(const std::optional<interfaces::BlockRef>& block)
{
    uint32_t format;
    const bool have_format{m_db->Read(DB_FORMAT, format)};
    if ((have_format && format != INDEX_FORMAT) || (!have_format && block)) {
        LogError("Unsupported or missing %s database format; rebuild the index", GetName());
        return false;
    }

    if (!RebuildForest(block)) return false;

    if (block) {
        CurrentRecord current;
        if (!m_db->Read(DB_CURRENT, current) || current.block_hash != block->hash ||
            !Matches(m_forest.GetStump(), current.state)) {
            LogError("Cannot read committed %s state; index may be corrupted", GetName());
            return false;
        }
    } else if (m_db->Exists(DB_CURRENT)) {
        LogError("Committed %s state exists without a best block", GetName());
        return false;
    }

    return true;
}

bool UtreexoIndex::CustomAppend(const interfaces::BlockInfo& block)
{
    assert(block.data);
    assert(block.undo_data);

    if (block.height > 0) {
        if (!block.prev_hash || m_current_block_hash != *block.prev_hash) {
            LogError("Previous block for %s is unexpected at height %d", GetName(), block.height);
            return false;
        }
    } else if (!m_current_block_hash.IsNull() || m_forest.GetStump().num_leaves != 0) {
        LogError("Cannot append genesis to non-empty %s", GetName());
        return false;
    }

    std::map<uint32_t, uint256> hash_cache;
    const auto block_hash_at_height = [&](uint32_t height) -> std::optional<uint256> {
        if (height == static_cast<uint32_t>(block.height)) return block.hash;
        if (const auto cached{hash_cache.find(height)}; cached != hash_cache.end()) return cached->second;
        uint256 hash;
        if (!m_chain->findAncestorByHeight(block.hash, height, interfaces::FoundBlock().hash(hash))) {
            return std::nullopt;
        }
        hash_cache.emplace(height, hash);
        return hash;
    };

    const auto delta{node::utreexo::ComputeBlockDelta(
        *block.data, *block.undo_data, block.height, block.hash, block_hash_at_height)};
    if (!delta) {
        LogError("Cannot derive %s block delta at height %d: %s", GetName(), block.height,
                 node::utreexo::BlockDeltaErrorString(delta.error()));
        return false;
    }

    BlockRecord entry{
        .state = {},
        .deletions = HashLeaves(delta->deletions),
        .additions = HashLeaves(delta->additions),
    };
    const auto modified{m_forest.Modify(entry.deletions, entry.additions)};
    if (!modified) {
        LogError("Cannot update %s Forest at height %d: %s", GetName(), block.height,
                 node::utreexo::ForestErrorString(modified.error()));
        return false;
    }
    entry.state = ToRecord(m_forest.GetStump());

    m_current_block_hash = block.hash;
    m_db->Write(index_util::DBHeightKey(block.height), std::pair{block.hash, entry});
    return true;
}

bool UtreexoIndex::CustomCommit(CDBBatch& batch)
{
    batch.Write(DB_FORMAT, INDEX_FORMAT);
    batch.Write(DB_CURRENT, CurrentRecord{
        .block_hash = m_current_block_hash,
        .state = ToRecord(m_forest.GetStump()),
    });
    return true;
}

bool UtreexoIndex::CustomRemove(const interfaces::BlockInfo& block)
{
    if (m_current_block_hash != block.hash) {
        LogError("Cannot remove unexpected %s tip %s", GetName(), block.hash.ToString());
        return false;
    }

    CDBBatch batch(*m_db);
    std::unique_ptr<CDBIterator> db_it{m_db->NewIterator()};
    if (!index_util::CopyHeightIndexToHashIndex<BlockRecord>(*db_it, batch, m_name, block.height)) {
        return false;
    }
    m_db->WriteBatch(batch);

    if (block.height == 0) return RebuildForest(std::nullopt);
    assert(block.prev_hash);
    return RebuildForest(interfaces::BlockRef{*block.prev_hash, block.height - 1});
}

interfaces::Chain::NotifyOptions UtreexoIndex::CustomOptions()
{
    interfaces::Chain::NotifyOptions options;
    options.connect_undo_data = true;
    options.disconnect_data = true;
    options.disconnect_undo_data = true;
    return options;
}

std::optional<UtreexoState> UtreexoIndex::LookUpState(const CBlockIndex& block_index) const
{
    BlockRecord entry;
    if (!index_util::LookUpOne(*m_db,
                              interfaces::BlockRef{block_index.GetBlockHash(), block_index.nHeight}, entry)) {
        return std::nullopt;
    }
    return ToState(entry.state);
}
