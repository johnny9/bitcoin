// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <index/utreexoindex.h>

#include <chain.h>
#include <coins.h>
#include <common/args.h>
#include <dbwrapper.h>
#include <index/db_key.h>
#include <interfaces/chain.h>
#include <interfaces/types.h>
#include <kernel/utreexo/checkpoint.h>
#include <kernel/utreexo/leaf.h>
#include <kernel/utreexo/stump.h>
#include <node/utreexo/block_delta.h>
#include <node/utreexo/forest_store.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <uint256.h>
#include <util/fs.h>
#include <util/log.h>
#include <txmempool.h>

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr uint8_t DB_FORMAT{'V'};
constexpr uint8_t DB_CURRENT{'U'};
constexpr uint8_t DB_DELTA{'D'};
constexpr uint8_t DB_PROOF{'P'};
constexpr uint32_t INDEX_FORMAT{2};
// Keep a second public retention window so every advertised proof remains
// available across any reorg Core guarantees to retain block data for.
constexpr size_t PROOF_STORAGE_WINDOW{UTREEXO_PROOF_RETENTION * 2};

struct StumpRecord {
    uint64_t num_leaves{0};
    std::vector<kernel::utreexo::Hash> roots;

    SERIALIZE_METHODS(StumpRecord, obj) { READWRITE(obj.num_leaves, obj.roots); }
};

struct BlockRecord {
    StumpRecord state;

    SERIALIZE_METHODS(BlockRecord, obj) { READWRITE(obj.state); }
};

struct DeltaRecord {
    int height{0};
    std::vector<kernel::utreexo::Hash> deletions;
    std::vector<kernel::utreexo::Hash> additions;

    SERIALIZE_METHODS(DeltaRecord, obj)
    {
        READWRITE(obj.height, obj.deletions, obj.additions);
    }
};

struct CurrentRecord {
    uint256 block_hash;
    int height{-1};
    StumpRecord state;

    SERIALIZE_METHODS(CurrentRecord, obj) { READWRITE(obj.block_hash, obj.height, obj.state); }
};

struct LeafRecord {
    uint256 block_hash;
    COutPoint outpoint;
    uint32_t height{0};
    bool is_coinbase{false};
    uint64_t amount{0};
    CScript script_pub_key;

    SERIALIZE_METHODS(LeafRecord, obj)
    {
        READWRITE(obj.block_hash, obj.outpoint, obj.height, obj.is_coinbase,
                  obj.amount, obj.script_pub_key);
    }
};

struct ProofRecord {
    int height{0};
    std::vector<uint64_t> targets;
    std::vector<kernel::utreexo::Hash> hashes;
    std::vector<LeafRecord> leaves;

    SERIALIZE_METHODS(ProofRecord, obj)
    {
        READWRITE(obj.height, obj.targets, obj.hashes, obj.leaves);
    }
};

auto DeltaKey(const uint256& hash) { return std::pair{DB_DELTA, hash}; }
auto ProofKey(const uint256& hash) { return std::pair{DB_PROOF, hash}; }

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

kernel::utreexo::Stump ToStump(const StumpRecord& record)
{
    return kernel::utreexo::Stump{.num_leaves = record.num_leaves, .roots = record.roots};
}

LeafRecord ToRecord(const kernel::utreexo::LeafData& leaf)
{
    return LeafRecord{
        .block_hash = leaf.block_hash,
        .outpoint = leaf.outpoint,
        .height = leaf.height,
        .is_coinbase = leaf.is_coinbase,
        .amount = leaf.amount,
        .script_pub_key = leaf.script_pub_key,
    };
}

kernel::utreexo::LeafData ToLeaf(const LeafRecord& leaf)
{
    return kernel::utreexo::LeafData{
        .block_hash = leaf.block_hash,
        .outpoint = leaf.outpoint,
        .height = leaf.height,
        .is_coinbase = leaf.is_coinbase,
        .amount = leaf.amount,
        .script_pub_key = leaf.script_pub_key,
    };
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
                           ChainType chain_type, bool f_memory, bool f_wipe, UtreexoMode mode,
                           std::span<const unsigned char> signet_challenge)
    : BaseIndex(std::move(chain), "utreexo", "utreexoidx"),
      m_mode{mode},
      m_checkpoint{kernel::utreexo::GetCompatibilityCheckpoint(chain_type, signet_challenge)},
      m_checkpoint_verified{!m_checkpoint}
{
    const fs::path path{gArgs.GetDataDirNet() / "indexes" / "utreexo"};
    fs::create_directories(path);
    const size_t db_cache{n_cache_size / 2};
    const size_t forest_cache{n_cache_size - db_cache};
    m_db = std::make_unique<BaseIndex::DB>(path / "db", db_cache, f_memory, f_wipe,
                                           /*f_obfuscate=*/false, /*f_bloom=*/false);
    m_forest = std::make_unique<node::utreexo::ForestStore>(
        path / "forest", forest_cache, f_memory, f_wipe);
}

bool UtreexoIndex::ValidateCheckpoint(const std::optional<interfaces::BlockRef>& block)
{
    m_checkpoint_verified = !m_checkpoint;
    if (!m_checkpoint || !block || block->height < m_checkpoint->height) return true;

    uint256 checkpoint_hash;
    if (!m_chain->findAncestorByHeight(
            block->hash, m_checkpoint->height, interfaces::FoundBlock().hash(checkpoint_hash))) {
        LogError("Cannot find %s compatibility checkpoint ancestor at height %d",
                 GetName(), m_checkpoint->height);
        return false;
    }
    if (checkpoint_hash != m_checkpoint->block_hash) {
        LogError("%s compatibility checkpoint block mismatch at height %d", GetName(),
                 m_checkpoint->height);
        return false;
    }

    BlockRecord record;
    if (!index_util::LookUpOne(*m_db,
            interfaces::BlockRef{checkpoint_hash, m_checkpoint->height}, record)) {
        LogError("Cannot read %s compatibility checkpoint state at height %d", GetName(),
                 m_checkpoint->height);
        return false;
    }
    if (!Matches(m_checkpoint->stump, record.state)) {
        LogError("%s compatibility checkpoint roots differ at height %d", GetName(),
                 m_checkpoint->height);
        return false;
    }
    m_checkpoint_verified = true;
    return true;
}

bool UtreexoIndex::ReconcileForest(const std::optional<interfaces::BlockRef>& block)
{
    const int target_height{block ? block->height : -1};

    // Forest batches are durable before the BaseIndex locator is committed.
    // Rewind updates that are not on the committed branch.
    while (m_forest->GetHeight() >= 0) {
        bool on_target_branch{false};
        if (block && m_forest->GetHeight() <= target_height) {
            uint256 ancestor;
            if (m_forest->GetHeight() == target_height) {
                ancestor = block->hash;
            } else if (!m_chain->findAncestorByHeight(
                           block->hash, m_forest->GetHeight(), interfaces::FoundBlock().hash(ancestor))) {
                LogError("Cannot find committed ancestor at height %d while reconciling %s",
                         m_forest->GetHeight(), GetName());
                return false;
            }
            on_target_branch = ancestor == m_forest->GetBlockHash();
        }
        if (on_target_branch) break;

        const auto rewound{m_forest->Rewind(m_forest->GetBlockHash())};
        if (!rewound) {
            LogError("Cannot rewind %s Forest during startup: %s", GetName(), rewound.error());
            return false;
        }
    }

    // If the Forest marker is behind the BaseIndex locator, replay only the
    // missing immutable block records from the committed branch.
    for (int height{m_forest->GetHeight() + 1}; height <= target_height; ++height) {
        uint256 hash;
        if (height == block->height) {
            hash = block->hash;
        } else if (!m_chain->findAncestorByHeight(block->hash, height, interfaces::FoundBlock().hash(hash))) {
            LogError("Cannot find ancestor at height %d while rebuilding %s", height, GetName());
            return false;
        }

        BlockRecord entry;
        if (!index_util::LookUpOne(*m_db, interfaces::BlockRef{hash, height}, entry)) {
            LogError("Cannot read %s block state at height %d (%s)", GetName(), height, hash.ToString());
            return false;
        }
        DeltaRecord delta;
        if (!m_db->Read(DeltaKey(hash), delta) || delta.height != height) {
            LogError("Cannot read retained %s recovery delta at height %d (%s); rebuild the index",
                     GetName(), height, hash.ToString());
            return false;
        }
        const auto applied{m_forest->Apply(hash, height, delta.deletions, delta.additions)};
        if (!applied) {
            LogError("Cannot replay %s block delta at height %d: %s", GetName(), height,
                     applied.error());
            return false;
        }
        if (!Matches(m_forest->GetStump(), entry.state)) {
            LogError("Root mismatch while replaying %s at height %d", GetName(), height);
            return false;
        }
    }

    return m_forest->GetHeight() == target_height &&
        ((!block && m_forest->GetBlockHash().IsNull()) ||
         (block && m_forest->GetBlockHash() == block->hash));
}

bool UtreexoIndex::PruneRecoveryRecords(
    CDBBatch& batch, const uint256& committed_hash, int committed_height)
{
    const int keep_from{std::max(0, committed_height -
        static_cast<int>(PROOF_STORAGE_WINDOW) + 1)};

    const auto on_committed_branch = [&](const uint256& hash, int height) {
        if (height < keep_from || height > committed_height) return false;
        uint256 ancestor;
        return m_chain->findAncestorByHeight(
                   committed_hash, height, interfaces::FoundBlock().hash(ancestor)) &&
            ancestor == hash;
    };

    std::unique_ptr<CDBIterator> it{m_db->NewIterator()};
    std::pair<uint8_t, uint256> key;
    for (it->Seek(DB_DELTA); it->Valid() && it->GetKey(key) && key.first == DB_DELTA;
         it->Next()) {
        DeltaRecord record;
        if (!it->GetValue(record)) {
            LogError("Cannot read %s recovery delta while pruning", GetName());
            return false;
        }
        // Every record newer than the durable marker may be needed if a crash
        // restores that marker. At and below it, retain only its bounded
        // ancestry; stale branches and older history can be removed.
        if (record.height <= committed_height &&
            !on_committed_branch(key.second, record.height)) {
            batch.Erase(key);
        }
    }

    for (it->Seek(DB_PROOF); it->Valid() && it->GetKey(key) && key.first == DB_PROOF;
         it->Next()) {
        ProofRecord record;
        if (!it->GetValue(record)) {
            LogError("Cannot read %s proof while pruning", GetName());
            return false;
        }
        if (record.height <= committed_height &&
            !on_committed_branch(key.second, record.height)) {
            batch.Erase(key);
        }
    }
    return true;
}

bool UtreexoIndex::CustomInit(const std::optional<interfaces::BlockRef>& block)
{
    LOCK(m_mutex);
    uint32_t format;
    const bool have_format{m_db->Read(DB_FORMAT, format)};
    if ((have_format && format != INDEX_FORMAT) || (!have_format && block)) {
        LogError("Unsupported or missing %s database format; rebuild the index", GetName());
        return false;
    }

    if (const auto loaded{m_forest->Load()}; !loaded) {
        LogError("Cannot load %s Forest: %s", GetName(), loaded.error());
        return false;
    }
    if (!ReconcileForest(block)) return false;

    if (block) {
        CurrentRecord current;
        if (!m_db->Read(DB_CURRENT, current) || current.block_hash != block->hash ||
            current.height != block->height ||
            !Matches(m_forest->GetStump(), current.state)) {
            LogError("Cannot read committed %s state; index may be corrupted", GetName());
            return false;
        }
    } else if (m_db->Exists(DB_CURRENT)) {
        LogError("Committed %s state exists without a best block", GetName());
        return false;
    }

    if (!ValidateCheckpoint(block)) return false;
    if (block) {
        if (const auto pruned{m_forest->PruneUndo(block->hash, block->height)}; !pruned) {
            LogError("Cannot prune %s Forest recovery data: %s", GetName(), pruned.error());
            return false;
        }
        CDBBatch batch(*m_db);
        if (!PruneRecoveryRecords(batch, block->hash, block->height)) return false;
        m_db->WriteBatch(batch);
    }
    return true;
}

bool UtreexoIndex::CustomAppend(const interfaces::BlockInfo& block)
{
    LOCK(m_mutex);
    assert(block.data);
    assert(block.undo_data);

    if (block.height > 0) {
        if (!block.prev_hash || m_forest->GetBlockHash() != *block.prev_hash) {
            LogError("Previous block for %s is unexpected at height %d", GetName(), block.height);
            return false;
        }
    } else if (!m_forest->GetBlockHash().IsNull() || m_forest->GetStump().num_leaves != 0) {
        LogError("Cannot append genesis to non-empty %s", GetName());
        return false;
    }

    CurrentRecord committed;
    if (m_db->Read(DB_CURRENT, committed)) {
        if (const auto pruned{m_forest->PruneUndo(committed.block_hash, committed.height)};
            !pruned) {
            LogError("Cannot prune %s Forest recovery data before height %d: %s",
                     GetName(), block.height, pruned.error());
            return false;
        }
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

    DeltaRecord delta_record{
        .height = block.height,
        .deletions = HashLeaves(delta->deletions),
        .additions = HashLeaves(delta->additions),
    };
    const auto applied{m_forest->Apply(
        block.hash, block.height, delta_record.deletions, delta_record.additions)};
    if (!applied) {
        LogError("Cannot update %s Forest at height %d: %s", GetName(), block.height,
                 applied.error());
        return false;
    }
    const BlockRecord entry{.state = ToRecord(m_forest->GetStump())};

    if (m_checkpoint) {
        if (block.height == m_checkpoint->height) {
            if (block.hash != m_checkpoint->block_hash ||
                !Matches(m_checkpoint->stump, entry.state)) {
                LogError("%s compatibility checkpoint mismatch at height %d", GetName(),
                         block.height);
                return false;
            }
            m_checkpoint_verified = true;
        } else if (block.height > m_checkpoint->height && !m_checkpoint_verified) {
            LogError("%s passed an unverified compatibility checkpoint at height %d",
                     GetName(), m_checkpoint->height);
            return false;
        }
    }

    m_db->Write(index_util::DBHeightKey(block.height), std::pair{block.hash, entry});
    m_db->Write(DeltaKey(block.hash), delta_record);
    ProofRecord proof_record{
        .height = block.height,
        .targets = applied->targets,
        .hashes = applied->hashes,
        .leaves = {},
    };
    proof_record.leaves.reserve(delta->deletions.size());
    for (const auto& leaf : delta->deletions) proof_record.leaves.push_back(ToRecord(leaf));
    m_db->Write(ProofKey(block.hash), proof_record);

    return true;
}

bool UtreexoIndex::CustomCommit(CDBBatch& batch)
{
    LOCK(m_mutex);
    batch.Write(DB_FORMAT, INDEX_FORMAT);
    batch.Write(DB_CURRENT, CurrentRecord{
        .block_hash = m_forest->GetBlockHash(),
        .height = m_forest->GetHeight(),
        .state = ToRecord(m_forest->GetStump()),
    });
    return PruneRecoveryRecords(batch, m_forest->GetBlockHash(), m_forest->GetHeight());
}

bool UtreexoIndex::CustomRemove(const interfaces::BlockInfo& block)
{
    LOCK(m_mutex);
    if (m_forest->GetBlockHash() != block.hash) {
        LogError("Cannot remove unexpected %s tip %s", GetName(), block.hash.ToString());
        return false;
    }

    CDBBatch batch(*m_db);
    std::unique_ptr<CDBIterator> db_it{m_db->NewIterator()};
    if (!index_util::CopyHeightIndexToHashIndex<BlockRecord>(*db_it, batch, m_name, block.height)) {
        return false;
    }
    m_db->WriteBatch(batch);

    const auto rewound{m_forest->Rewind(block.hash)};
    if (!rewound) {
        LogError("Cannot rewind %s Forest at height %d: %s", GetName(), block.height,
                 rewound.error());
        return false;
    }
    if (block.height == 0) {
        m_checkpoint_verified = !m_checkpoint;
        return m_forest->GetHeight() == -1 && m_forest->GetBlockHash().IsNull();
    }
    assert(block.prev_hash);
    if (m_checkpoint && block.height <= m_checkpoint->height) m_checkpoint_verified = false;
    return m_forest->GetHeight() == block.height - 1 &&
        m_forest->GetBlockHash() == *block.prev_hash;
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
    LOCK(m_mutex);
    BlockRecord entry;
    if (!index_util::LookUpOne(*m_db,
                              interfaces::BlockRef{block_index.GetBlockHash(), block_index.nHeight}, entry)) {
        return std::nullopt;
    }
    return ToState(entry.state);
}

std::optional<UtreexoState> UtreexoIndex::GetCurrentState() const
{
    LOCK(m_mutex);
    return UtreexoState{
        .num_leaves = m_forest->GetStump().num_leaves,
        .roots = m_forest->GetStump().roots,
    };
}

UtreexoStorageInfo UtreexoIndex::GetStorageInfo() const
{
    LOCK(m_mutex);
    return UtreexoStorageInfo{
        .nodes = m_forest->NodeCount(),
        .live_leaves = m_forest->LeafCount(),
        .cached_nodes = m_forest->CachedNodeCount(),
        .cache_capacity = m_forest->NodeCacheCapacity(),
        .retained_undo = m_forest->UndoCount(),
    };
}

bool UtreexoIndex::IsCheckpointVerified() const
{
    LOCK(m_mutex);
    return m_checkpoint_verified;
}

bool UtreexoIndex::CanServeProofs() const
{
    LOCK(m_mutex);
    return IsBridge() && m_checkpoint_verified;
}

std::optional<uint256> UtreexoIndex::GetCurrentBlockHash() const
{
    LOCK(m_mutex);
    if (m_forest->GetBlockHash().IsNull()) return std::nullopt;
    return m_forest->GetBlockHash();
}

std::optional<UtreexoBlockProof> UtreexoIndex::LookUpProof(
    const CBlockIndex& block_index) const
{
    LOCK(m_mutex);
    if (!IsBridge() || !m_checkpoint_verified) return std::nullopt;

    ProofRecord proof_record;
    if (!m_db->Read(ProofKey(block_index.GetBlockHash()), proof_record)) return std::nullopt;
    BlockRecord block_record;
    if (!index_util::LookUpOne(
            *m_db, interfaces::BlockRef{block_index.GetBlockHash(), block_index.nHeight}, block_record)) {
        return std::nullopt;
    }

    StumpRecord parent_record;
    if (block_index.nHeight > 0) {
        if (block_index.pprev == nullptr) return std::nullopt;
        BlockRecord previous;
        if (!index_util::LookUpOne(*m_db,
                interfaces::BlockRef{block_index.pprev->GetBlockHash(), block_index.nHeight - 1},
                previous)) {
            return std::nullopt;
        }
        parent_record = std::move(previous.state);
    }

    std::vector<kernel::utreexo::LeafData> leaves;
    leaves.reserve(proof_record.leaves.size());
    for (const auto& leaf : proof_record.leaves) leaves.push_back(ToLeaf(leaf));
    const std::vector<kernel::utreexo::Hash> deletions{HashLeaves(leaves)};
    const kernel::utreexo::Proof proof{
        .targets = std::move(proof_record.targets),
        .hashes = std::move(proof_record.hashes),
    };
    DeltaRecord delta_record;
    if (!m_db->Read(DeltaKey(block_index.GetBlockHash()), delta_record) ||
        delta_record.height != block_index.nHeight) {
        return std::nullopt;
    }
    const auto updated{ToStump(parent_record).Update(deletions, delta_record.additions, proof)};
    if (!updated || !Matches(*updated, block_record.state)) return std::nullopt;

    return UtreexoBlockProof{
        .block_hash = block_index.GetBlockHash(),
        .height = block_index.nHeight,
        .parent_state = ToState(parent_record),
        .state = ToState(block_record.state),
        .proof = proof,
        .leaf_data = std::move(leaves),
    };
}

util::Expected<UtreexoTxProof, std::string> UtreexoIndex::ProveTransaction(
    const CTransaction& tx) const
{
    if (!CanServeProofs()) {
        return util::Unexpected{std::string{"Utreexo bridge checkpoint is not verified"}};
    }
    if (tx.IsCoinBase()) return util::Unexpected{std::string{"coinbase transactions have no input proof"}};

    for (int attempt{0}; attempt < 3; ++attempt) {
        const std::optional<int> tip_height{m_chain->getHeight()};
        if (!tip_height) return util::Unexpected{std::string{"active chain has no tip"}};
        const uint256 tip_hash{m_chain->getBlockHash(*tip_height)};

        std::map<COutPoint, Coin> coins;
        for (const CTxIn& input : tx.vin) coins.try_emplace(input.prevout);
        m_chain->findCoins(coins);

        std::vector<std::optional<kernel::utreexo::LeafData>> inputs;
        std::vector<kernel::utreexo::Hash> confirmed_hashes;
        inputs.reserve(tx.vin.size());
        confirmed_hashes.reserve(tx.vin.size());
        bool retry{false};
        for (const CTxIn& input : tx.vin) {
            const Coin& coin{coins.at(input.prevout)};
            if (coin.IsSpent()) {
                return util::Unexpected{std::string{"input coin not found: "} + input.prevout.ToString()};
            }
            if (coin.nHeight == MEMPOOL_HEIGHT) {
                inputs.emplace_back(std::nullopt);
                continue;
            }
            if (coin.nHeight > static_cast<uint32_t>(*tip_height) || coin.out.nValue < 0) {
                retry = true;
                break;
            }
            kernel::utreexo::LeafData leaf{
                .block_hash = m_chain->getBlockHash(coin.nHeight),
                .outpoint = input.prevout,
                .height = coin.nHeight,
                .is_coinbase = coin.IsCoinBase(),
                .amount = static_cast<uint64_t>(coin.out.nValue),
                .script_pub_key = coin.out.scriptPubKey,
            };
            confirmed_hashes.push_back(kernel::utreexo::HashLeaf(leaf));
            inputs.emplace_back(std::move(leaf));
        }
        const std::optional<int> current_height{m_chain->getHeight()};
        if (retry || !current_height || *current_height != *tip_height ||
            m_chain->getBlockHash(*current_height) != tip_hash) {
            continue;
        }

        LOCK(m_mutex);
        if (!m_checkpoint_verified || m_forest->GetBlockHash() != tip_hash) continue;
        const auto proof{m_forest->Prove(confirmed_hashes)};
        if (!proof) {
            return util::Unexpected{std::string{"cannot prove transaction inputs: "} +
                                    std::string{node::utreexo::ForestErrorString(proof.error())}};
        }
        return UtreexoTxProof{
            .block_hash = tip_hash,
            .state = UtreexoState{
                .num_leaves = m_forest->GetStump().num_leaves,
                .roots = m_forest->GetStump().roots,
            },
            .proof = *proof,
            .inputs = std::move(inputs),
        };
    }
    return util::Unexpected{std::string{"active chain changed while constructing proof"}};
}
