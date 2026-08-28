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
#include <node/utreexo/proof_store.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <streams.h>
#include <uint256.h>
#include <util/fs.h>
#include <util/log.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <txmempool.h>

#include <algorithm>
#include <cassert>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

constexpr uint8_t DB_FORMAT{'V'};
constexpr uint8_t DB_CURRENT{'U'};
constexpr uint8_t DB_DELTA{'D'};
constexpr uint8_t DB_PROOF{'P'};
constexpr uint8_t DB_ARCHIVE_CURSOR{'A'};
constexpr uint8_t DB_ARCHIVE_PROOF{'R'};
constexpr uint8_t DB_CHECKPOINT_FAILURE{'F'};
// Version 3 invalidates histories built with the former BIP30 leaf exclusion.
constexpr uint32_t INDEX_FORMAT{3};
// Keep a second public retention window so every advertised proof remains
// available across any reorg Core guarantees to retain block data for.
constexpr size_t PROOF_STORAGE_WINDOW{UTREEXO_PROOF_RETENTION * 2};
constexpr auto PERFORMANCE_LOG_INTERVAL{30s};

uint64_t ElapsedMicros(SteadyClock::time_point start)
{
    return static_cast<uint64_t>(std::max<int64_t>(
        0, Ticks<std::chrono::microseconds>(SteadyClock::now() - start)));
}

uint64_t CounterDelta(uint64_t current, uint64_t previous)
{
    return current >= previous ? current - previous : 0;
}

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

struct CheckpointFailureRecord {
    std::string reason;
    int height{0};
    uint256 block_hash;
    StumpRecord state;

    SERIALIZE_METHODS(CheckpointFailureRecord, obj)
    {
        READWRITE(obj.reason, obj.height, obj.block_hash, obj.state);
    }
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

struct ArchivePositionRecord {
    int height{0};
    node::utreexo::ProofDiskPosition position;

    SERIALIZE_METHODS(ArchivePositionRecord, obj) { READWRITE(obj.height, obj.position); }
};

auto DeltaKey(const uint256& hash) { return std::pair{DB_DELTA, hash}; }
auto ProofKey(const uint256& hash) { return std::pair{DB_PROOF, hash}; }
auto ArchiveProofKey(const uint256& hash) { return std::pair{DB_ARCHIVE_PROOF, hash}; }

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

void LogCheckpointStateMismatch(std::string_view name, int height,
                                const kernel::utreexo::Stump& expected,
                                const StumpRecord& actual)
{
    LogError("%s compatibility checkpoint state mismatch at height %d: "
             "expected_num_leaves=%u actual_num_leaves=%u expected_roots=%u actual_roots=%u",
             name, height, expected.num_leaves, actual.num_leaves, expected.roots.size(),
             actual.roots.size());
    const size_t roots{std::max(expected.roots.size(), actual.roots.size())};
    for (size_t index{0}; index < roots; ++index) {
        LogError("%s compatibility checkpoint root[%u]: expected=%s actual=%s", name, index,
                 index < expected.roots.size() ? HexStr(expected.roots[index]) : "<missing>",
                 index < actual.roots.size() ? HexStr(actual.roots[index]) : "<missing>");
    }
}

kernel::utreexo::Stump ToStump(const StumpRecord& record)
{
    return kernel::utreexo::Stump{.num_leaves = record.num_leaves, .roots = record.roots};
}

StumpRecord ForestRecord(const node::utreexo::ForestStore& forest)
{
    if (forest.IsRecording()) {
        return StumpRecord{.num_leaves = forest.GetNumLeaves(), .roots = {}};
    }
    return ToRecord(forest.GetStump());
}

bool IsComplete(const StumpRecord& record)
{
    return record.roots.size() == static_cast<size_t>(std::popcount(record.num_leaves));
}

bool MatchesForest(const node::utreexo::ForestStore& forest, const StumpRecord& record)
{
    const StumpRecord current{ForestRecord(forest)};
    if (current.num_leaves == record.num_leaves && current.roots == record.roots) return true;
    // A synchronous normal-to-record transition can be newer than the
    // separately committed BaseIndex marker. Until the first recorded block,
    // the Forest's last fully hashed Stump still authenticates that complete
    // marker. After a crash with recorded blocks ahead, reconciliation first
    // rewinds them to this boundary before taking this path.
    return forest.IsRecording() && IsComplete(record) && Matches(forest.GetStump(), record);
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
                           std::span<const unsigned char> signet_challenge,
                           std::optional<kernel::utreexo::Checkpoint> checkpoint_override,
                           size_t write_back_bytes, size_t leaf_cache_bytes)
    : BaseIndex(std::move(chain), "utreexo", "utreexoidx"),
      m_mode{mode},
      m_checkpoint{checkpoint_override ? std::move(checkpoint_override) :
                                        kernel::utreexo::GetCompatibilityCheckpoint(
                                            chain_type, signet_challenge)},
      m_checkpoint_verified{!m_checkpoint}
{
    const fs::path path{gArgs.GetDataDirNet() / "indexes" / "utreexo"};
    fs::create_directories(path);
    if (f_wipe) {
        if (const auto wiped{node::utreexo::ProofStore::Wipe(path / "proofs")}; !wiped) {
            throw std::runtime_error{wiped.error()};
        }
    }
    const size_t db_cache{n_cache_size / 2};
    const size_t forest_cache{n_cache_size - db_cache};
    m_db = std::make_unique<BaseIndex::DB>(path / "db", db_cache, f_memory, f_wipe,
                                           /*f_obfuscate=*/false, /*f_bloom=*/false);
    m_forest = std::make_unique<node::utreexo::ForestStore>(
        path / "forest", forest_cache, f_memory, f_wipe,
        node::utreexo::ForestStore::DEFAULT_UNDO_RETENTION,
        write_back_bytes, leaf_cache_bytes);
    if (IsArchive()) {
        m_proof_store = std::make_unique<node::utreexo::ProofStore>(path / "proofs");
    }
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
        LogError("%s compatibility checkpoint block mismatch at height %d: expected=%s actual=%s",
                 GetName(), m_checkpoint->height, m_checkpoint->block_hash.ToString(),
                 checkpoint_hash.ToString());
        LatchCheckpointFailure("checkpoint block mismatch", m_checkpoint->height,
                               checkpoint_hash, UtreexoState{});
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
        LogCheckpointStateMismatch(GetName(), m_checkpoint->height, m_checkpoint->stump,
                                   record.state);
        LatchCheckpointFailure("checkpoint state mismatch", m_checkpoint->height,
                               checkpoint_hash, ToState(record.state));
        return false;
    }
    m_checkpoint_verified = true;
    return true;
}

void UtreexoIndex::LatchCheckpointFailure(
    std::string reason, int height, const uint256& block_hash, const UtreexoState& state)
{
    const CheckpointFailureRecord failure{
        .reason = std::move(reason),
        .height = height,
        .block_hash = block_hash,
        .state = StumpRecord{.num_leaves = state.num_leaves, .roots = state.roots},
    };
    m_db->Write(DB_CHECKPOINT_FAILURE, failure, /*fSync=*/true);
}

bool UtreexoIndex::ReconcileForest(const std::optional<interfaces::BlockRef>& block)
{
    const int target_height{block ? block->height : -1};
    int rewound_blocks{0};
    int replayed_blocks{0};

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
        ++rewound_blocks;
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
        if (m_forest->IsRecording()) {
            const auto recorded{m_forest->Record(hash, height, delta.deletions, delta.additions)};
            if (!recorded) {
                LogError("Cannot replay recorded %s block delta at height %d: %s", GetName(),
                         height, recorded.error());
                return false;
            }
            if (m_checkpoint && height == m_checkpoint->height) {
                const auto finished{m_forest->FinishRecording()};
                if (!finished) {
                    LogError("Cannot finish %s Forest record mode at height %d: %s", GetName(),
                             height, finished.error());
                    return false;
                }
            }
        } else {
            const auto applied{m_forest->Apply(hash, height, delta.deletions, delta.additions)};
            if (!applied) {
                LogError("Cannot replay %s block delta at height %d: %s", GetName(), height,
                         applied.error());
                return false;
            }
        }
        if (!MatchesForest(*m_forest, entry.state)) {
            LogError("Root mismatch while replaying %s at height %d", GetName(), height);
            return false;
        }
        ++replayed_blocks;
    }

    const bool reconciled{m_forest->GetHeight() == target_height &&
        ((!block && m_forest->GetBlockHash().IsNull()) ||
         (block && m_forest->GetBlockHash() == block->hash))};
    if (reconciled && (rewound_blocks != 0 || replayed_blocks != 0)) {
        LogInfo("%s Forest startup reconciliation: rewound=%d replayed=%d target_height=%d\n",
                GetName(), rewound_blocks, replayed_blocks, target_height);
    }
    if (reconciled) {
        m_startup_rewound_blocks += rewound_blocks;
        m_startup_replayed_blocks += replayed_blocks;
    }
    return reconciled;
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

bool UtreexoIndex::EnsureRecordMode()
{
    if (m_mode != UtreexoMode::BRIDGE || !m_checkpoint ||
        m_forest->GetHeight() >= m_checkpoint->height || m_forest->IsRecording()) {
        return true;
    }
    if (const auto started{m_forest->StartRecording()}; !started) {
        LogError("Cannot start %s Forest record mode: %s", GetName(), started.error());
        return false;
    }
    LogInfo("Utreexo bridge bootstrap is recording topology from height %d until "
            "checkpoint height %d\n", m_forest->GetHeight(), m_checkpoint->height);
    return true;
}

void UtreexoIndex::ResetPerformance()
{
    const auto now{SteadyClock::now()};
    m_stats_started = now;
    m_window_started = now;
    m_blocks_processed = 0;
    m_additions_processed = 0;
    m_deletions_processed = 0;
    m_block_total_us = 0;
    m_delta_total_us = 0;
    m_index_write_total_us = 0;
    m_block_max_us = 0;
    m_delta_max_us = 0;
    m_index_write_max_us = 0;
    m_window_blocks = 0;
    m_window_additions = 0;
    m_window_deletions = 0;
    m_window_block_us = 0;
    m_window_delta_us = 0;
    m_window_index_write_us = 0;
    m_last_blocks_per_second = 0;
    m_last_additions_per_second = 0;
    m_last_deletions_per_second = 0;
    m_last_db_growth_bytes_per_second = 0;
    m_last_forest_stats = m_forest->GetStats();
    m_last_db_bytes = m_last_forest_stats.disk_bytes;
}

void UtreexoIndex::MaybeLogPerformance(int height)
{
    const auto now{SteadyClock::now()};
    const double seconds{Ticks<SecondsDouble>(now - m_window_started)};
    const int target_height{m_chain->getHeight().value_or(height)};
    const bool caught_up{height >= target_height && m_window_blocks > 1};
    if (seconds < Ticks<SecondsDouble>(PERFORMANCE_LOG_INTERVAL) && !caught_up) return;
    if (seconds <= 0 || m_window_blocks == 0) return;

    const node::utreexo::ForestStoreStats forest{m_forest->GetStats()};
    m_last_blocks_per_second = m_window_blocks / seconds;
    m_last_additions_per_second = m_window_additions / seconds;
    m_last_deletions_per_second = m_window_deletions / seconds;
    m_last_db_growth_bytes_per_second =
        (static_cast<double>(forest.disk_bytes) - static_cast<double>(m_last_db_bytes)) / seconds;

    const uint64_t cache_hits{CounterDelta(forest.cache_hits, m_last_forest_stats.cache_hits)};
    const uint64_t cache_misses{CounterDelta(forest.cache_misses, m_last_forest_stats.cache_misses)};
    const uint64_t cache_lookups{cache_hits + cache_misses};
    const double cache_hit_percent{cache_lookups == 0 ? 0 :
        100.0 * static_cast<double>(cache_hits) / cache_lookups};
    const uint64_t leaf_cache_hits{CounterDelta(
        forest.leaf_cache_hits, m_last_forest_stats.leaf_cache_hits)};
    const uint64_t leaf_cache_misses{CounterDelta(
        forest.leaf_cache_misses, m_last_forest_stats.leaf_cache_misses)};
    const uint64_t leaf_cache_lookups{leaf_cache_hits + leaf_cache_misses};
    const double leaf_cache_hit_percent{leaf_cache_lookups == 0 ? 0 :
        100.0 * static_cast<double>(leaf_cache_hits) / leaf_cache_lookups};
    const uint64_t node_reads{CounterDelta(forest.node_db_reads, m_last_forest_stats.node_db_reads)};
    const uint64_t leaf_reads{CounterDelta(forest.leaf_db_reads, m_last_forest_stats.leaf_db_reads)};
    const uint64_t node_writes{CounterDelta(forest.node_writes, m_last_forest_stats.node_writes)};
    const uint64_t leaf_writes{CounterDelta(forest.leaf_writes, m_last_forest_stats.leaf_writes)};
    const uint64_t node_coalesced{CounterDelta(
        forest.node_writes_coalesced, m_last_forest_stats.node_writes_coalesced)};
    const uint64_t leaf_coalesced{CounterDelta(
        forest.leaf_writes_coalesced, m_last_forest_stats.leaf_writes_coalesced)};
    const uint64_t apply_calls{CounterDelta(forest.apply_calls, m_last_forest_stats.apply_calls)};
    const uint64_t apply_us{CounterDelta(forest.apply_total_us, m_last_forest_stats.apply_total_us)};
    const uint64_t record_calls{CounterDelta(forest.record_calls, m_last_forest_stats.record_calls)};
    const uint64_t record_us{CounterDelta(forest.record_total_us, m_last_forest_stats.record_total_us)};
    const uint64_t update_calls{apply_calls + record_calls};
    const uint64_t update_us{apply_us + record_us};
    const uint64_t db_writes{CounterDelta(forest.write_batches, m_last_forest_stats.write_batches)};
    const uint64_t sync_writes{CounterDelta(forest.sync_batches, m_last_forest_stats.sync_batches)};
    const uint64_t db_write_us{CounterDelta(
        forest.db_write_total_us, m_last_forest_stats.db_write_total_us)};
    const uint64_t compaction_us{CounterDelta(
        forest.compaction_total_us, m_last_forest_stats.compaction_total_us)};
    const uint64_t write_stalls{CounterDelta(forest.write_stalls, m_last_forest_stats.write_stalls)};
    const double progress{target_height < 0 ? 0 :
        100.0 * static_cast<double>(height + 1) / static_cast<double>(target_height + 1)};
    const double eta_seconds{m_last_blocks_per_second > 0 && target_height > height ?
        static_cast<double>(target_height - height) / m_last_blocks_per_second : 0};

    LogInfo("Utreexo performance: height=%d/%d progress=%.2f%% rate=%.2f blocks/s "
            "eta=%.1f min add=%.1f/s del=%.1f/s block=%.2f ms delta=%.2f ms "
            "forest=%.2f ms forestdb=%.2f ms indexdb=%.2f ms proof_p95=%.2f ms "
            "cache=%.1f%% (%u/%u) leafcache=%.1f%% (%u/%u) reads=%u/%u "
            "writes=%u/%u coalesced=%u/%u overlay=%.2f MiB (%u/%u/%u) "
            "tips=%d/%d/%d disk=%.2f GiB growth=%.2f MiB/s compaction=%.2f s "
            "sync=%u stalls=%u\n",
            height, target_height, progress, m_last_blocks_per_second, eta_seconds / 60,
            m_last_additions_per_second, m_last_deletions_per_second,
            static_cast<double>(m_window_block_us) / m_window_blocks / 1'000,
            static_cast<double>(m_window_delta_us) / m_window_blocks / 1'000,
            update_calls == 0 ? 0 : static_cast<double>(update_us) / update_calls / 1'000,
            db_writes == 0 ? 0 : static_cast<double>(db_write_us) / db_writes / 1'000,
            static_cast<double>(m_window_index_write_us) / m_window_blocks / 1'000,
            static_cast<double>(forest.proof_p95_us) / 1'000,
            cache_hit_percent, cache_hits, cache_lookups,
            leaf_cache_hit_percent, leaf_cache_hits, leaf_cache_lookups,
            node_reads, leaf_reads, node_writes, leaf_writes, node_coalesced, leaf_coalesced,
            static_cast<double>(forest.overlay_bytes) / 1_MiB,
            forest.overlay_nodes, forest.overlay_leaves, forest.overlay_undos,
            forest.logical_height, forest.flushed_height, forest.durable_height,
            static_cast<double>(forest.disk_bytes) / (1ULL << 30),
            m_last_db_growth_bytes_per_second / (1ULL << 20),
            static_cast<double>(compaction_us) / 1'000'000, sync_writes, write_stalls);

    m_window_started = now;
    m_window_blocks = 0;
    m_window_additions = 0;
    m_window_deletions = 0;
    m_window_block_us = 0;
    m_window_delta_us = 0;
    m_window_index_write_us = 0;
    m_last_forest_stats = forest;
    m_last_db_bytes = forest.disk_bytes;
}

bool UtreexoIndex::CustomInit(const std::optional<interfaces::BlockRef>& block)
{
    LOCK(m_mutex);
    m_proof_ready.store(false);
    uint32_t format;
    const bool have_format{m_db->Read(DB_FORMAT, format)};
    if ((have_format && format != INDEX_FORMAT) || (!have_format && block)) {
        LogError("Unsupported or missing %s database format; rebuild the index", GetName());
        return false;
    }
    if (m_db->Exists(DB_CHECKPOINT_FAILURE)) {
        CheckpointFailureRecord failure;
        if (!m_db->Read(DB_CHECKPOINT_FAILURE, failure)) {
            LogError("Cannot read %s checkpoint failure latch; rebuild the index", GetName());
            return false;
        }
        LogError("%s previously failed its compatibility checkpoint at height %d (%s): %s; "
                 "restart with -reindex-utreexo after correcting the incompatibility",
                 GetName(), failure.height, failure.block_hash.ToString(), failure.reason);
        if (m_checkpoint && failure.height == m_checkpoint->height) {
            LogCheckpointStateMismatch(GetName(), failure.height, m_checkpoint->stump,
                                       failure.state);
        }
        return false;
    }

    if (IsArchive()) {
        FlatFilePos committed_pos{0, 0};
        const bool have_cursor{m_db->Read(DB_ARCHIVE_CURSOR, committed_pos)};
        if (block && !have_cursor) {
            LogError("%s archive history is incomplete; restart with -reindex-utreexo", GetName());
            return false;
        }
        if (const auto recovered{m_proof_store->Recover(committed_pos)}; !recovered) {
            LogError("Cannot recover %s proof archive: %s", GetName(), recovered.error());
            return false;
        }
        if (block) {
            ArchivePositionRecord position;
            if (!m_db->Read(ArchiveProofKey(block->hash), position) ||
                position.height != block->height || !m_proof_store->Read(position.position)) {
                LogError("Cannot read committed %s archive proof at height %d", GetName(),
                         block->height);
                return false;
            }
        }
    }

    if (const auto loaded{m_forest->Load()}; !loaded) {
        LogError("Cannot load %s Forest: %s", GetName(), loaded.error());
        return false;
    }
    if (m_forest->IsRecording() && m_mode != UtreexoMode::BRIDGE) {
        LogError("%s Forest is in bridge record mode; use -utreexo=bridge or rebuild with "
                 "-reindex-utreexo", GetName());
        return false;
    }
    if (!ReconcileForest(block)) return false;
    // The BaseIndex locator may already describe this reconciled tip. Make
    // the Forest durable before pruning recovery records from the other DB.
    if (const auto flushed{m_forest->Flush()}; !flushed) {
        LogError("Cannot flush reconciled %s Forest: %s", GetName(), flushed.error());
        return false;
    }

    if (block) {
        CurrentRecord current;
        if (!m_db->Read(DB_CURRENT, current) || current.block_hash != block->hash ||
            current.height != block->height ||
            !MatchesForest(*m_forest, current.state)) {
            LogError("Cannot read committed %s state; index may be corrupted", GetName());
            return false;
        }
    } else if (m_db->Exists(DB_CURRENT)) {
        LogError("Committed %s state exists without a best block", GetName());
        return false;
    }

    if (!ValidateCheckpoint(block)) return false;
    if (!EnsureRecordMode()) return false;
    if (block) {
        if (const auto pruned{m_forest->PruneUndo(block->hash, block->height)}; !pruned) {
            LogError("Cannot prune %s Forest recovery data: %s", GetName(), pruned.error());
            return false;
        }
        CDBBatch batch(*m_db);
        if (!PruneRecoveryRecords(batch, block->hash, block->height)) return false;
        m_db->WriteBatch(batch);
    }
    ResetPerformance();
    m_proof_ready.store(IsBridge() && m_checkpoint_verified && block &&
        block->height == m_chain->getHeight().value_or(-1));
    return true;
}

bool UtreexoIndex::CustomAppend(const interfaces::BlockInfo& block)
{
    LOCK(m_mutex);
    m_proof_ready.store(false);
    const auto append_start{SteadyClock::now()};
    assert(block.data);
    assert(block.undo_data);

    if (m_checkpoint && block.height == m_checkpoint->height &&
        block.hash != m_checkpoint->block_hash) {
        LogError("%s compatibility checkpoint block mismatch at height %d: expected=%s actual=%s",
                 GetName(), block.height, m_checkpoint->block_hash.ToString(),
                 block.hash.ToString());
        LatchCheckpointFailure("checkpoint block mismatch", block.height, block.hash,
                               UtreexoState{});
        return false;
    }

    if (block.height > 0) {
        if (!block.prev_hash || m_forest->GetBlockHash() != *block.prev_hash) {
            LogError("Previous block for %s is unexpected at height %d", GetName(), block.height);
            return false;
        }
    } else if (!m_forest->GetBlockHash().IsNull() || m_forest->GetNumLeaves() != 0) {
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

    const auto delta_start{SteadyClock::now()};
    const auto delta{node::utreexo::ComputeBlockDelta(
        *block.data, *block.undo_data, block.height, block.hash, block_hash_at_height)};
    const uint64_t delta_us{ElapsedMicros(delta_start)};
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
    std::optional<kernel::utreexo::Proof> applied;
    if (m_forest->IsRecording()) {
        const auto recorded{m_forest->Record(
            block.hash, block.height, delta_record.deletions, delta_record.additions)};
        if (!recorded) {
            LogError("Cannot record %s Forest at height %d: %s", GetName(), block.height,
                     recorded.error());
            return false;
        }
        if (!m_checkpoint || block.height > m_checkpoint->height) {
            LogError("%s Forest remained in record mode past its compatibility checkpoint",
                     GetName());
            return false;
        }
        if (block.height == m_checkpoint->height) {
            const auto finished{m_forest->FinishRecording()};
            if (!finished) {
                LogError("Cannot finish %s Forest record mode at height %d: %s", GetName(),
                         block.height, finished.error());
                return false;
            }
        }
    } else {
        auto proof{m_forest->Apply(
            block.hash, block.height, delta_record.deletions, delta_record.additions)};
        if (!proof) {
            LogError("Cannot update %s Forest at height %d: %s", GetName(), block.height,
                     proof.error());
            return false;
        }
        applied = std::move(*proof);
    }
    const BlockRecord entry{.state = ForestRecord(*m_forest)};

    if (m_checkpoint) {
        if (block.height == m_checkpoint->height) {
            if (block.hash != m_checkpoint->block_hash ||
                !Matches(m_checkpoint->stump, entry.state)) {
                LogCheckpointStateMismatch(GetName(), block.height, m_checkpoint->stump,
                                           entry.state);
                LatchCheckpointFailure("checkpoint state mismatch", block.height, block.hash,
                                       ToState(entry.state));
                return false;
            }
            m_checkpoint_verified = true;
        } else if (block.height > m_checkpoint->height && !m_checkpoint_verified) {
            LogError("%s passed an unverified compatibility checkpoint at height %d",
                     GetName(), m_checkpoint->height);
            return false;
        }
    }

    std::optional<ProofRecord> proof_record;
    if (applied) {
        proof_record.emplace(ProofRecord{
            .height = block.height,
            .targets = std::move(applied->targets),
            .hashes = std::move(applied->hashes),
            .leaves = {},
        });
        proof_record->leaves.reserve(delta->deletions.size());
        for (const auto& leaf : delta->deletions) proof_record->leaves.push_back(ToRecord(leaf));
    }

    std::optional<node::utreexo::ProofDiskPosition> archive_position;
    if (IsArchive()) {
        assert(proof_record);
        DataStream encoded;
        encoded << *proof_record;
        std::vector<unsigned char> payload(encoded.size());
        if (!payload.empty()) std::memcpy(payload.data(), encoded.data(), encoded.size());
        const auto written{m_proof_store->Write(payload)};
        if (!written) {
            LogError("Cannot append %s archive proof at height %d: %s", GetName(),
                     block.height, written.error());
            return false;
        }
        archive_position = *written;
    }

    const auto index_write_start{SteadyClock::now()};
    m_db->Write(index_util::DBHeightKey(block.height), std::pair{block.hash, entry});
    m_db->Write(DeltaKey(block.hash), delta_record);
    if (m_mode == UtreexoMode::BRIDGE && proof_record) {
        m_db->Write(ProofKey(block.hash), *proof_record);
    }
    if (archive_position) {
        m_db->Write(ArchiveProofKey(block.hash), ArchivePositionRecord{
            .height = block.height,
            .position = *archive_position,
        });
    }
    const uint64_t index_write_us{ElapsedMicros(index_write_start)};
    const uint64_t block_us{ElapsedMicros(append_start)};

    ++m_blocks_processed;
    m_additions_processed += delta_record.additions.size();
    m_deletions_processed += delta_record.deletions.size();
    m_block_total_us += block_us;
    m_delta_total_us += delta_us;
    m_index_write_total_us += index_write_us;
    m_block_max_us = std::max(m_block_max_us, block_us);
    m_delta_max_us = std::max(m_delta_max_us, delta_us);
    m_index_write_max_us = std::max(m_index_write_max_us, index_write_us);
    ++m_window_blocks;
    m_window_additions += delta_record.additions.size();
    m_window_deletions += delta_record.deletions.size();
    m_window_block_us += block_us;
    m_window_delta_us += delta_us;
    m_window_index_write_us += index_write_us;
    MaybeLogPerformance(block.height);
    m_proof_ready.store(IsBridge() && m_checkpoint_verified &&
        block.height == m_chain->getHeight().value_or(-1));

    return true;
}

bool UtreexoIndex::CustomCommit(CDBBatch& batch)
{
    LOCK(m_mutex);
    // Publish the BaseIndex locator only after every Forest node, leaf, undo,
    // and tip update it refers to is durable in the separate Forest DB.
    if (const auto flushed{m_forest->Flush()}; !flushed) {
        LogError("Cannot flush %s Forest before index commit: %s", GetName(), flushed.error());
        return false;
    }
    if (IsArchive()) {
        if (const auto committed{m_proof_store->Commit()}; !committed) {
            LogError("Cannot commit %s proof archive: %s", GetName(), committed.error());
            return false;
        }
        batch.Write(DB_ARCHIVE_CURSOR, m_proof_store->GetNextPosition());
    }
    batch.Write(DB_FORMAT, INDEX_FORMAT);
    batch.Write(DB_CURRENT, CurrentRecord{
        .block_hash = m_forest->GetBlockHash(),
        .height = m_forest->GetHeight(),
        .state = ForestRecord(*m_forest),
    });
    return PruneRecoveryRecords(batch, m_forest->GetBlockHash(), m_forest->GetHeight());
}

bool UtreexoIndex::CustomRemove(const interfaces::BlockInfo& block)
{
    LOCK(m_mutex);
    m_proof_ready.store(false);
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
    // Legacy normally hashed blocks have no per-block recording marker. If a
    // reorg crosses the runtime upgrade boundary, their valid undo restores a
    // fully hashed Forest and recording=false. Re-enter deferred hashing at
    // the restored tip instead of silently losing the bootstrap optimization.
    if (!EnsureRecordMode()) return false;
    m_window_started = SteadyClock::now();
    m_window_blocks = 0;
    m_window_additions = 0;
    m_window_deletions = 0;
    m_window_block_us = 0;
    m_window_delta_us = 0;
    m_window_index_write_us = 0;
    m_last_forest_stats = m_forest->GetStats();
    m_last_db_bytes = m_last_forest_stats.disk_bytes;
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
    if (!IsComplete(entry.state)) return std::nullopt;
    return ToState(entry.state);
}

std::optional<UtreexoState> UtreexoIndex::GetCurrentState() const
{
    LOCK(m_mutex);
    if (m_forest->IsRecording()) return std::nullopt;
    return UtreexoState{
        .num_leaves = m_forest->GetStump().num_leaves,
        .roots = m_forest->GetStump().roots,
    };
}

UtreexoStorageInfo UtreexoIndex::GetStorageInfo() const
{
    LOCK(m_mutex);
    return UtreexoStorageInfo{
        .recording = m_forest->IsRecording(),
        .nodes = m_forest->NodeCount(),
        .live_leaves = m_forest->LeafCount(),
        .cached_nodes = m_forest->CachedNodeCount(),
        .cache_capacity = m_forest->NodeCacheCapacity(),
        .cached_leaves = m_forest->CachedLeafCount(),
        .leaf_cache_capacity = m_forest->LeafCacheCapacity(),
        .retained_undo = m_forest->UndoCount(),
        .archive_bytes = m_proof_store ? m_proof_store->DiskUsage() : 0,
        .archived_proofs = m_proof_store && m_forest->GetHeight() >= 0 ?
            static_cast<uint64_t>(m_forest->GetHeight()) + 1 : 0,
        .stats = m_forest->GetStats(),
    };
}

UtreexoPerformanceInfo UtreexoIndex::GetPerformanceInfo() const
{
    LOCK(m_mutex);
    const double uptime{std::max(0.0, Ticks<SecondsDouble>(SteadyClock::now() - m_stats_started))};
    const double lifetime_rate{uptime > 0 ? m_blocks_processed / uptime : 0};
    const double blocks_per_second{m_last_blocks_per_second > 0 ?
        m_last_blocks_per_second : lifetime_rate};
    const int height{m_forest->GetHeight()};
    const int target_height{m_chain->getHeight().value_or(height)};
    const int64_t eta_seconds{blocks_per_second > 0 && target_height > height ?
        static_cast<int64_t>(std::ceil((target_height - height) / blocks_per_second)) : 0};
    return UtreexoPerformanceInfo{
        .blocks_processed = m_blocks_processed,
        .additions_processed = m_additions_processed,
        .deletions_processed = m_deletions_processed,
        .uptime_seconds = uptime,
        .blocks_per_second = blocks_per_second,
        .additions_per_second = m_last_additions_per_second > 0 ?
            m_last_additions_per_second : (uptime > 0 ? m_additions_processed / uptime : 0),
        .deletions_per_second = m_last_deletions_per_second > 0 ?
            m_last_deletions_per_second : (uptime > 0 ? m_deletions_processed / uptime : 0),
        .db_growth_bytes_per_second = m_last_db_growth_bytes_per_second,
        .average_block_ms = m_blocks_processed == 0 ? 0 :
            static_cast<double>(m_block_total_us) / m_blocks_processed / 1'000,
        .average_delta_ms = m_blocks_processed == 0 ? 0 :
            static_cast<double>(m_delta_total_us) / m_blocks_processed / 1'000,
        .average_index_write_ms = m_blocks_processed == 0 ? 0 :
            static_cast<double>(m_index_write_total_us) / m_blocks_processed / 1'000,
        .max_block_us = m_block_max_us,
        .max_delta_us = m_delta_max_us,
        .max_index_write_us = m_index_write_max_us,
        .startup_rewound_blocks = m_startup_rewound_blocks,
        .startup_replayed_blocks = m_startup_replayed_blocks,
        .target_height = target_height,
        .eta_seconds = eta_seconds,
    };
}

UtreexoProofServiceInfo UtreexoIndex::GetProofServiceInfo() const
{
    LOCK(m_mutex);
    return m_proof_service;
}

void UtreexoIndex::RecordProofServed(uint64_t bytes, uint64_t elapsed_us)
{
    LOCK(m_mutex);
    ++m_proof_service.requests;
    ++m_proof_service.served;
    m_proof_service.bytes_served += bytes;
    m_proof_service.total_us += elapsed_us;
    m_proof_service.max_us = std::max(m_proof_service.max_us, elapsed_us);
}

void UtreexoIndex::RecordProofUnavailable()
{
    LOCK(m_mutex);
    ++m_proof_service.requests;
    ++m_proof_service.unavailable;
}

void UtreexoIndex::RecordProofRateLimited()
{
    LOCK(m_mutex);
    ++m_proof_service.requests;
    ++m_proof_service.rate_limited;
}

bool UtreexoIndex::IsCheckpointVerified() const
{
    LOCK(m_mutex);
    return m_checkpoint_verified;
}

bool UtreexoIndex::CanServeProofs() const
{
    if (!m_proof_ready.load()) return false;
    const IndexSummary summary{GetSummary()};
    LOCK(m_mutex);
    return IsBridge() && summary.synced && m_checkpoint_verified &&
        !m_forest->IsRecording() &&
        summary.best_block_hash == m_forest->GetBlockHash();
}

bool UtreexoIndex::CanServeArchiveProofs() const
{
    if (!IsArchive() || !CanServeProofs()) return false;
    LOCK(m_mutex);
    ArchivePositionRecord position;
    return m_forest->GetHeight() >= 0 &&
        m_db->Read(ArchiveProofKey(m_forest->GetBlockHash()), position) &&
        position.height == m_forest->GetHeight();
}

std::optional<UtreexoProofRange> UtreexoIndex::GetProofRange() const
{
    LOCK(m_mutex);
    if (!IsBridge() || !m_checkpoint_verified || m_forest->IsRecording() ||
        m_forest->GetHeight() < 0) {
        return std::nullopt;
    }

    const int last_height{m_forest->GetHeight()};
    int first_height{0};
    if (!IsArchive()) {
        first_height = std::max(0, last_height - static_cast<int>(UTREEXO_PROOF_RETENTION) + 1);
        if (m_checkpoint) first_height = std::max(first_height, m_checkpoint->height + 1);
    }
    if (first_height > last_height) return std::nullopt;
    return UtreexoProofRange{.first_height = first_height, .last_height = last_height};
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
    if (IsArchive()) {
        ArchivePositionRecord position;
        if (!m_db->Read(ArchiveProofKey(block_index.GetBlockHash()), position) ||
            position.height != block_index.nHeight) {
            return std::nullopt;
        }
        const auto payload{m_proof_store->Read(position.position)};
        if (!payload) return std::nullopt;
        try {
            DataStream encoded{std::span<const uint8_t>{payload->data(), payload->size()}};
            encoded >> proof_record;
            if (!encoded.empty()) return std::nullopt;
        } catch (const std::exception&) {
            return std::nullopt;
        }
    } else if (!m_db->Read(ProofKey(block_index.GetBlockHash()), proof_record)) {
        return std::nullopt;
    }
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
    if (IsArchive()) {
        if (!ToStump(parent_record).Verify(deletions, proof)) return std::nullopt;
    } else {
        DeltaRecord delta_record;
        if (!m_db->Read(DeltaKey(block_index.GetBlockHash()), delta_record) ||
            delta_record.height != block_index.nHeight) {
            return std::nullopt;
        }
        const auto updated{ToStump(parent_record).Update(deletions, delta_record.additions, proof)};
        if (!updated || !Matches(*updated, block_record.state)) return std::nullopt;
    }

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
    const CTransaction& tx, bool include_proof_hashes, bool try_forest_lock) const
{
    if (!IsBridge() || (!try_forest_lock && !CanServeProofs())) {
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

        const auto construct_proof = [&]() -> util::Expected<UtreexoTxProof, std::string> {
            kernel::utreexo::Proof proof;
            if (include_proof_hashes) {
                const auto generated{m_forest->Prove(confirmed_hashes)};
                if (!generated) {
                    return util::Unexpected{std::string{"cannot prove transaction inputs: "} +
                                            std::string{node::utreexo::ForestErrorString(generated.error())}};
                }
                proof = *generated;
            } else {
                const auto targets{m_forest->GetLeafPositions(confirmed_hashes)};
                if (!targets) {
                    return util::Unexpected{std::string{"cannot locate transaction inputs: "} +
                                            std::string{node::utreexo::ForestErrorString(targets.error())}};
                }
                proof.targets = *targets;
            }
            return UtreexoTxProof{
                .block_hash = tip_hash,
                .state = UtreexoState{
                    .num_leaves = m_forest->GetStump().num_leaves,
                    .roots = m_forest->GetStump().roots,
                },
                .proof = std::move(proof),
                .inputs = std::move(inputs),
            };
        };

        if (try_forest_lock) {
            TRY_LOCK(m_mutex, forest_lock);
            if (!forest_lock) {
                return util::Unexpected{std::string{"Utreexo Forest is busy"}};
            }
            if (!m_checkpoint_verified || m_forest->GetBlockHash() != tip_hash) continue;
            return construct_proof();
        }

        LOCK(m_mutex);
        if (!m_checkpoint_verified || m_forest->GetBlockHash() != tip_hash) continue;
        return construct_proof();
    }
    return util::Unexpected{std::string{"active chain changed while constructing proof"}};
}
