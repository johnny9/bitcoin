// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#ifndef BITCOIN_NODE_UTREEXO_FOREST_STORE_H
#define BITCOIN_NODE_UTREEXO_FOREST_STORE_H

#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/proof.h>
#include <kernel/utreexo/stump.h>
#include <node/utreexo/forest.h>
#include <uint256.h>
#include <util/expected.h>
#include <util/fs.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>

namespace node::utreexo {

struct ForestStoreStats {
    uint64_t cache_hits{0};
    uint64_t cache_misses{0};
    uint64_t cache_evictions{0};
    uint64_t leaf_cache_hits{0};
    uint64_t leaf_cache_misses{0};
    uint64_t leaf_cache_evictions{0};
    uint64_t overlay_node_hits{0};
    uint64_t overlay_leaf_hits{0};
    uint64_t node_db_reads{0};
    uint64_t leaf_db_reads{0};
    /** Final node/leaf operations submitted to the database. */
    uint64_t node_writes{0};
    uint64_t leaf_writes{0};
    /** Logical per-block operations before cross-block coalescing. */
    uint64_t node_write_requests{0};
    uint64_t leaf_write_requests{0};
    uint64_t node_writes_coalesced{0};
    uint64_t leaf_writes_coalesced{0};
    uint64_t leaf_create_spend_elisions{0};
    uint64_t write_batches{0};
    uint64_t sync_batches{0};
    uint64_t write_stalls{0};
    uint64_t overlay_flushes{0};
    uint64_t overlay_budget_flushes{0};
    uint64_t overlay_durability_flushes{0};
    uint64_t overlay_record_flushes{0};
    uint64_t durability_barriers{0};
    uint64_t overlay_blocks_flushed{0};
    uint64_t overlay_budget_bytes{0};
    uint64_t overlay_peak_bytes{0};
    uint64_t overlay_bytes{0};
    uint64_t overlay_nodes{0};
    uint64_t overlay_leaves{0};
    uint64_t overlay_undos{0};
    uint64_t overlay_erased_undos{0};
    int logical_height{-1};
    int flushed_height{-1};
    int durable_height{-1};
    uint64_t max_durable_gap{0};
    uint64_t apply_calls{0};
    uint64_t apply_total_us{0};
    uint64_t apply_max_us{0};
    uint64_t modify_calls{0};
    uint64_t modify_total_us{0};
    uint64_t modify_max_us{0};
    uint64_t proof_calls{0};
    uint64_t proof_failures{0};
    uint64_t proof_total_us{0};
    uint64_t proof_max_us{0};
    uint64_t proof_p50_us{0};
    uint64_t proof_p95_us{0};
    uint64_t db_write_total_us{0};
    uint64_t db_write_max_us{0};
    uint64_t db_write_p50_us{0};
    uint64_t db_write_p95_us{0};
    uint64_t disk_bytes{0};
    uint64_t db_memory_bytes{0};
    uint64_t leveldb_files{0};
    uint64_t leveldb_table_bytes{0};
    uint64_t compaction_total_us{0};
    uint64_t compaction_read_bytes{0};
    uint64_t compaction_write_bytes{0};
    uint64_t record_calls{0};
    uint64_t record_total_us{0};
    uint64_t record_max_us{0};
    uint64_t hash_all_calls{0};
    uint64_t hash_all_nodes{0};
    uint64_t hash_all_total_us{0};
    uint64_t hash_all_max_us{0};
};

/**
 * Durable Forest storage with per-node records and per-block undo.
 *
 * With write_back_bytes == 0, a LevelDB write batch atomically commits every
 * block's changed nodes, leaf lookups, undo data, and Forest tip marker. A
 * nonzero write-back budget coalesces those records across blocks and flushes
 * them atomically at the budget or an explicit durability barrier. The
 * BaseIndex database has a separate marker; UtreexoIndex reconciles the two
 * markers on startup.
 */
class ForestStore
{
private:
    class Impl;
    std::unique_ptr<Impl> m_impl;

public:
    static constexpr uint32_t STORAGE_FORMAT{3};
    static constexpr size_t DEFAULT_UNDO_RETENTION{576};

    ForestStore(const fs::path& path, size_t cache_size, bool memory = false, bool wipe = false,
                size_t undo_retention = DEFAULT_UNDO_RETENTION,
                size_t write_back_bytes = 0, size_t leaf_cache_bytes = 0);
    ~ForestStore();

    /** Load metadata and root records without materializing the Forest. */
    util::Expected<void, std::string> Load();

    /** Durably flush all preceding Forest updates before another store publishes their tip. */
    util::Expected<void, std::string> Flush();

    const kernel::utreexo::Stump& GetStump() const;
    uint64_t GetNumLeaves() const;
    const uint256& GetBlockHash() const;
    int GetHeight() const;
    bool IsRecording() const;
    uint64_t NodeCount() const;
    uint64_t LeafCount() const;
    size_t UndoCount() const;
    size_t CachedNodeCount() const;
    size_t NodeCacheCapacity() const;
    size_t CachedLeafCount() const;
    size_t LeafCacheCapacity() const;
    ForestStoreStats GetStats() const;

    util::Expected<kernel::utreexo::Proof, ForestError> Prove(
        std::span<const kernel::utreexo::Hash> leaves) const;

    /** Resolve only canonical fixed-row leaf targets without reading proof siblings. */
    util::Expected<std::vector<uint64_t>, ForestError> GetLeafPositions(
        std::span<const kernel::utreexo::Hash> leaves) const;

    /** Enter deferred-hashing mode from the current fully hashed Forest. */
    util::Expected<void, std::string> StartRecording();

    /** Atomically record one block's topology and leaf-position changes without proofs. */
    util::Expected<void, std::string> Record(
        const uint256& block_hash,
        int height,
        std::span<const kernel::utreexo::Hash> deletions,
        std::span<const kernel::utreexo::Hash> additions);

    /** Rehash every live interior node and durably switch to normal proof-producing mode. */
    util::Expected<void, std::string> FinishRecording();

    /** Generate the deletion proof and atomically apply one block. */
    util::Expected<kernel::utreexo::Proof, std::string> Apply(
        const uint256& block_hash,
        int height,
        std::span<const kernel::utreexo::Hash> deletions,
        std::span<const kernel::utreexo::Hash> additions);

    /** Atomically restore the state immediately before the current block. */
    util::Expected<void, std::string> Rewind(const uint256& expected_block_hash);

    /**
     * Drop undo older than the configured window behind a safely committed
     * BaseIndex marker. Undo after that marker is always retained.
     */
    util::Expected<void, std::string> PruneUndo(
        const uint256& committed_block_hash, int committed_height);
};

} // namespace node::utreexo

#endif // BITCOIN_NODE_UTREEXO_FOREST_STORE_H
