// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#ifndef BITCOIN_INDEX_UTREEXOINDEX_H
#define BITCOIN_INDEX_UTREEXOINDEX_H

#include <index/base.h>
#include <interfaces/chain.h>
#include <kernel/utreexo/checkpoint.h>
#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/leaf.h>
#include <kernel/utreexo/proof.h>
#include <node/utreexo/forest_store.h>
#include <node/utreexo/proof_store.h>
#include <primitives/transaction.h>
#include <sync.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/expected.h>
#include <util/time.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

class CBlockIndex;
class CDBBatch;

inline constexpr const char* DEFAULT_UTREEXO_MODE{"0"};
inline constexpr const char* UTREEXO_USER_AGENT_COMMENT{"utreexo"};
inline constexpr size_t UTREEXO_PROOF_RETENTION{288};
inline constexpr int64_t DEFAULT_UTREEXO_CACHE_MIB{512};
inline constexpr int64_t MIN_UTREEXO_CACHE_MIB{4};
inline constexpr int64_t MAX_UTREEXO_CACHE_MIB{16384};
inline constexpr int64_t DEFAULT_UTREEXO_WRITE_BACK_MIB{0};
inline constexpr int64_t DEFAULT_UTREEXO_LEAF_CACHE_MIB{0};

enum class UtreexoMode {
    ROOTS,
    BRIDGE,
    ARCHIVE,
};

struct UtreexoState {
    uint64_t num_leaves{0};
    std::vector<kernel::utreexo::Hash> roots;

    bool operator==(const UtreexoState&) const = default;
};

struct UtreexoBlockProof {
    uint256 block_hash;
    int height{0};
    UtreexoState parent_state;
    UtreexoState state;
    kernel::utreexo::Proof proof;
    std::vector<kernel::utreexo::LeafData> leaf_data;
};

struct UtreexoTxProof {
    uint256 block_hash;
    UtreexoState state;
    kernel::utreexo::Proof proof;
    std::vector<std::optional<kernel::utreexo::LeafData>> inputs;
};

struct UtreexoStorageInfo {
    bool recording{false};
    uint64_t nodes{0};
    uint64_t live_leaves{0};
    size_t cached_nodes{0};
    size_t cache_capacity{0};
    size_t cached_leaves{0};
    size_t leaf_cache_capacity{0};
    size_t retained_undo{0};
    uint64_t archive_bytes{0};
    uint64_t archived_proofs{0};
    node::utreexo::ForestStoreStats stats;
};

struct UtreexoPerformanceInfo {
    uint64_t blocks_processed{0};
    uint64_t additions_processed{0};
    uint64_t deletions_processed{0};
    double uptime_seconds{0};
    double blocks_per_second{0};
    double additions_per_second{0};
    double deletions_per_second{0};
    double db_growth_bytes_per_second{0};
    double average_block_ms{0};
    double average_delta_ms{0};
    double average_index_write_ms{0};
    uint64_t max_block_us{0};
    uint64_t max_delta_us{0};
    uint64_t max_index_write_us{0};
    uint64_t startup_rewound_blocks{0};
    uint64_t startup_replayed_blocks{0};
    int target_height{-1};
    int64_t eta_seconds{-1};
};

struct UtreexoProofServiceInfo {
    uint64_t requests{0};
    uint64_t served{0};
    uint64_t unavailable{0};
    uint64_t rate_limited{0};
    uint64_t bytes_served{0};
    uint64_t total_us{0};
    uint64_t max_us{0};
};

struct UtreexoProofRange {
    int first_height{0};
    int last_height{0};
};

/**
 * Index validated blocks into the Utreexo accumulator and retain the Stump at
 * every indexed block. Bridge mode additionally exposes current and retained
 * block proofs, archive mode retains every block proof, and roots mode keeps
 * proof serving disabled.
 */
class UtreexoIndex final : public BaseIndex
{
private:
    std::unique_ptr<BaseIndex::DB> m_db;
    std::unique_ptr<node::utreexo::ForestStore> m_forest;
    std::unique_ptr<node::utreexo::ProofStore> m_proof_store;
    const UtreexoMode m_mode;
    const std::optional<kernel::utreexo::Checkpoint> m_checkpoint;
    mutable Mutex m_mutex;
    bool m_checkpoint_verified GUARDED_BY(m_mutex){false};
    SteadyClock::time_point m_stats_started GUARDED_BY(m_mutex);
    SteadyClock::time_point m_window_started GUARDED_BY(m_mutex);
    uint64_t m_blocks_processed GUARDED_BY(m_mutex){0};
    uint64_t m_additions_processed GUARDED_BY(m_mutex){0};
    uint64_t m_deletions_processed GUARDED_BY(m_mutex){0};
    uint64_t m_block_total_us GUARDED_BY(m_mutex){0};
    uint64_t m_delta_total_us GUARDED_BY(m_mutex){0};
    uint64_t m_index_write_total_us GUARDED_BY(m_mutex){0};
    uint64_t m_block_max_us GUARDED_BY(m_mutex){0};
    uint64_t m_delta_max_us GUARDED_BY(m_mutex){0};
    uint64_t m_index_write_max_us GUARDED_BY(m_mutex){0};
    uint64_t m_window_blocks GUARDED_BY(m_mutex){0};
    uint64_t m_window_additions GUARDED_BY(m_mutex){0};
    uint64_t m_window_deletions GUARDED_BY(m_mutex){0};
    uint64_t m_window_block_us GUARDED_BY(m_mutex){0};
    uint64_t m_window_delta_us GUARDED_BY(m_mutex){0};
    uint64_t m_window_index_write_us GUARDED_BY(m_mutex){0};
    double m_last_blocks_per_second GUARDED_BY(m_mutex){0};
    double m_last_additions_per_second GUARDED_BY(m_mutex){0};
    double m_last_deletions_per_second GUARDED_BY(m_mutex){0};
    double m_last_db_growth_bytes_per_second GUARDED_BY(m_mutex){0};
    uint64_t m_last_db_bytes GUARDED_BY(m_mutex){0};
    node::utreexo::ForestStoreStats m_last_forest_stats GUARDED_BY(m_mutex);
    UtreexoProofServiceInfo m_proof_service GUARDED_BY(m_mutex);
    uint64_t m_startup_rewound_blocks GUARDED_BY(m_mutex){0};
    uint64_t m_startup_replayed_blocks GUARDED_BY(m_mutex){0};
    std::atomic<bool> m_proof_ready{false};

    bool ReconcileForest(const std::optional<interfaces::BlockRef>& block);
    bool EnsureRecordMode() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool PruneRecoveryRecords(CDBBatch& batch, const uint256& committed_hash,
                              int committed_height) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool ValidateCheckpoint(const std::optional<interfaces::BlockRef>& block)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void LatchCheckpointFailure(std::string reason, int height, const uint256& block_hash,
                                const UtreexoState& state) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void ResetPerformance() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void MaybeLogPerformance(int height) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool AllowPrune() const override { return true; }

protected:
    bool CustomInit(const std::optional<interfaces::BlockRef>& block) override;
    bool CustomCommit(CDBBatch& batch) override;
    bool CustomAppend(const interfaces::BlockInfo& block) override;
    bool CustomRemove(const interfaces::BlockInfo& block) override;
    BaseIndex::DB& GetDB() const override { return *m_db; }

public:
    explicit UtreexoIndex(std::unique_ptr<interfaces::Chain> chain, size_t n_cache_size,
                          ChainType chain_type, bool f_memory = false, bool f_wipe = false,
                          UtreexoMode mode = UtreexoMode::ROOTS,
                          std::span<const unsigned char> signet_challenge = {},
                          std::optional<kernel::utreexo::Checkpoint> checkpoint_override = std::nullopt,
                          size_t write_back_bytes = 0, size_t leaf_cache_bytes = 0);

    interfaces::Chain::NotifyOptions CustomOptions() override;

    bool IsBridge() const { return m_mode == UtreexoMode::BRIDGE || m_mode == UtreexoMode::ARCHIVE; }
    bool IsArchive() const { return m_mode == UtreexoMode::ARCHIVE; }
    bool IsCheckpointVerified() const;
    /** Lock-free relay hint; exact proof requests still use CanServeProofs(). */
    bool IsProofReady() const { return m_proof_ready.load(); }
    bool CanServeProofs() const;
    bool CanServeArchiveProofs() const;
    /** Publicly guaranteed active-chain proof range, if at least one proof is available. */
    std::optional<UtreexoProofRange> GetProofRange() const;
    const std::optional<kernel::utreexo::Checkpoint>& GetCheckpoint() const { return m_checkpoint; }
    std::optional<uint256> GetCurrentBlockHash() const;
    std::optional<UtreexoState> GetCurrentState() const;
    UtreexoStorageInfo GetStorageInfo() const;
    UtreexoPerformanceInfo GetPerformanceInfo() const;
    UtreexoProofServiceInfo GetProofServiceInfo() const;
    void RecordProofServed(uint64_t bytes, uint64_t elapsed_us);
    void RecordProofUnavailable();
    void RecordProofRateLimited();
    std::optional<UtreexoState> LookUpState(const CBlockIndex& block_index) const;
    std::optional<UtreexoBlockProof> LookUpProof(const CBlockIndex& block_index) const;
    util::Expected<UtreexoTxProof, std::string> ProveTransaction(
        const CTransaction& tx, bool include_proof_hashes = true,
        bool try_forest_lock = false) const;
};

extern std::unique_ptr<UtreexoIndex> g_utreexo_index;

#endif // BITCOIN_INDEX_UTREEXOINDEX_H
