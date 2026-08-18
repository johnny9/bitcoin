// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#ifndef BITCOIN_INDEX_UTREEXOINDEX_H
#define BITCOIN_INDEX_UTREEXOINDEX_H

#include <index/base.h>
#include <interfaces/chain.h>
#include <kernel/utreexo/hash.h>
#include <node/utreexo/forest.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

class CBlockIndex;

inline constexpr const char* DEFAULT_UTREEXO_MODE{"0"};

struct UtreexoState {
    uint64_t num_leaves{0};
    std::vector<kernel::utreexo::Hash> roots;

    bool operator==(const UtreexoState&) const = default;
};

/**
 * Index validated blocks into the Utreexo accumulator and retain the Stump at
 * every indexed block. This root-only mode does not generate or serve proofs.
 */
class UtreexoIndex final : public BaseIndex
{
private:
    std::unique_ptr<BaseIndex::DB> m_db;
    node::utreexo::Forest m_forest;
    uint256 m_current_block_hash;

    bool RebuildForest(const std::optional<interfaces::BlockRef>& block);
    bool AllowPrune() const override { return true; }

protected:
    bool CustomInit(const std::optional<interfaces::BlockRef>& block) override;
    bool CustomCommit(CDBBatch& batch) override;
    bool CustomAppend(const interfaces::BlockInfo& block) override;
    bool CustomRemove(const interfaces::BlockInfo& block) override;
    BaseIndex::DB& GetDB() const override { return *m_db; }

public:
    explicit UtreexoIndex(std::unique_ptr<interfaces::Chain> chain, size_t n_cache_size,
                          bool f_memory = false, bool f_wipe = false);

    interfaces::Chain::NotifyOptions CustomOptions() override;

    std::optional<UtreexoState> LookUpState(const CBlockIndex& block_index) const;
};

extern std::unique_ptr<UtreexoIndex> g_utreexo_index;

#endif // BITCOIN_INDEX_UTREEXOINDEX_H
