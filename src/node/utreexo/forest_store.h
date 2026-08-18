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

class CDBWrapper;

namespace node::utreexo {

/**
 * Durable Forest storage with per-node records and per-block undo.
 *
 * A LevelDB write batch atomically commits all changed nodes, leaf lookups,
 * undo data, and the Forest tip marker. The BaseIndex database has a separate
 * marker; UtreexoIndex reconciles the two markers on startup.
 */
class ForestStore
{
private:
    std::unique_ptr<CDBWrapper> m_db;
    Forest m_forest;
    uint256 m_block_hash;
    int m_height{-1};

    bool LoadNode(uint64_t id, uint64_t parent_id, std::shared_ptr<Forest::Node>& node,
                  std::string& error);
    void ClearDirty();

public:
    ForestStore(const fs::path& path, size_t cache_size, bool memory = false, bool wipe = false);
    ~ForestStore();

    /** Load and validate the complete current Forest from its node records. */
    util::Expected<void, std::string> Load();

    const kernel::utreexo::Stump& GetStump() const { return m_forest.GetStump(); }
    const uint256& GetBlockHash() const { return m_block_hash; }
    int GetHeight() const { return m_height; }
    size_t NodeCount() const { return m_forest.NodeCount(); }
    size_t LeafCount() const { return m_forest.LeafCount(); }

    util::Expected<kernel::utreexo::Proof, ForestError> Prove(
        std::span<const kernel::utreexo::Hash> leaves) const;

    /** Generate the deletion proof and atomically apply one block. */
    util::Expected<kernel::utreexo::Proof, std::string> Apply(
        const uint256& block_hash,
        int height,
        std::span<const kernel::utreexo::Hash> deletions,
        std::span<const kernel::utreexo::Hash> additions);

    /** Atomically restore the state immediately before the current block. */
    util::Expected<void, std::string> Rewind(const uint256& expected_block_hash);
};

} // namespace node::utreexo

#endif // BITCOIN_NODE_UTREEXO_FOREST_STORE_H
