// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#ifndef BITCOIN_NODE_UTREEXO_FOREST_H
#define BITCOIN_NODE_UTREEXO_FOREST_H

#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/stump.h>
#include <util/expected.h>

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <string_view>

namespace node::utreexo {

enum class ForestError {
    EMPTY_LEAF,
    MISSING_LEAF,
    DUPLICATE_LEAF,
    LEAF_COUNT_OVERFLOW,
};

std::string_view ForestErrorString(ForestError error);

/**
 * Correctness-first, in-memory Utreexo Forest.
 *
 * Nodes use the stable 63-row position space used by the Utreexo wire profile.
 * Empty subtrees are omitted from m_nodes, while m_positions maps each live leaf
 * hash to its original leaf position. Keeping original positions is sufficient:
 * deleting a sibling promotes a hash in the commitment, but does not move the
 * underlying leaf slot.
 *
 * This implementation intentionally optimizes for simple, auditable root
 * calculation. The disk-backed Forest milestone will replace its storage
 * backend without changing its externally visible Stump.
 */
class Forest
{
private:
    std::map<uint64_t, kernel::utreexo::Hash> m_nodes;
    std::map<kernel::utreexo::Hash, uint64_t> m_positions;
    kernel::utreexo::Stump m_stump;

    kernel::utreexo::Hash GetNode(uint64_t position) const;
    void SetNode(uint64_t position, const kernel::utreexo::Hash& hash);
    void RefreshRoots();

public:
    const kernel::utreexo::Stump& GetStump() const { return m_stump; }
    size_t NodeCount() const { return m_nodes.size(); }
    size_t LeafCount() const { return m_positions.size(); }

    void Clear();

    /** Delete the named leaves, then append additions in the supplied order. */
    util::Expected<void, ForestError> Modify(
        std::span<const kernel::utreexo::Hash> deletions,
        std::span<const kernel::utreexo::Hash> additions);
};

} // namespace node::utreexo

#endif // BITCOIN_NODE_UTREEXO_FOREST_H
