// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#ifndef BITCOIN_NODE_UTREEXO_BLOCK_DELTA_H
#define BITCOIN_NODE_UTREEXO_BLOCK_DELTA_H

#include <kernel/utreexo/leaf.h>
#include <uint256.h>
#include <util/expected.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <string_view>
#include <vector>

class CBlock;
class CBlockUndo;

namespace node::utreexo {

struct BlockDelta {
    std::vector<kernel::utreexo::LeafData> deletions;
    std::vector<kernel::utreexo::LeafData> additions;
};

enum class BlockDeltaError {
    MALFORMED_BLOCK,
    MALFORMED_UNDO,
    MISSING_BLOCK_HASH,
    INVALID_COIN,
};

std::string_view BlockDeltaErrorString(BlockDeltaError error);

using BlockHashAtHeight = std::function<std::optional<uint256>(uint32_t)>;

/**
 * Derive the Utreexo leaf deletions and additions for one validated block.
 *
 * Same-block spends are omitted from both sides. Additions retain block/output
 * order and deletions retain transaction/input order. The resolver must return
 * the creating block hash on the branch ending in block_hash.
 */
util::Expected<BlockDelta, BlockDeltaError> ComputeBlockDelta(
    const CBlock& block,
    const CBlockUndo& undo,
    int height,
    const uint256& block_hash,
    const BlockHashAtHeight& block_hash_at_height);

} // namespace node::utreexo

#endif // BITCOIN_NODE_UTREEXO_BLOCK_DELTA_H
