// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#ifndef BITCOIN_KERNEL_UTREEXO_CHECKPOINT_H
#define BITCOIN_KERNEL_UTREEXO_CHECKPOINT_H

#include <kernel/utreexo/stump.h>
#include <uint256.h>
#include <util/chaintype.h>

#include <optional>
#include <span>

namespace kernel::utreexo {

/** A pinned, externally reproduced accumulator state used as an index safety gate. */
struct Checkpoint {
    int height{0};
    uint256 block_hash;
    Stump stump;

    bool operator==(const Checkpoint&) const = default;
};

/**
 * Return the checkpoint pinned by the current Floresta compatibility profile.
 * The signet checkpoint only applies to the default signet challenge.
 */
std::optional<Checkpoint> GetCompatibilityCheckpoint(
    ChainType chain_type, std::span<const unsigned char> signet_challenge = {});

} // namespace kernel::utreexo

#endif // BITCOIN_KERNEL_UTREEXO_CHECKPOINT_H
