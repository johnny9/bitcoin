// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#ifndef BITCOIN_KERNEL_UTREEXO_ASSUME_H
#define BITCOIN_KERNEL_UTREEXO_ASSUME_H

#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/stump.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/expected.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace kernel::utreexo {

inline constexpr std::string_view ASSUME_STATE_FORMAT{"utreexo-assume-state"};
inline constexpr uint32_t ASSUME_STATE_VERSION{1};
inline constexpr std::string_view COMPATIBILITY_PROFILE{"floresta-4056f7ec"};

enum class AssumeStateError {
    INVALID_HEIGHT,
    INVALID_GENESIS,
    INVALID_BLOCK,
    INVALID_CHAINWORK,
    INVALID_PROFILE,
    INVALID_STUMP,
};

std::string_view AssumeStateErrorString(AssumeStateError error);

/**
 * Trusted compact accumulator state after a named active-chain block.
 *
 * This is sufficient for a proof-consuming client. It deliberately does not
 * contain the Forest topology or leaf-position map needed to produce proofs.
 */
struct AssumeState {
    ChainType network{ChainType::MAIN};
    uint256 genesis_block_hash;
    std::string profile{COMPATIBILITY_PROFILE};
    int height{0};
    uint256 block_hash;
    uint256 chainwork;
    Stump stump;

    /** Canonical binary commitment preimage for cross-client manifests. */
    util::Expected<std::vector<unsigned char>, AssumeStateError> Serialize() const;

    /** Tagged SHA-512/256 identifier of the canonical assumed state. */
    util::Expected<Hash, AssumeStateError> StateId() const;
};

} // namespace kernel::utreexo

#endif // BITCOIN_KERNEL_UTREEXO_ASSUME_H
