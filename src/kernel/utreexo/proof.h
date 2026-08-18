// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_KERNEL_UTREEXO_PROOF_H
#define BITCOIN_KERNEL_UTREEXO_PROOF_H

#include <kernel/utreexo/hash.h>
#include <util/expected.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace kernel::utreexo {

inline constexpr size_t MAX_PROOF_TARGETS{24'386};
inline constexpr size_t MAX_PROOF_HASHES{MAX_PROOF_TARGETS * 64};

enum class Error {
    TRUNCATED,
    TRAILING_DATA,
    TOO_MANY_TARGETS,
    TOO_MANY_PROOF_HASHES,
    TOO_MANY_ROOTS,
    INVALID_STUMP,
    INVALID_TARGET,
    DUPLICATE_TARGET,
    TARGET_COUNT_MISMATCH,
    PROOF_HASH_COUNT_MISMATCH,
    MISSING_SIBLING,
    ROOT_MISMATCH,
    EMPTY_LEAF,
    LEAF_COUNT_OVERFLOW,
};

std::string_view ErrorString(Error error);

struct Proof {
    std::vector<uint64_t> targets;
    std::vector<Hash> hashes;

    bool operator==(const Proof&) const = default;

    /** Serialize using the pinned internal format: u64 counts and fixed-width elements. */
    util::Expected<std::vector<unsigned char>, Error> Serialize() const;

    /** Deserialize the pinned internal format with allocation limits and exact consumption. */
    static util::Expected<Proof, Error> Deserialize(std::span<const unsigned char> data);
};

} // namespace kernel::utreexo

#endif // BITCOIN_KERNEL_UTREEXO_PROOF_H
