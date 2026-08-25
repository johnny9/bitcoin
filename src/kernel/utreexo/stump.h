// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_KERNEL_UTREEXO_STUMP_H
#define BITCOIN_KERNEL_UTREEXO_STUMP_H

#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/proof.h>
#include <util/expected.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace kernel::utreexo {

inline constexpr uint64_t MAX_NUM_LEAVES{uint64_t{1} << 63};
inline constexpr size_t MAX_STUMP_ROOTS{64};

/**
 * Return the canonical fixed-63-row positions of the sibling hashes needed
 * for a proof. Targets may use either fixed-63-row or legacy dynamic-row
 * coordinates, matching Stump::Verify().
 */
util::Expected<std::vector<uint64_t>, Error> GetProofPositions(
    std::span<const uint64_t> targets, uint64_t num_leaves);

struct Stump {
    uint64_t num_leaves{0};
    std::vector<Hash> roots;

    bool operator==(const Stump&) const = default;

    /** Check the leaf-count/root-count invariant. */
    util::Expected<void, Error> Validate() const;

    /** Verify deletion hashes against this Stump. */
    util::Expected<void, Error> Verify(std::span<const Hash> deletions, const Proof& proof) const;

    /** Verify deletions, apply them, then append additions in order. */
    util::Expected<Stump, Error> Update(
        std::span<const Hash> deletions,
        std::span<const Hash> additions,
        const Proof& proof) const;

    /** Serialize as num_leaves, root count, then raw roots, all with fixed-width counts. */
    util::Expected<std::vector<unsigned char>, Error> Serialize() const;

    /** Tagged digest of the canonical serialized accumulator state. */
    util::Expected<Hash, Error> StateDigest() const;

    /** Deserialize the fixed-width internal format with root and shape bounds. */
    static util::Expected<Stump, Error> Deserialize(std::span<const unsigned char> data);
};

} // namespace kernel::utreexo

#endif // BITCOIN_KERNEL_UTREEXO_STUMP_H
