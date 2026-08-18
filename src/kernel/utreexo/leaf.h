// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_KERNEL_UTREEXO_LEAF_H
#define BITCOIN_KERNEL_UTREEXO_LEAF_H

#include <kernel/utreexo/hash.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <uint256.h>

#include <cstdint>
#include <vector>

namespace kernel::utreexo {

/** The complete preimage committed to by a Utreexo leaf hash. */
struct LeafData {
    uint256 block_hash;
    COutPoint outpoint;
    uint32_t height{0};
    bool is_coinbase{false};
    uint64_t amount{0};
    CScript script_pub_key;

    uint32_t GetHeaderCode() const;
};

/** Serialize a full leaf preimage according to the Utreexo V1 profile. */
std::vector<unsigned char> SerializeLeaf(const LeafData& leaf);

/** Hash a full leaf preimage using the Utreexo V1 tagged hash. */
Hash HashLeaf(const LeafData& leaf);

/** Return whether a script is excluded from the Utreexo accumulator. */
bool IsUnspendable(const CScript& script);

} // namespace kernel::utreexo

#endif // BITCOIN_KERNEL_UTREEXO_LEAF_H
