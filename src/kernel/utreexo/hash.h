// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_KERNEL_UTREEXO_HASH_H
#define BITCOIN_KERNEL_UTREEXO_HASH_H

#include <array>
#include <span>
#include <string_view>

namespace kernel::utreexo {

using Hash = std::array<unsigned char, 32>;

/** Compute SHA-512/256(SHA-512(tag) || SHA-512(tag) || data). */
Hash TaggedHash(std::string_view tag, std::span<const unsigned char> data);

/** Compute an untagged Utreexo parent hash from its left and right children. */
Hash ParentHash(const Hash& left, const Hash& right);

} // namespace kernel::utreexo

#endif // BITCOIN_KERNEL_UTREEXO_HASH_H
