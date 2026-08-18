// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <node/utreexo/wire.h>

#include <crypto/common.h>
#include <kernel/utreexo/leaf.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <vector>

namespace node::utreexo {

std::vector<uint256> PackPositions(std::span<const uint64_t> positions)
{
    if (positions.empty()) return {};
    constexpr size_t POSITIONS_PER_HASH{uint256::size() / sizeof(uint64_t)};
    std::vector<uint256> packed((positions.size() + POSITIONS_PER_HASH - 1) /
                                POSITIONS_PER_HASH);
    size_t position{0};
    for (uint256& hash : packed) {
        for (size_t slot{0}; slot < POSITIONS_PER_HASH; ++slot) {
            const uint64_t value{position < positions.size() ? positions[position++] :
                                 std::numeric_limits<uint64_t>::max()};
            WriteLE64(hash.begin() + slot * sizeof(uint64_t), value);
        }
    }
    return packed;
}

util::Expected<std::vector<uint64_t>, std::string> UnpackPositions(
    std::span<const uint256> packed)
{
    constexpr size_t POSITIONS_PER_HASH{uint256::size() / sizeof(uint64_t)};
    if (packed.size() > (MAX_PROOF_HASHES + POSITIONS_PER_HASH - 1) / POSITIONS_PER_HASH) {
        return util::Unexpected{std::string{"too many packed Utreexo positions"}};
    }

    std::vector<uint64_t> positions;
    positions.reserve(std::min(MAX_PROOF_HASHES, packed.size() * POSITIONS_PER_HASH));
    bool padded{false};
    for (const uint256& hash : packed) {
        for (size_t slot{0}; slot < POSITIONS_PER_HASH; ++slot) {
            const uint64_t value{ReadLE64(hash.begin() + slot * sizeof(uint64_t))};
            if (value == std::numeric_limits<uint64_t>::max()) {
                padded = true;
            } else if (padded) {
                return util::Unexpected{std::string{"non-tail Utreexo position padding"}};
            } else {
                positions.push_back(value);
            }
        }
    }
    return positions;
}

bool ProofRequest::IsValid() const
{
    constexpr uint8_t known_mask{static_cast<uint8_t>(ProofRequestMask::ALL)};
    return (static_cast<uint8_t>(request_mask) & ~known_mask) == 0 &&
        proof_hash_bitmap.size() <= MAX_PROOF_BITMAP_BYTES &&
        leaf_bitmap.size() <= MAX_LEAF_BITMAP_BYTES;
}

namespace {

bool BitmapBit(const std::vector<uint8_t>& bitmap, size_t index)
{
    const size_t byte_index{index / 8};
    if (byte_index >= bitmap.size()) return false;
    return (bitmap[byte_index] & (uint8_t{1} << (index % 8))) != 0;
}

} // namespace

bool ProofRequest::RequestsProofHash(size_t index) const
{
    return RequestsAllProofHashes() || BitmapBit(proof_hash_bitmap, index);
}

bool ProofRequest::RequestsLeaf(size_t index) const
{
    return RequestsAllLeaves() || BitmapBit(leaf_bitmap, index);
}

CompactLeafData CompactLeafData::FromLeaf(const kernel::utreexo::LeafData& leaf)
{
    // Encoding every script verbatim is always reconstructable and avoids
    // relying on policy-standard witness or scriptSig shapes. Standard-script
    // compression is a bandwidth optimization, not a compatibility rule.
    return CompactLeafData{
        .header_code = leaf.GetHeaderCode(),
        .amount = leaf.amount,
        .script_kind = ScriptPubKeyKind::OTHER,
        .script_pub_key = leaf.script_pub_key,
    };
}

} // namespace node::utreexo
