// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <node/utreexo/wire.h>

#include <kernel/utreexo/leaf.h>

#include <cstddef>
#include <cstdint>

namespace node::utreexo {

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
