// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <kernel/utreexo/hash.h>

#include <crypto/sha512.h>

#include <array>
#include <span>
#include <string_view>

namespace kernel::utreexo {
namespace {

void Write(CSHA512& hasher, std::span<const unsigned char> data)
{
    if (!data.empty()) hasher.Write(data.data(), data.size());
}

void Write(CSHA512_256& hasher, std::span<const unsigned char> data)
{
    if (!data.empty()) hasher.Write(data.data(), data.size());
}

} // namespace

Hash TaggedHash(std::string_view tag, std::span<const unsigned char> data)
{
    std::array<unsigned char, CSHA512::OUTPUT_SIZE> tag_hash;
    CSHA512 tag_hasher;
    Write(tag_hasher, {reinterpret_cast<const unsigned char*>(tag.data()), tag.size()});
    tag_hasher.Finalize(tag_hash.data());

    Hash result;
    CSHA512_256 hasher;
    Write(hasher, tag_hash);
    Write(hasher, tag_hash);
    Write(hasher, data);
    hasher.Finalize(result.data());
    return result;
}

Hash ParentHash(const Hash& left, const Hash& right)
{
    Hash result;
    CSHA512_256 hasher;
    Write(hasher, left);
    Write(hasher, right);
    hasher.Finalize(result.data());
    return result;
}

} // namespace kernel::utreexo
