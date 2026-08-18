// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <kernel/utreexo/leaf.h>

#include <crypto/sha512.h>
#include <kernel/utreexo/hash.h>
#include <serialize.h>
#include <streams.h>

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>
#include <vector>

namespace kernel::utreexo {
namespace {

constexpr std::string_view UTREEXO_V1_TAG{"UtreexoV1"};

const std::array<unsigned char, CSHA512::OUTPUT_SIZE>& UtreexoV1TagHash()
{
    static const auto tag_hash = [] {
        std::array<unsigned char, CSHA512::OUTPUT_SIZE> result;
        CSHA512()
            .Write(reinterpret_cast<const unsigned char*>(UTREEXO_V1_TAG.data()), UTREEXO_V1_TAG.size())
            .Finalize(result.data());
        return result;
    }();
    return tag_hash;
}

class LeafHashWriter
{
private:
    CSHA512_256 m_hasher;

public:
    LeafHashWriter()
    {
        const auto& tag_hash{UtreexoV1TagHash()};
        m_hasher.Write(tag_hash.data(), tag_hash.size());
        m_hasher.Write(tag_hash.data(), tag_hash.size());
    }

    void write(std::span<const std::byte> data)
    {
        if (!data.empty()) {
            m_hasher.Write(reinterpret_cast<const unsigned char*>(data.data()), data.size());
        }
    }

    template <typename T>
    LeafHashWriter& operator<<(const T& obj)
    {
        ::Serialize(*this, obj);
        return *this;
    }

    Hash Finalize()
    {
        Hash result;
        m_hasher.Finalize(result.data());
        return result;
    }
};

} // namespace

uint32_t LeafData::GetHeaderCode() const
{
    assert(height <= std::numeric_limits<uint32_t>::max() >> 1);
    return (height << 1) | is_coinbase;
}

std::vector<unsigned char> SerializeLeaf(const LeafData& leaf)
{
    std::vector<unsigned char> result;
    result.reserve(80 + GetSizeOfCompactSize(leaf.script_pub_key.size()) + leaf.script_pub_key.size());
    VectorWriter{result, 0, leaf.block_hash, leaf.outpoint, leaf.GetHeaderCode(), leaf.amount, leaf.script_pub_key};
    return result;
}

Hash HashLeaf(const LeafData& leaf)
{
    LeafHashWriter writer;
    ::SerializeMany(writer, leaf.block_hash, leaf.outpoint, leaf.GetHeaderCode(), leaf.amount, leaf.script_pub_key);
    return writer.Finalize();
}

bool IsUnspendable(const CScript& script)
{
    return script.IsUnspendable();
}

} // namespace kernel::utreexo
