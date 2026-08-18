// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <kernel/utreexo/proof.h>

#include <crypto/common.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace kernel::utreexo {
namespace {

class Reader
{
private:
    std::span<const unsigned char> m_data;
    size_t m_offset{0};

public:
    explicit Reader(std::span<const unsigned char> data) : m_data{data} {}

    bool ReadU64(uint64_t& value)
    {
        if (m_data.size() - m_offset < sizeof(value)) return false;
        value = ReadLE64(m_data.data() + m_offset);
        m_offset += sizeof(value);
        return true;
    }

    bool ReadHash(Hash& hash)
    {
        if (m_data.size() - m_offset < hash.size()) return false;
        std::copy_n(m_data.begin() + m_offset, hash.size(), hash.begin());
        m_offset += hash.size();
        return true;
    }

    bool Empty() const { return m_offset == m_data.size(); }
    size_t Remaining() const { return m_data.size() - m_offset; }
};

void AppendU64(std::vector<unsigned char>& output, uint64_t value)
{
    const size_t offset{output.size()};
    output.resize(offset + sizeof(value));
    WriteLE64(output.data() + offset, value);
}

void AppendHash(std::vector<unsigned char>& output, const Hash& hash)
{
    output.insert(output.end(), hash.begin(), hash.end());
}

} // namespace

std::string_view ErrorString(Error error)
{
    switch (error) {
    case Error::TRUNCATED: return "truncated Utreexo encoding";
    case Error::TRAILING_DATA: return "trailing data after Utreexo encoding";
    case Error::TOO_MANY_TARGETS: return "too many Utreexo proof targets";
    case Error::TOO_MANY_PROOF_HASHES: return "too many Utreexo proof hashes";
    case Error::TOO_MANY_ROOTS: return "too many Utreexo roots";
    case Error::INVALID_STUMP: return "invalid Utreexo Stump";
    case Error::INVALID_TARGET: return "Utreexo proof target is outside the forest";
    case Error::DUPLICATE_TARGET: return "duplicate Utreexo proof target";
    case Error::TARGET_COUNT_MISMATCH: return "Utreexo proof target and deletion counts differ";
    case Error::PROOF_HASH_COUNT_MISMATCH: return "unexpected number of Utreexo proof hashes";
    case Error::MISSING_SIBLING: return "Utreexo proof is missing a sibling";
    case Error::ROOT_MISMATCH: return "Utreexo proof does not match the Stump roots";
    case Error::EMPTY_LEAF: return "an all-zero Utreexo leaf hash is reserved for deletion";
    case Error::LEAF_COUNT_OVERFLOW: return "Utreexo leaf count exceeds the supported forest";
    }
    return "unknown Utreexo error";
}

util::Expected<std::vector<unsigned char>, Error> Proof::Serialize() const
{
    if (targets.size() > MAX_PROOF_TARGETS) return util::Unexpected{Error::TOO_MANY_TARGETS};
    if (hashes.size() > MAX_PROOF_HASHES) return util::Unexpected{Error::TOO_MANY_PROOF_HASHES};
    std::vector<uint64_t> sorted_targets{targets};
    std::sort(sorted_targets.begin(), sorted_targets.end());
    if (std::adjacent_find(sorted_targets.begin(), sorted_targets.end()) != sorted_targets.end()) {
        return util::Unexpected{Error::DUPLICATE_TARGET};
    }

    std::vector<unsigned char> output;
    output.reserve(16 + targets.size() * sizeof(uint64_t) + hashes.size() * Hash{}.size());
    AppendU64(output, targets.size());
    for (const uint64_t target : targets) AppendU64(output, target);
    AppendU64(output, hashes.size());
    for (const Hash& hash : hashes) AppendHash(output, hash);
    return output;
}

util::Expected<Proof, Error> Proof::Deserialize(std::span<const unsigned char> data)
{
    Reader reader{data};
    uint64_t target_count;
    if (!reader.ReadU64(target_count)) return util::Unexpected{Error::TRUNCATED};
    if (target_count > MAX_PROOF_TARGETS) return util::Unexpected{Error::TOO_MANY_TARGETS};
    if (target_count > reader.Remaining() / sizeof(uint64_t)) return util::Unexpected{Error::TRUNCATED};

    Proof proof;
    proof.targets.reserve(target_count);
    for (uint64_t i{0}; i < target_count; ++i) {
        uint64_t target;
        if (!reader.ReadU64(target)) return util::Unexpected{Error::TRUNCATED};
        proof.targets.push_back(target);
    }

    std::vector<uint64_t> sorted_targets{proof.targets};
    std::sort(sorted_targets.begin(), sorted_targets.end());
    if (std::adjacent_find(sorted_targets.begin(), sorted_targets.end()) != sorted_targets.end()) {
        return util::Unexpected{Error::DUPLICATE_TARGET};
    }

    uint64_t hash_count;
    if (!reader.ReadU64(hash_count)) return util::Unexpected{Error::TRUNCATED};
    if (hash_count > MAX_PROOF_HASHES) return util::Unexpected{Error::TOO_MANY_PROOF_HASHES};
    if (hash_count > reader.Remaining() / Hash{}.size()) return util::Unexpected{Error::TRUNCATED};
    proof.hashes.resize(hash_count);
    for (Hash& hash : proof.hashes) {
        if (!reader.ReadHash(hash)) return util::Unexpected{Error::TRUNCATED};
    }
    if (!reader.Empty()) return util::Unexpected{Error::TRAILING_DATA};
    return proof;
}

} // namespace kernel::utreexo
