// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <kernel/utreexo/proof.h>
#include <kernel/utreexo/stump.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

using kernel::utreexo::Hash;

Hash ConsumeHash(FuzzedDataProvider& provider)
{
    const std::vector<unsigned char> bytes{provider.ConsumeBytes<unsigned char>(Hash{}.size())};
    Hash hash{};
    std::copy(bytes.begin(), bytes.end(), hash.begin());
    if (std::ranges::all_of(hash, [](unsigned char byte) { return byte == 0; })) hash[0] = 1;
    return hash;
}

} // namespace

FUZZ_TARGET(utreexo_stump)
{
    using namespace kernel::utreexo;

    const auto decoded_proof{Proof::Deserialize(buffer)};
    if (decoded_proof) {
        const auto encoded{decoded_proof->Serialize()};
        assert(encoded.has_value());
        const auto roundtrip{Proof::Deserialize(*encoded)};
        assert(roundtrip.has_value());
        assert(*roundtrip == *decoded_proof);
    }
    const auto decoded_stump{Stump::Deserialize(buffer)};
    if (decoded_stump) {
        const auto encoded{decoded_stump->Serialize()};
        assert(encoded.has_value());
        const auto roundtrip{Stump::Deserialize(*encoded)};
        assert(roundtrip.has_value());
        assert(*roundtrip == *decoded_stump);
    }

    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    std::vector<kernel::utreexo::Hash> initial;
    initial.reserve(32);
    for (size_t i{0}, count{provider.ConsumeIntegralInRange<size_t>(0, 32)}; i < count; ++i) {
        initial.push_back(ConsumeHash(provider));
    }
    const auto stump{Stump{}.Update({}, initial, {})};
    assert(stump.has_value());
    assert(stump->Validate().has_value());

    Proof proof;
    const size_t target_count{provider.ConsumeIntegralInRange<size_t>(0, 16)};
    proof.targets.reserve(target_count);
    for (size_t i{0}; i < target_count; ++i) proof.targets.push_back(provider.ConsumeIntegral<uint64_t>());
    const size_t proof_hash_count{provider.ConsumeIntegralInRange<size_t>(0, 32)};
    proof.hashes.reserve(proof_hash_count);
    for (size_t i{0}; i < proof_hash_count; ++i) proof.hashes.push_back(ConsumeHash(provider));

    std::vector<kernel::utreexo::Hash> deletions;
    deletions.reserve(target_count);
    for (size_t i{0}; i < target_count; ++i) deletions.push_back(ConsumeHash(provider));
    std::vector<kernel::utreexo::Hash> additions;
    const size_t addition_count{provider.ConsumeIntegralInRange<size_t>(0, 16)};
    additions.reserve(addition_count);
    for (size_t i{0}; i < addition_count; ++i) additions.push_back(ConsumeHash(provider));

    (void)stump->Verify(deletions, proof);
    const auto updated{stump->Update(deletions, additions, proof)};
    if (updated) assert(updated->Validate().has_value());
}
