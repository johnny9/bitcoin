// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <test/data/utreexo_stump.json.h>

#include <crypto/hex_base.h>
#include <crypto/sha256.h>
#include <kernel/utreexo/proof.h>
#include <kernel/utreexo/stump.h>
#include <test/util/json.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <span>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

using kernel::utreexo::Error;
using kernel::utreexo::GetProofPositions;
using kernel::utreexo::Hash;
using kernel::utreexo::Proof;
using kernel::utreexo::Stump;

Hash ParseHash(const std::string& hex)
{
    const std::vector<unsigned char> bytes{ParseHex(hex)};
    BOOST_REQUIRE_EQUAL(bytes.size(), Hash{}.size());
    Hash hash;
    std::copy(bytes.begin(), bytes.end(), hash.begin());
    return hash;
}

Hash HashPreimage(uint8_t preimage)
{
    Hash hash;
    CSHA256().Write(&preimage, 1).Finalize(hash.data());
    return hash;
}

std::vector<Hash> ParseHashes(const UniValue& values)
{
    std::vector<Hash> hashes;
    hashes.reserve(values.size());
    for (const UniValue& value : values.getValues()) hashes.push_back(ParseHash(value.get_str()));
    return hashes;
}

std::vector<Hash> ParsePreimages(const UniValue& values)
{
    std::vector<Hash> hashes;
    hashes.reserve(values.size());
    for (const UniValue& value : values.getValues()) {
        hashes.push_back(HashPreimage(value.getInt<uint8_t>()));
    }
    return hashes;
}

std::vector<uint64_t> ParseTargets(const UniValue& values)
{
    std::vector<uint64_t> targets;
    targets.reserve(values.size());
    for (const UniValue& value : values.getValues()) targets.push_back(value.getInt<uint64_t>());
    return targets;
}

Stump BuildStump(std::span<const Hash> leaves)
{
    const auto result{Stump{}.Update({}, leaves, {})};
    BOOST_REQUIRE(result.has_value());
    return *result;
}

void CheckError(const auto& result, Error expected)
{
    BOOST_REQUIRE(!result.has_value());
    BOOST_CHECK_EQUAL(static_cast<int>(result.error()), static_cast<int>(expected));
}

} // namespace

BOOST_AUTO_TEST_SUITE(utreexo_stump_tests)

BOOST_AUTO_TEST_CASE(insertion_vectors)
{
    const UniValue vectors{read_json(json_tests::utreexo_stump)};
    BOOST_REQUIRE_EQUAL(vectors.size(), 1U);
    const UniValue& data{vectors[0]};
    BOOST_REQUIRE_EQUAL(data["profile"].get_str(), "rustreexo-0.6.0");
    BOOST_REQUIRE_EQUAL(data["floresta_commit"].get_str(), "4056f7ec9d1f3788be26c46996155ec2101e7774");

    for (const UniValue& test : data["insertion_tests"].getValues()) {
        const std::vector<Hash> leaves{ParsePreimages(test["leaf_preimages"])};
        const Stump stump{BuildStump(leaves)};
        BOOST_CHECK_EQUAL(stump.num_leaves, leaves.size());
        BOOST_CHECK(stump.roots == ParseHashes(test["expected_roots"]));
    }
}

BOOST_AUTO_TEST_CASE(proof_vectors)
{
    const UniValue vectors{read_json(json_tests::utreexo_stump)};
    BOOST_REQUIRE_EQUAL(vectors.size(), 1U);
    const UniValue& data{vectors[0]};
    for (const UniValue& test : data["proof_tests"].getValues()) {
        const Stump stump{
            .num_leaves = test["num_leaves"].getInt<uint64_t>(),
            .roots = ParseHashes(test["roots"]),
        };
        const Proof proof{
            .targets = ParseTargets(test["targets"]),
            .hashes = ParseHashes(test["proof_hashes"]),
        };
        const std::vector<Hash> deletions{ParsePreimages(test["target_preimages"])};
        BOOST_CHECK_EQUAL(stump.Verify(deletions, proof).has_value(), test["expected"].get_bool());
    }
}

BOOST_AUTO_TEST_CASE(deletion_vectors)
{
    const UniValue vectors{read_json(json_tests::utreexo_stump)};
    BOOST_REQUIRE_EQUAL(vectors.size(), 1U);
    const UniValue& data{vectors[0]};
    for (const UniValue& test : data["deletion_tests"].getValues()) {
        const std::vector<Hash> leaves{ParsePreimages(test["leaf_preimages"])};
        const Stump stump{BuildStump(leaves)};
        const std::vector<uint64_t> targets{ParseTargets(test["target_values"])};
        std::vector<Hash> deletions;
        deletions.reserve(targets.size());
        for (const uint64_t target : targets) {
            BOOST_REQUIRE_LT(target, leaves.size());
            deletions.push_back(leaves[target]);
        }
        const Proof proof{.targets = targets, .hashes = ParseHashes(test["proof_hashes"])};
        const auto updated{stump.Update(deletions, {}, proof)};
        BOOST_REQUIRE(updated.has_value());
        BOOST_CHECK_EQUAL(updated->num_leaves, stump.num_leaves);
        BOOST_CHECK(updated->roots == ParseHashes(test["expected_roots"]));
    }
}

BOOST_AUTO_TEST_CASE(fixed_position_compatibility)
{
    const Stump stump{
        .num_leaves = 8,
        .roots = {ParseHash("859dad99dda0f8d0adb71f87a8b509fdfa9a0c1ab048399ca7b0da9fd6b258f8")},
    };
    const std::vector<Hash> deletions{HashPreimage(0), HashPreimage(3), HashPreimage(7)};
    const std::vector<Hash> hashes{
        ParseHash("4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a"),
        ParseHash("9eec588c41d87b16b0ee226cb38da3864f9537632321d8be855a73d5616dcc73"),
    };

    BOOST_CHECK(stump.Verify(deletions, Proof{.targets = {0, 9, 11}, .hashes = hashes}).has_value());
    BOOST_CHECK(stump.Verify(deletions, Proof{
        .targets = {0, (uint64_t{1} << 63) + 1, (uint64_t{1} << 63) + 3},
        .hashes = hashes,
    }).has_value());

    const std::array<uint64_t, 3> dynamic_targets{0, 9, 11};
    const std::array<uint64_t, 3> fixed_targets{
        0, (uint64_t{1} << 63) + 1, (uint64_t{1} << 63) + 3};
    const auto dynamic_positions{GetProofPositions(dynamic_targets, stump.num_leaves)};
    const auto fixed_positions{GetProofPositions(fixed_targets, stump.num_leaves)};
    BOOST_REQUIRE(dynamic_positions.has_value());
    BOOST_REQUIRE(fixed_positions.has_value());
    BOOST_CHECK(*dynamic_positions == *fixed_positions);
    BOOST_CHECK_EQUAL(fixed_positions->size(), hashes.size());
}

BOOST_AUTO_TEST_CASE(serialization_roundtrip)
{
    const auto empty_bytes{Stump{}.Serialize()};
    BOOST_REQUIRE(empty_bytes.has_value());
    BOOST_CHECK_EQUAL(HexStr(*empty_bytes), "00000000000000000000000000000000");
    const auto empty_roundtrip{Stump::Deserialize(*empty_bytes)};
    BOOST_REQUIRE(empty_roundtrip.has_value());
    BOOST_CHECK(*empty_roundtrip == Stump{});

    std::vector<Hash> leaves;
    for (uint8_t i{0}; i < 8; ++i) leaves.push_back(HashPreimage(i));
    const Stump stump{BuildStump(leaves)};
    const auto stump_bytes{stump.Serialize()};
    BOOST_REQUIRE(stump_bytes.has_value());
    BOOST_CHECK_EQUAL(HexStr(*stump_bytes),
        "08000000000000000100000000000000"
        "b151a956139bb821d4effa34ea95c17560e0135d1e4661fc23cedc3af49dac42");
    const auto stump_roundtrip{Stump::Deserialize(*stump_bytes)};
    BOOST_REQUIRE(stump_roundtrip.has_value());
    BOOST_CHECK(*stump_roundtrip == stump);
    const auto state_digest{stump.StateDigest()};
    BOOST_REQUIRE(state_digest.has_value());
    BOOST_CHECK_EQUAL(HexStr(*state_digest),
        "31524a33e6647a29b037c9397735b963a3a8c82a0928cc3d107a5aa01fc27ed5");

    const Proof proof{
        .targets = {5, 3, 1},
        .hashes = {HashPreimage(0), HashPreimage(2)},
    };
    const auto proof_bytes{proof.Serialize()};
    BOOST_REQUIRE(proof_bytes.has_value());
    const auto proof_roundtrip{Proof::Deserialize(*proof_bytes)};
    BOOST_REQUIRE(proof_roundtrip.has_value());
    BOOST_CHECK(*proof_roundtrip == proof);
}

BOOST_AUTO_TEST_CASE(reject_invalid_encodings_and_proofs)
{
    CheckError(Stump::Deserialize({}), Error::TRUNCATED);
    CheckError(Proof::Deserialize({}), Error::TRUNCATED);

    auto stump_bytes{*Stump{}.Serialize()};
    stump_bytes.push_back(0);
    CheckError(Stump::Deserialize(stump_bytes), Error::TRAILING_DATA);

    const std::vector<unsigned char> proof_bytes{ParseHex(
        "0200000000000000"
        "0100000000000000"
        "0100000000000000"
        "0000000000000000")};
    CheckError(Proof::Deserialize(proof_bytes), Error::DUPLICATE_TARGET);
    CheckError(Proof{.targets = {1, 1}, .hashes = {}}.Serialize(), Error::DUPLICATE_TARGET);
    auto trailing_proof{*Proof{}.Serialize()};
    trailing_proof.push_back(0);
    CheckError(Proof::Deserialize(trailing_proof), Error::TRAILING_DATA);

    std::array<unsigned char, 16> oversized_stump{};
    oversized_stump[8] = 65;
    CheckError(Stump::Deserialize(oversized_stump), Error::TOO_MANY_ROOTS);
    std::array<unsigned char, 8> oversized_proof{};
    oversized_proof[0] = 0x43;
    oversized_proof[1] = 0x5f;
    CheckError(Proof::Deserialize(oversized_proof), Error::TOO_MANY_TARGETS);
    const std::vector<unsigned char> oversized_hashes{ParseHex(
        "0000000000000000"
        "81d0170000000000")};
    CheckError(Proof::Deserialize(oversized_hashes), Error::TOO_MANY_PROOF_HASHES);

    const Stump invalid_shape{.num_leaves = 3, .roots = {HashPreimage(0)}};
    CheckError(invalid_shape.Validate(), Error::INVALID_STUMP);
    const Stump overflow{.num_leaves = kernel::utreexo::MAX_NUM_LEAVES + 1, .roots = {HashPreimage(0)}};
    CheckError(overflow.Validate(), Error::LEAF_COUNT_OVERFLOW);

    const std::array<Hash, 1> one_leaf{HashPreimage(1)};
    const std::array<Hash, 1> empty_leaf{Hash{}};
    const Stump one{BuildStump(one_leaf)};
    CheckError(one.Verify({}, Proof{.targets = {0}, .hashes = {}}), Error::TARGET_COUNT_MISMATCH);
    CheckError(one.Verify(one_leaf, Proof{.targets = {1}, .hashes = {}}), Error::INVALID_TARGET);
    CheckError(one.Verify(empty_leaf, Proof{.targets = {0}, .hashes = {}}), Error::EMPTY_LEAF);
    CheckError(
        one.Verify(one_leaf, Proof{.targets = {0}, .hashes = {HashPreimage(2)}}),
        Error::PROOF_HASH_COUNT_MISMATCH);
    CheckError(
        one.Verify(std::array<Hash, 1>{HashPreimage(2)}, Proof{.targets = {0}, .hashes = {}}),
        Error::ROOT_MISMATCH);
    CheckError(one.Update({}, empty_leaf, {}), Error::EMPTY_LEAF);

    const Stump eight{
        .num_leaves = 8,
        .roots = {ParseHash("859dad99dda0f8d0adb71f87a8b509fdfa9a0c1ab048399ca7b0da9fd6b258f8")},
    };
    CheckError(eight.Verify(
        std::array<Hash, 2>{HashPreimage(3), HashPreimage(3)},
        Proof{.targets = {9, (uint64_t{1} << 63) + 1}, .hashes = {}}),
        Error::DUPLICATE_TARGET);
    CheckError(GetProofPositions(std::array<uint64_t, 1>{1}, 1), Error::INVALID_TARGET);
    CheckError(GetProofPositions(std::array<uint64_t, 2>{0, 0}, 1), Error::DUPLICATE_TARGET);
    CheckError(GetProofPositions({}, kernel::utreexo::MAX_NUM_LEAVES + 1),
               Error::LEAF_COUNT_OVERFLOW);

    const Stump full{
        .num_leaves = kernel::utreexo::MAX_NUM_LEAVES,
        .roots = {HashPreimage(1)},
    };
    CheckError(full.Update({}, one_leaf, {}), Error::LEAF_COUNT_OVERFLOW);
}

BOOST_AUTO_TEST_CASE(floresta_differential_vectors)
{
    const char* path{std::getenv("UTREEXO_DIFFERENTIAL_VECTORS")};
    if (path == nullptr) {
        BOOST_TEST_MESSAGE("UTREEXO_DIFFERENTIAL_VECTORS is unset; skipping generated Floresta vectors");
        BOOST_CHECK(true); // Suppress the warning for an opt-in test without assertions.
        return;
    }

    std::ifstream stream{path};
    BOOST_REQUIRE_MESSAGE(stream.is_open(), path);
    const std::string json{std::istreambuf_iterator<char>{stream}, std::istreambuf_iterator<char>{}};
    const UniValue tests{read_json(json)};
    BOOST_REQUIRE(!tests.empty());

    for (const UniValue& test : tests.getValues()) {
        const Stump parent{
            .num_leaves = test["parent_num_leaves"].getInt<uint64_t>(),
            .roots = ParseHashes(test["parent_roots"]),
        };
        const Proof proof{
            .targets = ParseTargets(test["targets"]),
            .hashes = ParseHashes(test["proof_hashes"]),
        };
        const std::vector<Hash> deletions{ParseHashes(test["deletions"])};
        const std::vector<Hash> additions{ParseHashes(test["additions"])};
        const auto updated{parent.Update(deletions, additions, proof)};
        if (!updated) BOOST_FAIL(kernel::utreexo::ErrorString(updated.error()));
        BOOST_CHECK_EQUAL(updated->num_leaves, test["expected_num_leaves"].getInt<uint64_t>());
        BOOST_CHECK(updated->roots == ParseHashes(test["expected_roots"]));
    }
}

BOOST_AUTO_TEST_SUITE_END()
