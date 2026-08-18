// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <test/data/utreexo_stump.json.h>

#include <crypto/sha256.h>
#include <kernel/utreexo/hash.h>
#include <node/utreexo/forest.h>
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
#include <sstream>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

using kernel::utreexo::Hash;
using node::utreexo::Forest;
using node::utreexo::ForestError;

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

std::vector<uint64_t> ParseTargets(const UniValue& values)
{
    std::vector<uint64_t> targets;
    targets.reserve(values.size());
    for (const UniValue& value : values.getValues()) {
        targets.push_back(value.getInt<uint64_t>());
    }
    return targets;
}

std::string TargetsString(std::span<const uint64_t> targets)
{
    std::ostringstream output;
    for (const uint64_t target : targets) output << target << ' ';
    return output.str();
}

std::vector<Hash> ParsePreimages(const UniValue& values)
{
    std::vector<Hash> hashes;
    hashes.reserve(values.size());
    for (const UniValue& value : values.getValues()) hashes.push_back(HashPreimage(value.getInt<uint8_t>()));
    return hashes;
}

void CheckError(const auto& result, ForestError expected)
{
    BOOST_REQUIRE(!result.has_value());
    BOOST_CHECK_EQUAL(static_cast<int>(result.error()), static_cast<int>(expected));
}

} // namespace

BOOST_AUTO_TEST_SUITE(utreexo_forest_tests)

BOOST_AUTO_TEST_CASE(floresta_root_vectors)
{
    const UniValue vectors{read_json(json_tests::utreexo_stump)};
    BOOST_REQUIRE_EQUAL(vectors.size(), 1U);
    const UniValue& data{vectors[0]};
    BOOST_REQUIRE_EQUAL(data["profile"].get_str(), "rustreexo-0.6.0");
    BOOST_REQUIRE_EQUAL(data["floresta_commit"].get_str(), "4056f7ec9d1f3788be26c46996155ec2101e7774");

    for (const UniValue& test : data["insertion_tests"].getValues()) {
        Forest forest;
        const std::vector<Hash> leaves{ParsePreimages(test["leaf_preimages"])};
        BOOST_REQUIRE(forest.Modify({}, leaves).has_value());
        BOOST_CHECK_EQUAL(forest.GetStump().num_leaves, leaves.size());
        BOOST_CHECK(forest.GetStump().roots == ParseHashes(test["expected_roots"]));
    }

    for (const UniValue& test : data["deletion_tests"].getValues()) {
        Forest forest;
        const std::vector<Hash> leaves{ParsePreimages(test["leaf_preimages"])};
        BOOST_REQUIRE(forest.Modify({}, leaves).has_value());

        std::vector<Hash> deletions;
        for (const UniValue& target : test["target_values"].getValues()) {
            deletions.push_back(leaves.at(target.getInt<uint64_t>()));
        }
        BOOST_REQUIRE(forest.Modify(deletions, {}).has_value());
        BOOST_CHECK_EQUAL(forest.GetStump().num_leaves, leaves.size());
        BOOST_CHECK(forest.GetStump().roots == ParseHashes(test["expected_roots"]));
        BOOST_CHECK_EQUAL(forest.LeafCount(), leaves.size() - deletions.size());
    }
}

BOOST_AUTO_TEST_CASE(promoted_leaf_remains_deletable)
{
    const std::array<Hash, 4> leaves{
        HashPreimage(0), HashPreimage(1), HashPreimage(2), HashPreimage(3)};
    Forest forest;
    BOOST_REQUIRE(forest.Modify({}, leaves).has_value());
    BOOST_REQUIRE(forest.Modify(std::array<Hash, 1>{leaves[0]}, {}).has_value());
    BOOST_REQUIRE(forest.Modify(std::array<Hash, 1>{leaves[1]}, {}).has_value());
    BOOST_REQUIRE(forest.Modify(std::array<Hash, 1>{leaves[2]}, {}).has_value());
    BOOST_CHECK_EQUAL(forest.LeafCount(), 1U);
    BOOST_CHECK_EQUAL(forest.GetStump().roots.size(), 1U);
    BOOST_CHECK(forest.GetStump().roots.front() == leaves[3]);
}

BOOST_AUTO_TEST_CASE(reject_invalid_modifications_atomically)
{
    const Hash leaf{HashPreimage(1)};
    const Hash missing{HashPreimage(2)};
    Forest forest;
    BOOST_REQUIRE(forest.Modify({}, std::array<Hash, 1>{leaf}).has_value());
    const auto before{forest.GetStump()};

    CheckError(forest.Modify(std::array<Hash, 1>{missing}, {}), ForestError::MISSING_LEAF);
    CheckError(forest.Modify({}, std::array<Hash, 1>{leaf}), ForestError::DUPLICATE_LEAF);
    CheckError(forest.Modify({}, std::array<Hash, 1>{Hash{}}), ForestError::EMPTY_LEAF);
    BOOST_CHECK(forest.GetStump() == before);
}

BOOST_AUTO_TEST_CASE(reject_invalid_proof_requests)
{
    const Hash leaf{HashPreimage(1)};
    const Hash missing{HashPreimage(2)};
    Forest forest;
    BOOST_REQUIRE(forest.Modify({}, std::array<Hash, 1>{leaf}).has_value());

    CheckError(forest.Prove(std::array<Hash, 1>{missing}), ForestError::MISSING_LEAF);
    CheckError(forest.Prove(std::array<Hash, 2>{leaf, leaf}), ForestError::DUPLICATE_LEAF);
    CheckError(forest.Prove(std::array<Hash, 1>{Hash{}}), ForestError::EMPTY_LEAF);
}

BOOST_AUTO_TEST_CASE(floresta_differential_vectors)
{
    const char* path{std::getenv("UTREEXO_DIFFERENTIAL_VECTORS")};
    if (path == nullptr) {
        BOOST_TEST_MESSAGE("UTREEXO_DIFFERENTIAL_VECTORS is unset; skipping generated Floresta vectors");
        BOOST_CHECK(true);
        return;
    }

    std::ifstream stream{path};
    BOOST_REQUIRE_MESSAGE(stream.is_open(), path);
    const std::string json{std::istreambuf_iterator<char>{stream}, std::istreambuf_iterator<char>{}};
    const UniValue tests{read_json(json)};
    BOOST_REQUIRE(!tests.empty());

    Forest forest;
    size_t vector_index{0};
    for (const UniValue& test : tests.getValues()) {
        BOOST_CHECK_EQUAL(forest.GetStump().num_leaves,
                          test["parent_num_leaves"].getInt<uint64_t>());
        BOOST_CHECK(forest.GetStump().roots == ParseHashes(test["parent_roots"]));

        const std::vector<Hash> deletions{ParseHashes(test["deletions"])};
        const auto proof{forest.Prove(deletions)};
        if (!proof) BOOST_FAIL(node::utreexo::ForestErrorString(proof.error()));
        const std::vector<uint64_t> expected_targets{ParseTargets(test["targets"])};
        BOOST_CHECK_MESSAGE(proof->targets == expected_targets,
            "vector " << vector_index << ": got " << TargetsString(proof->targets)
                      << "expected " << TargetsString(expected_targets));
        BOOST_CHECK(proof->hashes == ParseHashes(test["proof_hashes"]));
        const auto verified{forest.GetStump().Verify(deletions, *proof)};
        if (!verified) BOOST_FAIL(kernel::utreexo::ErrorString(verified.error()));

        const auto modified{forest.Modify(
            deletions, ParseHashes(test["additions"]))};
        if (!modified) BOOST_FAIL(node::utreexo::ForestErrorString(modified.error()));
        BOOST_CHECK_EQUAL(forest.GetStump().num_leaves,
                          test["expected_num_leaves"].getInt<uint64_t>());
        BOOST_CHECK(forest.GetStump().roots == ParseHashes(test["expected_roots"]));
        ++vector_index;
    }
}

BOOST_AUTO_TEST_SUITE_END()
