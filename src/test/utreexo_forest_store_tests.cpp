// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <crypto/sha256.h>
#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/stump.h>
#include <node/utreexo/forest.h>
#include <node/utreexo/forest_store.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/byte_units.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

kernel::utreexo::Hash LeafHash(uint8_t value)
{
    kernel::utreexo::Hash hash;
    CSHA256().Write(&value, 1).Finalize(hash.data());
    return hash;
}

uint256 BlockHash(uint8_t value)
{
    uint256 hash;
    hash.begin()[0] = value;
    return hash;
}

kernel::utreexo::Hash ParseHash(const std::string& hex)
{
    const std::vector<unsigned char> bytes{ParseHex(hex)};
    BOOST_REQUIRE_EQUAL(bytes.size(), kernel::utreexo::Hash{}.size());
    kernel::utreexo::Hash hash;
    std::copy(bytes.begin(), bytes.end(), hash.begin());
    return hash;
}

std::vector<kernel::utreexo::Hash> ParseHashes(const UniValue& values)
{
    std::vector<kernel::utreexo::Hash> hashes;
    hashes.reserve(values.size());
    for (const UniValue& value : values.getValues()) hashes.push_back(ParseHash(value.get_str()));
    return hashes;
}

std::vector<uint64_t> ParseTargets(const UniValue& values)
{
    std::vector<uint64_t> targets;
    targets.reserve(values.size());
    for (const UniValue& value : values.getValues()) targets.push_back(value.getInt<uint64_t>());
    return targets;
}

} // namespace

BOOST_AUTO_TEST_SUITE(utreexo_forest_store_tests)

BOOST_FIXTURE_TEST_CASE(persist_prove_and_rewind, BasicTestingSetup)
{
    const fs::path path{m_path_root / "forest_store"};
    std::vector<kernel::utreexo::Hash> leaves;
    for (uint8_t value{0}; value < 16; ++value) leaves.push_back(LeafHash(value));
    const std::array<kernel::utreexo::Hash, 3> deletions{leaves[1], leaves[6], leaves[3]};
    const std::array<kernel::utreexo::Hash, 2> additions{LeafHash(100), LeafHash(101)};
    const uint256 first_hash{BlockHash(1)};
    const uint256 second_hash{BlockHash(2)};
    const uint256 replacement_hash{BlockHash(3)};

    kernel::utreexo::Stump first_state;
    kernel::utreexo::Stump second_state;
    {
        node::utreexo::ForestStore store{path, 1_MiB, /*memory=*/false, /*wipe=*/true};
        BOOST_REQUIRE(store.Load().has_value());
        BOOST_CHECK_EQUAL(store.GetHeight(), -1);

        const auto first_proof{store.Apply(first_hash, 0, {}, leaves)};
        BOOST_REQUIRE(first_proof.has_value());
        BOOST_CHECK(first_proof->targets.empty());
        first_state = store.GetStump();

        const auto second_proof{store.Apply(second_hash, 1, deletions, additions)};
        BOOST_REQUIRE(second_proof.has_value());
        BOOST_REQUIRE(first_state.Verify(deletions, *second_proof).has_value());
        const auto expected{first_state.Update(deletions, additions, *second_proof)};
        BOOST_REQUIRE(expected.has_value());
        BOOST_CHECK(store.GetStump() == *expected);
        second_state = store.GetStump();
        BOOST_CHECK(store.GetBlockHash() == second_hash);
        BOOST_CHECK_EQUAL(store.GetHeight(), 1);
        BOOST_CHECK_EQUAL(store.LeafCount(), leaves.size() - deletions.size() + additions.size());
    }

    {
        node::utreexo::ForestStore store{path, 1_MiB};
        BOOST_REQUIRE(store.Load().has_value());
        BOOST_CHECK(store.GetBlockHash() == second_hash);
        BOOST_CHECK(store.GetStump() == second_state);

        const auto live_proof{store.Prove(std::array{leaves[2], additions[0]})};
        BOOST_REQUIRE(live_proof.has_value());
        BOOST_REQUIRE(store.GetStump().Verify(std::array{leaves[2], additions[0]}, *live_proof).has_value());
        const auto missing_proof{
            store.Prove(std::array<kernel::utreexo::Hash, 1>{leaves[1]})};
        BOOST_REQUIRE(!missing_proof.has_value());
        BOOST_CHECK_EQUAL(static_cast<int>(missing_proof.error()),
                          static_cast<int>(node::utreexo::ForestError::MISSING_LEAF));

        BOOST_REQUIRE(!store.Rewind(replacement_hash).has_value());
        BOOST_CHECK(store.GetStump() == second_state);
        BOOST_REQUIRE(store.Rewind(second_hash).has_value());
        BOOST_CHECK(store.GetBlockHash() == first_hash);
        BOOST_CHECK_EQUAL(store.GetHeight(), 0);
        BOOST_CHECK(store.GetStump() == first_state);

        const auto replacement{store.Apply(replacement_hash, 1, deletions, additions)};
        BOOST_REQUIRE(replacement.has_value());
        BOOST_CHECK(store.GetStump() == second_state);
    }

    node::utreexo::ForestStore restarted{path, 1_MiB};
    BOOST_REQUIRE(restarted.Load().has_value());
    BOOST_CHECK(restarted.GetBlockHash() == replacement_hash);
    BOOST_CHECK(restarted.GetStump() == second_state);
}

BOOST_FIXTURE_TEST_CASE(floresta_differential_reopen, BasicTestingSetup)
{
    const char* fixture_path{std::getenv("UTREEXO_DIFFERENTIAL_VECTORS")};
    if (fixture_path == nullptr) {
        BOOST_TEST_MESSAGE("UTREEXO_DIFFERENTIAL_VECTORS is unset; skipping generated Floresta vectors");
        BOOST_CHECK(true);
        return;
    }

    std::ifstream stream{fixture_path};
    BOOST_REQUIRE_MESSAGE(stream.is_open(), fixture_path);
    const std::string json{std::istreambuf_iterator<char>{stream}, std::istreambuf_iterator<char>{}};
    const UniValue tests{read_json(json)};
    BOOST_REQUIRE(!tests.empty());

    const fs::path path{m_path_root / "floresta_differential_store"};
    auto store{std::make_unique<node::utreexo::ForestStore>(
        path, 1_MiB, /*memory=*/false, /*wipe=*/true)};
    BOOST_REQUIRE(store->Load().has_value());

    int height{0};
    for (const UniValue& test : tests.getValues()) {
        BOOST_CHECK_EQUAL(store->GetStump().num_leaves,
                          test["parent_num_leaves"].getInt<uint64_t>());
        BOOST_CHECK(store->GetStump().roots == ParseHashes(test["parent_roots"]));

        const std::vector<kernel::utreexo::Hash> deletions{ParseHashes(test["deletions"])};
        const auto applied{store->Apply(
            BlockHash(static_cast<uint8_t>(height + 1)), height, deletions,
            ParseHashes(test["additions"]))};
        if (!applied) BOOST_FAIL(applied.error());
        BOOST_CHECK(applied->targets == ParseTargets(test["targets"]));
        BOOST_CHECK(applied->hashes == ParseHashes(test["proof_hashes"]));
        BOOST_CHECK_EQUAL(store->GetStump().num_leaves,
                          test["expected_num_leaves"].getInt<uint64_t>());
        BOOST_CHECK(store->GetStump().roots == ParseHashes(test["expected_roots"]));

        // Reconstruct all pointers and leaf lookups from persisted per-node
        // records before processing the next Floresta transition.
        store.reset();
        store = std::make_unique<node::utreexo::ForestStore>(path, 1_MiB);
        const auto loaded{store->Load()};
        if (!loaded) BOOST_FAIL(loaded.error());
        BOOST_CHECK_EQUAL(store->GetHeight(), height);
        BOOST_CHECK(store->GetBlockHash() == BlockHash(static_cast<uint8_t>(height + 1)));
        BOOST_CHECK(store->GetStump().roots == ParseHashes(test["expected_roots"]));
        ++height;
    }
}

BOOST_AUTO_TEST_SUITE_END()
