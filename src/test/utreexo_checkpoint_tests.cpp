// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <test/data/utreexo_checkpoints.json.h>

#include <kernel/utreexo/checkpoint.h>
#include <kernel/utreexo/hash.h>
#include <test/util/json.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

std::vector<kernel::utreexo::Hash> ParseRoots(const UniValue& values)
{
    std::vector<kernel::utreexo::Hash> roots;
    roots.reserve(values.size());
    for (const UniValue& value : values.getValues()) {
        const std::vector<unsigned char> bytes{ParseHex(value.get_str())};
        BOOST_REQUIRE_EQUAL(bytes.size(), kernel::utreexo::Hash{}.size());
        kernel::utreexo::Hash hash;
        std::copy(bytes.begin(), bytes.end(), hash.begin());
        roots.push_back(hash);
    }
    return roots;
}

} // namespace

BOOST_AUTO_TEST_SUITE(utreexo_checkpoint_tests)

BOOST_AUTO_TEST_CASE(floresta_checkpoints)
{
    const std::vector<uint8_t> default_signet_challenge{ParseHex(
        "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae")};
    const UniValue data{read_json(json_tests::utreexo_checkpoints)};
    BOOST_REQUIRE_EQUAL(data.size(), 1U);
    const UniValue& fixture{data[0]};
    BOOST_CHECK_EQUAL(fixture["profile"].get_str(), "floresta-4056f7ec");
    BOOST_CHECK_EQUAL(fixture["floresta_commit"].get_str(),
                      "4056f7ec9d1f3788be26c46996155ec2101e7774");

    const UniValue& vectors{fixture["checkpoints"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 2U);
    for (const UniValue& test : vectors.getValues()) {
        const ChainType chain_type{test["network"].get_str() == "bitcoin" ?
                                       ChainType::MAIN : ChainType::SIGNET};
        const auto checkpoint{chain_type == ChainType::SIGNET ?
                                  kernel::utreexo::GetCompatibilityCheckpoint(
                                      chain_type, default_signet_challenge) :
                                  kernel::utreexo::GetCompatibilityCheckpoint(chain_type)};
        BOOST_REQUIRE(checkpoint);
        BOOST_CHECK_EQUAL(checkpoint->height, test["height"].getInt<int>());
        BOOST_CHECK(checkpoint->block_hash ==
                    uint256::FromHex(test["block_hash"].get_str()).value());
        BOOST_CHECK_EQUAL(checkpoint->stump.num_leaves,
                          test["num_leaves"].getInt<uint64_t>());
        BOOST_CHECK(checkpoint->stump.roots == ParseRoots(test["roots"]));
        BOOST_CHECK(checkpoint->stump.Validate().has_value());
    }

    BOOST_CHECK(!kernel::utreexo::GetCompatibilityCheckpoint(ChainType::TESTNET));
    BOOST_CHECK(!kernel::utreexo::GetCompatibilityCheckpoint(ChainType::TESTNET4));
    BOOST_CHECK(!kernel::utreexo::GetCompatibilityCheckpoint(ChainType::REGTEST));
    const std::vector<uint8_t> custom_signet_challenge{0x51};
    BOOST_CHECK(!kernel::utreexo::GetCompatibilityCheckpoint(
        ChainType::SIGNET, custom_signet_challenge));
}

BOOST_AUTO_TEST_SUITE_END()
