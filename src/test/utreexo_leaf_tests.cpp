// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <test/data/utreexo_leaf.json.h>

#include <crypto/sha256.h>
#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/leaf.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/json.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(utreexo_leaf_tests)

BOOST_AUTO_TEST_CASE(leaf_vectors)
{
    const UniValue data{read_json(json_tests::utreexo_leaf)};
    BOOST_REQUIRE_EQUAL(data.size(), 13U);
    BOOST_REQUIRE_EQUAL(data[0]["profile"].get_str(), "utreexo-v1-draft-2026-08-17");
    BOOST_REQUIRE_EQUAL(data[0]["tag"].get_str(), "UtreexoV1");
    BOOST_REQUIRE_EQUAL(data[0]["floresta_commit"].get_str(), "4056f7ec9d1f3788be26c46996155ec2101e7774");

    for (size_t i{1}; i < data.size(); ++i) {
        const UniValue& test{data[i]};
        const std::string name{test["name"].get_str()};
        const auto block_hash{uint256::FromHex(test["block_hash"].get_str())};
        const auto txid{Txid::FromHex(test["txid"].get_str())};
        BOOST_REQUIRE_MESSAGE(block_hash.has_value(), name);
        BOOST_REQUIRE_MESSAGE(txid.has_value(), name);

        std::vector<unsigned char> script_bytes;
        if (test.exists("script_pub_key")) {
            script_bytes = ParseHex(test["script_pub_key"].get_str());
        } else {
            const UniValue& repeat{test["script_repeat"]};
            const std::vector<unsigned char> repeated_byte{ParseHex(repeat["byte"].get_str())};
            BOOST_REQUIRE_EQUAL(repeated_byte.size(), 1U);
            script_bytes.assign(repeat["count"].getInt<size_t>(), repeated_byte.front());
        }
        const kernel::utreexo::LeafData leaf{
            .block_hash = *block_hash,
            .outpoint = COutPoint{*txid, test["vout"].getInt<uint32_t>()},
            .height = test["height"].getInt<uint32_t>(),
            .is_coinbase = test["coinbase"].get_bool(),
            .amount = test["amount"].getInt<uint64_t>(),
            .script_pub_key = CScript{script_bytes.begin(), script_bytes.end()},
        };

        const std::vector<unsigned char> serialized{kernel::utreexo::SerializeLeaf(leaf)};
        const kernel::utreexo::Hash leaf_hash{kernel::utreexo::HashLeaf(leaf)};
        std::array<unsigned char, CSHA256::OUTPUT_SIZE> serialized_hash;
        CSHA256().Write(serialized.data(), serialized.size()).Finalize(serialized_hash.data());
        BOOST_CHECK_EQUAL(serialized.size(), test["serialized_size"].getInt<size_t>());
        BOOST_CHECK_EQUAL(HexStr(serialized_hash), test["serialized_sha256"].get_str());
        if (test.exists("serialized")) {
            BOOST_CHECK_EQUAL(HexStr(serialized), test["serialized"].get_str());
        }
        BOOST_CHECK_EQUAL(HexStr(leaf_hash), test["leaf_hash"].get_str());
        BOOST_CHECK(leaf_hash == kernel::utreexo::TaggedHash("UtreexoV1", serialized));
        BOOST_CHECK_EQUAL(kernel::utreexo::IsUnspendable(leaf.script_pub_key), test["unspendable"].get_bool());
    }
}

BOOST_AUTO_TEST_CASE(header_code)
{
    kernel::utreexo::LeafData leaf;
    leaf.height = 573123;
    BOOST_CHECK_EQUAL(leaf.GetHeaderCode(), 1146246U);
    leaf.is_coinbase = true;
    BOOST_CHECK_EQUAL(leaf.GetHeaderCode(), 1146247U);

    leaf.height = std::numeric_limits<uint32_t>::max() >> 1;
    BOOST_CHECK_EQUAL(leaf.GetHeaderCode(), std::numeric_limits<uint32_t>::max());
}

BOOST_AUTO_TEST_CASE(parent_hash)
{
    const UniValue data{read_json(json_tests::utreexo_leaf)};
    const UniValue& vectors{data[0]["parent_hashes"]};
    BOOST_REQUIRE_EQUAL(vectors.size(), 2U);

    for (const UniValue& test : vectors.getValues()) {
        const std::vector<unsigned char> left_bytes{ParseHex(test["left"].get_str())};
        const std::vector<unsigned char> right_bytes{ParseHex(test["right"].get_str())};
        BOOST_REQUIRE_EQUAL(left_bytes.size(), kernel::utreexo::Hash{}.size());
        BOOST_REQUIRE_EQUAL(right_bytes.size(), kernel::utreexo::Hash{}.size());

        kernel::utreexo::Hash left;
        kernel::utreexo::Hash right;
        std::copy(left_bytes.begin(), left_bytes.end(), left.begin());
        std::copy(right_bytes.begin(), right_bytes.end(), right.begin());
        BOOST_CHECK_EQUAL(HexStr(kernel::utreexo::ParentHash(left, right)), test["parent"].get_str());
    }
}

BOOST_AUTO_TEST_CASE(unspendable_scripts)
{
    BOOST_CHECK(!kernel::utreexo::IsUnspendable({}));
    BOOST_CHECK(kernel::utreexo::IsUnspendable(CScript{} << OP_RETURN));
    BOOST_CHECK(!kernel::utreexo::IsUnspendable(CScript{} << OP_TRUE << OP_RETURN));

    std::vector<unsigned char> script_bytes(MAX_SCRIPT_SIZE, OP_TRUE);
    BOOST_CHECK(!kernel::utreexo::IsUnspendable(CScript{script_bytes.begin(), script_bytes.end()}));
    script_bytes.push_back(OP_TRUE);
    BOOST_CHECK(kernel::utreexo::IsUnspendable(CScript{script_bytes.begin(), script_bytes.end()}));
}

BOOST_AUTO_TEST_SUITE_END()
