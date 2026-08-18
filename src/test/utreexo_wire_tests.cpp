// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <boost/test/unit_test.hpp>

#include <kernel/utreexo/hash.h>
#include <node/utreexo/wire.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <array>
#include <cstdint>
#include <ios>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(utreexo_wire_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(proof_request_full_vector)
{
    const node::utreexo::ProofRequest request{
        .block_hash = uint256{},
        .request_mask = node::utreexo::ProofRequestMask::ALL,
        .proof_hash_bitmap = {},
        .leaf_bitmap = {},
    };
    DataStream encoded;
    encoded << request;
    BOOST_CHECK_EQUAL(HexStr(encoded), std::string(64, '0') + "070000");

    node::utreexo::ProofRequest decoded;
    encoded >> decoded;
    BOOST_CHECK(decoded.block_hash.IsNull());
    BOOST_CHECK(decoded.RequestsTargets());
    BOOST_CHECK(decoded.RequestsAllProofHashes());
    BOOST_CHECK(decoded.RequestsAllLeaves());
    BOOST_CHECK(decoded.RequestsProofHash(1'000'000));
    BOOST_CHECK(decoded.RequestsLeaf(20'000));
    BOOST_CHECK(encoded.empty());
}

BOOST_AUTO_TEST_CASE(proof_request_bitmap)
{
    const node::utreexo::ProofRequest request{
        .block_hash = {},
        .request_mask = node::utreexo::ProofRequestMask::TARGETS,
        .proof_hash_bitmap = {0b0000'0101},
        .leaf_bitmap = {0b1000'0010},
    };
    BOOST_CHECK(request.RequestsTargets());
    BOOST_CHECK(request.RequestsProofHash(0));
    BOOST_CHECK(!request.RequestsProofHash(1));
    BOOST_CHECK(request.RequestsProofHash(2));
    BOOST_CHECK(request.RequestsLeaf(1));
    BOOST_CHECK(request.RequestsLeaf(7));
    BOOST_CHECK(!request.RequestsLeaf(8));
}

BOOST_AUTO_TEST_CASE(proof_message_full_vector)
{
    kernel::utreexo::Hash hash;
    hash.fill(0x11);
    const node::utreexo::ProofMessage message{
        .block_hash = {},
        .proof_hashes = {hash},
        .targets = {0, 252, 253, 65'536},
        .leaf_data = {{
            .header_code = 3,
            .amount = 5,
            .script_kind = node::utreexo::ScriptPubKeyKind::OTHER,
            .script_pub_key = CScript{} << OP_TRUE,
        }},
    };
    DataStream encoded;
    encoded << message;
    const std::string expected{
        std::string(64, '0') + "01" + std::string(64, '1') +
        "0400fcfdfd00fe00000100" +
        "01030000000500000000000000000151"};
    BOOST_CHECK_EQUAL(HexStr(encoded), expected);

    node::utreexo::ProofMessage decoded;
    encoded >> decoded;
    BOOST_REQUIRE_EQUAL(decoded.proof_hashes.size(), 1);
    BOOST_CHECK(decoded.proof_hashes[0] == hash);
    BOOST_CHECK(decoded.targets == message.targets);
    BOOST_REQUIRE_EQUAL(decoded.leaf_data.size(), 1);
    BOOST_CHECK_EQUAL(decoded.leaf_data[0].header_code, 3);
    BOOST_CHECK_EQUAL(decoded.leaf_data[0].amount, 5);
    BOOST_CHECK(decoded.leaf_data[0].script_kind == node::utreexo::ScriptPubKeyKind::OTHER);
    BOOST_CHECK(decoded.leaf_data[0].script_pub_key == (CScript{} << OP_TRUE));
    BOOST_CHECK(encoded.empty());
}

BOOST_AUTO_TEST_CASE(reject_invalid_request_mask)
{
    DataStream encoded{ParseHex(std::string(64, '0') + "080000")};
    node::utreexo::ProofRequest decoded;
    BOOST_CHECK_THROW(encoded >> decoded, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(reject_oversized_request_bitmap)
{
    DataStream encoded;
    encoded << uint256{} << uint8_t{0};
    WriteCompactSize(encoded, node::utreexo::MAX_PROOF_BITMAP_BYTES + 1);
    node::utreexo::ProofRequest decoded;
    BOOST_CHECK_THROW(encoded >> decoded, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(reject_truncated_vectors_before_large_allocation)
{
    DataStream encoded;
    encoded << uint256{};
    WriteCompactSize(encoded, node::utreexo::MAX_PROOF_HASHES);
    node::utreexo::ProofMessage decoded;
    BOOST_CHECK_THROW(encoded >> decoded, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(reject_unknown_compact_script_kind)
{
    DataStream encoded;
    encoded << uint32_t{0} << uint64_t{0} << uint8_t{5};
    node::utreexo::CompactLeafData decoded;
    BOOST_CHECK_THROW(encoded >> decoded, std::ios_base::failure);
}

BOOST_AUTO_TEST_SUITE_END()
