// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <boost/test/unit_test.hpp>

#include <kernel/utreexo/hash.h>
#include <node/utreexo/wire.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <array>
#include <cstdint>
#include <ios>
#include <limits>
#include <optional>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(utreexo_wire_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(transaction_inventory_types)
{
    const uint256 hash{uint256::ONE};
    const CInv proof_hash{MSG_UTREEXO_PROOF_HASH, hash};
    const CInv transaction{MSG_UTREEXO_TX, hash};
    const CInv witness_transaction{MSG_WITNESS_UTREEXO_TX, hash};

    BOOST_CHECK(proof_hash.IsMsgUtreexoProofHash());
    BOOST_CHECK(!proof_hash.IsGenTxMsg());
    BOOST_CHECK_EQUAL(proof_hash.GetMessageType(), "utreexoproofhash");
    BOOST_CHECK(transaction.IsMsgUtreexoTx());
    BOOST_CHECK(witness_transaction.IsMsgUtreexoTx());
    BOOST_CHECK(transaction.IsGenTxMsg());
    BOOST_CHECK(witness_transaction.IsGenTxMsg());
    BOOST_CHECK_EQUAL(transaction.GetMessageType(), NetMsgType::UTREEXOTX);
    BOOST_CHECK_EQUAL(witness_transaction.GetMessageType(), NetMsgType::UTREEXOTX);
}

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

BOOST_AUTO_TEST_CASE(position_inventory_roundtrip)
{
    const std::vector<uint64_t> positions{0, 1, 252, uint64_t{1} << 63, 99};
    const std::vector<uint256> packed{node::utreexo::PackPositions(positions)};
    BOOST_REQUIRE_EQUAL(packed.size(), 2U);
    BOOST_CHECK_EQUAL(HexStr(packed[0]),
        "00000000000000000100000000000000fc000000000000000000000000000080");
    BOOST_CHECK_EQUAL(HexStr(packed[1]),
        "6300000000000000ffffffffffffffffffffffffffffffffffffffffffffffff");
    const auto unpacked{node::utreexo::UnpackPositions(packed)};
    BOOST_REQUIRE(unpacked.has_value());
    BOOST_CHECK(*unpacked == positions);

    uint256 noncanonical;
    WriteLE64(noncanonical.begin(), std::numeric_limits<uint64_t>::max());
    WriteLE64(noncanonical.begin() + 8, 1);
    BOOST_CHECK(!node::utreexo::UnpackPositions(std::array{noncanonical}).has_value());
}

BOOST_AUTO_TEST_CASE(transaction_proof_roundtrip)
{
    CMutableTransaction transaction;
    transaction.version = 2;
    transaction.vin = {
        CTxIn{COutPoint{Txid::FromUint256(uint256::ONE), 2}, CScript{} << OP_TRUE, 3},
        CTxIn{COutPoint{Txid::FromUint256(uint256::ZERO), 7}, CScript{}, 4},
    };
    transaction.vin[1].scriptWitness.stack = {{0xaa, 0xbb}};
    transaction.vout = {CTxOut{5, CScript{} << OP_TRUE}};
    transaction.nLockTime = 6;

    kernel::utreexo::Hash hash;
    hash.fill(0x11);
    const node::utreexo::TxProofMessage message{
        .transaction = transaction,
        .proof = {.targets = {9}, .hashes = {hash}},
        .inputs = {
            node::utreexo::CompactLeafData{
                .header_code = 5,
                .amount = 8,
                .script_kind = node::utreexo::ScriptPubKeyKind::OTHER,
                .script_pub_key = CScript{} << OP_TRUE,
            },
            std::nullopt,
        },
    };
    BOOST_REQUIRE(message.IsValid());

    DataStream encoded;
    encoded << message;
    node::utreexo::TxProofMessage decoded;
    encoded >> decoded;
    BOOST_CHECK(encoded.empty());
    BOOST_CHECK(decoded.IsValid());
    BOOST_CHECK(decoded.proof == message.proof);
    BOOST_CHECK(CTransaction{decoded.transaction}.GetWitnessHash() ==
                CTransaction{transaction}.GetWitnessHash());
    BOOST_REQUIRE_EQUAL(decoded.inputs.size(), 2U);
    BOOST_REQUIRE(decoded.inputs[0]);
    BOOST_CHECK_EQUAL(decoded.inputs[0]->header_code, 5U);
    BOOST_CHECK_EQUAL(decoded.inputs[0]->amount, 8U);
    BOOST_CHECK(decoded.inputs[0]->script_pub_key == (CScript{} << OP_TRUE));
    BOOST_CHECK(!decoded.inputs[1]);

    node::utreexo::TxProofMessage invalid{message};
    invalid.inputs.pop_back();
    DataStream rejected;
    BOOST_CHECK_THROW(rejected << invalid, std::ios_base::failure);
}

BOOST_AUTO_TEST_SUITE_END()
