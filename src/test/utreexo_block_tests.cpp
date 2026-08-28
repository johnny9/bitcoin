// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <coins.h>
#include <node/utreexo/block_delta.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <uint256.h>
#include <undo.h>

#include <cstdint>
#include <optional>
#include <utility>

#include <boost/test/unit_test.hpp>

namespace {

CTransactionRef MakeCoinbase()
{
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout.SetNull();
    tx.vout.emplace_back(50, CScript() << OP_TRUE);
    tx.vout.emplace_back(0, CScript() << OP_RETURN);
    return MakeTransactionRef(std::move(tx));
}

COutPoint ExternalOutpoint(uint32_t id, uint32_t output)
{
    uint256 hash;
    hash.begin()[0] = id;
    return COutPoint{Txid::FromUint256(hash), output};
}

} // namespace

BOOST_AUTO_TEST_SUITE(utreexo_block_tests)

BOOST_AUTO_TEST_CASE(delta_exclusions_and_ordering)
{
    CBlock block;
    block.vtx.push_back(MakeCoinbase());

    const COutPoint external_one{ExternalOutpoint(1, 2)};
    CMutableTransaction mutable_one;
    mutable_one.vin.emplace_back(external_one);
    mutable_one.vout.emplace_back(30, CScript() << OP_TRUE);
    mutable_one.vout.emplace_back(0, CScript() << OP_RETURN);
    const CTransactionRef tx_one{MakeTransactionRef(std::move(mutable_one))};
    block.vtx.push_back(tx_one);

    const COutPoint same_block{tx_one->GetHash(), 0};
    const COutPoint external_two{ExternalOutpoint(2, 3)};
    CMutableTransaction mutable_two;
    mutable_two.vin.emplace_back(same_block);
    mutable_two.vin.emplace_back(external_two);
    mutable_two.vout.emplace_back(25, CScript() << OP_TRUE);
    const CTransactionRef tx_two{MakeTransactionRef(std::move(mutable_two))};
    block.vtx.push_back(tx_two);

    CBlockUndo undo;
    undo.vtxundo.resize(2);
    undo.vtxundo[0].vprevout.emplace_back(CTxOut{40, CScript() << OP_1}, 5, false);
    undo.vtxundo[1].vprevout.emplace_back(CTxOut{30, CScript() << OP_TRUE}, 10, false);
    undo.vtxundo[1].vprevout.emplace_back(CTxOut{10, CScript() << OP_2}, 7, true);

    const uint256 block_hash{"0000000000000000000000000000000000000000000000000000000000000010"};
    const uint256 height_five_hash{"0000000000000000000000000000000000000000000000000000000000000005"};
    const uint256 height_seven_hash{"0000000000000000000000000000000000000000000000000000000000000007"};
    const auto result{node::utreexo::ComputeBlockDelta(
        block, undo, 10, block_hash, [&](uint32_t height) -> std::optional<uint256> {
            if (height == 5) return height_five_hash;
            if (height == 7) return height_seven_hash;
            return std::nullopt;
        })};
    BOOST_REQUIRE(result.has_value());

    BOOST_REQUIRE_EQUAL(result->deletions.size(), 2U);
    BOOST_CHECK(result->deletions[0].block_hash == height_five_hash);
    BOOST_CHECK(result->deletions[0].outpoint == external_one);
    BOOST_CHECK_EQUAL(result->deletions[0].height, 5U);
    BOOST_CHECK(!result->deletions[0].is_coinbase);
    BOOST_CHECK_EQUAL(result->deletions[0].amount, 40U);
    BOOST_CHECK(result->deletions[1].block_hash == height_seven_hash);
    BOOST_CHECK(result->deletions[1].outpoint == external_two);
    BOOST_CHECK(result->deletions[1].is_coinbase);

    // Coinbase output 0 and tx_two output 0 remain. The OP_RETURN outputs and
    // tx_one output spent later in this block are excluded.
    BOOST_REQUIRE_EQUAL(result->additions.size(), 2U);
    const COutPoint coinbase_outpoint{block.vtx[0]->GetHash(), 0};
    const COutPoint tx_two_outpoint{tx_two->GetHash(), 0};
    BOOST_CHECK(result->additions[0].outpoint == coinbase_outpoint);
    BOOST_CHECK(result->additions[0].is_coinbase);
    BOOST_CHECK(result->additions[0].block_hash == block_hash);
    BOOST_CHECK(result->additions[1].outpoint == tx_two_outpoint);
    BOOST_CHECK(!result->additions[1].is_coinbase);
    BOOST_CHECK_EQUAL(result->additions[1].amount, 25U);
}

BOOST_AUTO_TEST_CASE(genesis_exclusion_and_bip30_addition)
{
    CBlock block;
    block.vtx.push_back(MakeCoinbase());
    CBlockUndo undo;
    const auto resolver = [](uint32_t) -> std::optional<uint256> { return std::nullopt; };

    const auto genesis{node::utreexo::ComputeBlockDelta(block, undo, 0, uint256::ONE, resolver)};
    BOOST_REQUIRE(genesis.has_value());
    BOOST_CHECK(genesis->deletions.empty());
    BOOST_CHECK(genesis->additions.empty());

    const std::pair<int, uint256> historical_coinbases[]{
        {91722, uint256{"00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e"}},
        {91812, uint256{"00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f"}},
    };
    for (const auto& [height, block_hash] : historical_coinbases) {
        const auto bip30{node::utreexo::ComputeBlockDelta(
            block, undo, height, block_hash, resolver)};
        BOOST_REQUIRE(bip30.has_value());
        BOOST_REQUIRE_EQUAL(bip30->additions.size(), 1U);
        BOOST_CHECK(bip30->additions.front().block_hash == block_hash);
        BOOST_CHECK(bip30->additions.front().outpoint ==
                    COutPoint(block.vtx.front()->GetHash(), 0));
        BOOST_CHECK(bip30->additions.front().is_coinbase);
        BOOST_CHECK_EQUAL(bip30->additions.front().height, height);
    }
}

BOOST_AUTO_TEST_CASE(reject_malformed_undo_and_missing_hash)
{
    CBlock block;
    block.vtx.push_back(MakeCoinbase());
    CMutableTransaction mutable_tx;
    mutable_tx.vin.emplace_back(ExternalOutpoint(3, 0));
    mutable_tx.vout.emplace_back(1, CScript() << OP_TRUE);
    block.vtx.push_back(MakeTransactionRef(std::move(mutable_tx)));

    CBlockUndo undo;
    const auto resolver = [](uint32_t) -> std::optional<uint256> { return std::nullopt; };
    auto result{node::utreexo::ComputeBlockDelta(block, undo, 2, uint256::ONE, resolver)};
    BOOST_REQUIRE(!result.has_value());
    BOOST_CHECK(result.error() == node::utreexo::BlockDeltaError::MALFORMED_UNDO);

    undo.vtxundo.resize(1);
    undo.vtxundo[0].vprevout.emplace_back(CTxOut{1, CScript() << OP_TRUE}, 1, false);
    result = node::utreexo::ComputeBlockDelta(block, undo, 2, uint256::ONE, resolver);
    BOOST_REQUIRE(!result.has_value());
    BOOST_CHECK(result.error() == node::utreexo::BlockDeltaError::MISSING_BLOCK_HASH);
}

BOOST_AUTO_TEST_SUITE_END()
